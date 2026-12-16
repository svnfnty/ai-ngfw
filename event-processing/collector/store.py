"""Telemetry persistence layer (PostgreSQL + in-memory backend for unit tests)."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Protocol

_ROOT = Path(__file__).resolve().parents[1]
for _sub in ("schemas", "correlation"):
    _p = str(_ROOT / _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)

from correlator import CorrelatedFlow  # noqa: E402
from event_schema import IngestionFailure, NormalizedEvent  # noqa: E402


class TelemetryStore(Protocol):
    def ensure_schema(self, schema_sql_path: Path) -> None: ...
    def write_batch(
        self,
        events: list[NormalizedEvent],
        flows: list[CorrelatedFlow],
        failures: list[IngestionFailure],
    ) -> dict[str, int]: ...
    def query_events(
        self,
        source_sensor: str | None = None,
        event_type: str | None = None,
        correlation_id: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]: ...
    def purge_older_than(self, days: int, now: datetime | None = None) -> dict[str, int]: ...
    def stats(self) -> dict[str, int]: ...


class InMemoryTelemetryStore:
    """In-memory store matching PostgreSQL semantics for fast unit testing."""

    def __init__(self) -> None:
        self.events: dict[str, NormalizedEvent] = {}
        self.flows: dict[str, CorrelatedFlow] = {}
        self.failures: list[tuple[datetime, IngestionFailure]] = []

    def ensure_schema(self, schema_sql_path: Path) -> None:
        _ = schema_sql_path.read_text(encoding="utf-8")

    def write_batch(
        self,
        events: list[NormalizedEvent],
        flows: list[CorrelatedFlow],
        failures: list[IngestionFailure],
    ) -> dict[str, int]:
        inserted_events = 0
        duplicate_events = 0
        for ev in events:
            if ev.event_id in self.events:
                duplicate_events += 1
            else:
                self.events[ev.event_id] = ev
                inserted_events += 1

        for fl in flows:
            existing = self.flows.get(fl.flow_key)
            if existing is None:
                self.flows[fl.flow_key] = CorrelatedFlow(
                    flow_key=fl.flow_key,
                    correlation_id=fl.correlation_id,
                    src_ip=fl.src_ip,
                    src_port=fl.src_port,
                    dst_ip=fl.dst_ip,
                    dst_port=fl.dst_port,
                    protocol=fl.protocol,
                    first_seen=fl.first_seen,
                    last_seen=fl.last_seen,
                    event_count=fl.event_count,
                    sensors=set(fl.sensors),
                )
            else:
                existing.first_seen = min(existing.first_seen, fl.first_seen)
                existing.last_seen = max(existing.last_seen, fl.last_seen)
                existing.event_count += fl.event_count
                existing.sensors.update(fl.sensors)

        now = datetime.now(timezone.utc)
        for fail in failures:
            self.failures.append((now, fail))

        return {
            "inserted_events": inserted_events,
            "duplicate_events": duplicate_events,
            "upserted_flows": len(flows),
            "recorded_failures": len(failures),
        }

    def query_events(
        self,
        source_sensor: str | None = None,
        event_type: str | None = None,
        correlation_id: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        rows = list(self.events.values())
        if source_sensor:
            rows = [r for r in rows if r.source_sensor == source_sensor]
        if event_type:
            rows = [r for r in rows if r.event_type == event_type]
        if correlation_id:
            rows = [r for r in rows if r.correlation_id == correlation_id]
        rows.sort(key=lambda r: r.occurred_at, reverse=True)
        return [
            {
                "event_id": r.event_id,
                "correlation_id": r.correlation_id,
                "source_sensor": r.source_sensor,
                "event_type": r.event_type,
                "severity": r.severity,
                "occurred_at": r.occurred_at.isoformat(),
                "src_ip": r.src_ip,
                "dst_ip": r.dst_ip,
                "protocol": r.protocol,
                "signature": r.signature,
                "provenance": r.provenance,
            }
            for r in rows[:limit]
        ]

    def purge_older_than(self, days: int, now: datetime | None = None) -> dict[str, int]:
        cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=days)
        old_ev_ids = [eid for eid, ev in self.events.items() if ev.occurred_at < cutoff]
        for eid in old_ev_ids:
            del self.events[eid]
        old_fl_keys = [fk for fk, fl in self.flows.items() if fl.last_seen < cutoff]
        for fk in old_fl_keys:
            del self.flows[fk]
        kept_failures = [(ts, f) for ts, f in self.failures if ts >= cutoff]
        purged_failures = len(self.failures) - len(kept_failures)
        self.failures = kept_failures
        return {
            "purged_events": len(old_ev_ids),
            "purged_flows": len(old_fl_keys),
            "purged_failures": purged_failures,
        }

    def stats(self) -> dict[str, int]:
        return {
            "events": len(self.events),
            "flows": len(self.flows),
            "failures": len(self.failures),
        }


class PostgresTelemetryStore:
    """PostgreSQL telemetry backend using psycopg v3."""

    def __init__(self, dsn: str) -> None:
        import psycopg  # type: ignore[import-not-found]

        self._psycopg = psycopg
        self.dsn = dsn

    def ensure_schema(self, schema_sql_path: Path) -> None:
        sql = schema_sql_path.read_text(encoding="utf-8")
        with self._psycopg.connect(self.dsn) as conn:
            with conn.cursor() as cur:
                cur.execute(sql)
            conn.commit()

    def write_batch(
        self,
        events: list[NormalizedEvent],
        flows: list[CorrelatedFlow],
        failures: list[IngestionFailure],
    ) -> dict[str, int]:
        inserted_events = 0
        duplicate_events = 0

        with self._psycopg.connect(self.dsn) as conn:
            with conn.cursor() as cur:
                for ev in events:
                    cur.execute(
                        """
                        INSERT INTO security_events (
                            event_id, correlation_id, source_sensor, source_file, source_record_id,
                            event_type, severity, occurred_at, src_ip, src_port, dst_ip, dst_port,
                            protocol, signature, metadata, provenance
                        ) VALUES (
                            %s, %s, %s, %s, %s,
                            %s, %s, %s, %s, %s, %s, %s,
                            %s, %s, %s::jsonb, %s::jsonb
                        )
                        ON CONFLICT (event_id) DO NOTHING
                        """,
                        (
                            ev.event_id,
                            ev.correlation_id,
                            ev.source_sensor,
                            ev.source_file,
                            ev.source_record_id,
                            ev.event_type,
                            ev.severity,
                            ev.occurred_at,
                            ev.src_ip,
                            ev.src_port,
                            ev.dst_ip,
                            ev.dst_port,
                            ev.protocol,
                            ev.signature,
                            json.dumps(ev.metadata),
                            json.dumps(ev.provenance),
                        ),
                    )
                    if cur.rowcount == 1:
                        inserted_events += 1
                    else:
                        duplicate_events += 1

                for fl in flows:
                    cur.execute(
                        """
                        INSERT INTO network_flows (
                            flow_key, correlation_id, src_ip, src_port, dst_ip, dst_port,
                            protocol, first_seen, last_seen, event_count, sensors
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                        ON CONFLICT (flow_key) DO UPDATE SET
                            first_seen = LEAST(network_flows.first_seen, EXCLUDED.first_seen),
                            last_seen = GREATEST(network_flows.last_seen, EXCLUDED.last_seen),
                            event_count = network_flows.event_count + EXCLUDED.event_count,
                            sensors = (
                                SELECT jsonb_agg(DISTINCT elem)
                                FROM jsonb_array_elements_text(network_flows.sensors || EXCLUDED.sensors) AS elem
                            )
                        """,
                        (
                            fl.flow_key,
                            fl.correlation_id,
                            fl.src_ip,
                            fl.src_port,
                            fl.dst_ip,
                            fl.dst_port,
                            fl.protocol,
                            fl.first_seen,
                            fl.last_seen,
                            fl.event_count,
                            json.dumps(sorted(fl.sensors)),
                        ),
                    )

                for fail in failures:
                    cur.execute(
                        """
                        INSERT INTO ingestion_failures (source_sensor, source_file, reason, raw_preview)
                        VALUES (%s, %s, %s, %s)
                        """,
                        (fail.source_sensor, fail.source_file, fail.reason, fail.raw_preview),
                    )
            conn.commit()

        return {
            "inserted_events": inserted_events,
            "duplicate_events": duplicate_events,
            "upserted_flows": len(flows),
            "recorded_failures": len(failures),
        }

    def query_events(
        self,
        source_sensor: str | None = None,
        event_type: str | None = None,
        correlation_id: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if source_sensor:
            clauses.append("source_sensor = %s")
            params.append(source_sensor)
        if event_type:
            clauses.append("event_type = %s")
            params.append(event_type)
        if correlation_id:
            clauses.append("correlation_id = %s")
            params.append(correlation_id)

        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(limit)
        sql = f"""
            SELECT event_id, correlation_id, source_sensor, event_type, severity,
                   occurred_at, host(src_ip), host(dst_ip), protocol, signature, provenance
            FROM security_events
            {where}
            ORDER BY occurred_at DESC
            LIMIT %s
        """
        with self._psycopg.connect(self.dsn) as conn:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                rows = cur.fetchall()
        return [
            {
                "event_id": r[0],
                "correlation_id": r[1],
                "source_sensor": r[2],
                "event_type": r[3],
                "severity": r[4],
                "occurred_at": r[5].isoformat(),
                "src_ip": r[6],
                "dst_ip": r[7],
                "protocol": r[8],
                "signature": r[9],
                "provenance": r[10],
            }
            for r in rows
        ]

    def purge_older_than(self, days: int, now: datetime | None = None) -> dict[str, int]:
        cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=days)
        with self._psycopg.connect(self.dsn) as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM security_events WHERE occurred_at < %s", (cutoff,))
                ev_count = cur.rowcount
                cur.execute("DELETE FROM network_flows WHERE last_seen < %s", (cutoff,))
                fl_count = cur.rowcount
                cur.execute("DELETE FROM ingestion_failures WHERE recorded_at < %s", (cutoff,))
                fail_count = cur.rowcount
            conn.commit()
        return {"purged_events": ev_count, "purged_flows": fl_count, "purged_failures": fail_count}

    def stats(self) -> dict[str, int]:
        with self._psycopg.connect(self.dsn) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) FROM security_events")
                ev = cur.fetchone()[0]
                cur.execute("SELECT COUNT(*) FROM network_flows")
                fl = cur.fetchone()[0]
                cur.execute("SELECT COUNT(*) FROM ingestion_failures")
                fail = cur.fetchone()[0]
        return {"events": ev, "flows": fl, "failures": fail}

