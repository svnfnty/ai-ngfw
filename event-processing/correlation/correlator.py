"""In-batch deduplication and cross-sensor flow correlation."""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

_SCHEMA_DIR = str(Path(__file__).resolve().parents[1] / "schemas")
if _SCHEMA_DIR not in sys.path:
    sys.path.insert(0, _SCHEMA_DIR)

from event_schema import NormalizedEvent  # noqa: E402


@dataclass
class CorrelatedFlow:
    flow_key: str
    correlation_id: str
    src_ip: str
    src_port: int | None
    dst_ip: str
    dst_port: int | None
    protocol: str
    first_seen: datetime
    last_seen: datetime
    event_count: int = 0
    sensors: set[str] = field(default_factory=set)


class EventCorrelator:
    """Deduplicates events by event_id and builds correlated flow summaries."""

    def __init__(self) -> None:
        self._seen_event_ids: set[str] = set()
        self.flows: dict[str, CorrelatedFlow] = {}
        self.duplicates_dropped: int = 0

    def process(self, events: list[NormalizedEvent]) -> list[NormalizedEvent]:
        unique: list[NormalizedEvent] = []
        for ev in events:
            if ev.event_id in self._seen_event_ids:
                self.duplicates_dropped += 1
                continue
            self._seen_event_ids.add(ev.event_id)
            unique.append(ev)

            fkey = ev.flow_key()
            if fkey and ev.src_ip and ev.dst_ip:
                flow = self.flows.get(fkey)
                if flow is None:
                    self.flows[fkey] = CorrelatedFlow(
                        flow_key=fkey,
                        correlation_id=ev.correlation_id,
                        src_ip=ev.src_ip,
                        src_port=ev.src_port,
                        dst_ip=ev.dst_ip,
                        dst_port=ev.dst_port,
                        protocol=(ev.protocol or "unknown").lower(),
                        first_seen=ev.occurred_at,
                        last_seen=ev.occurred_at,
                        event_count=1,
                        sensors={ev.source_sensor},
                    )
                else:
                    flow.first_seen = min(flow.first_seen, ev.occurred_at)
                    flow.last_seen = max(flow.last_seen, ev.occurred_at)
                    flow.event_count += 1
                    flow.sensors.add(ev.source_sensor)
        return unique

