-- AI-NGFW Phase 5 Telemetry Schema (PostgreSQL 16+)
-- Stores normalized, minimized security events and flows with provenance and deduplication.
-- Raw packet payloads are intentionally excluded from primary relational tables.

CREATE TABLE IF NOT EXISTS network_flows (
    flow_key TEXT PRIMARY KEY,
    correlation_id TEXT NOT NULL,
    src_ip INET NOT NULL,
    src_port INTEGER,
    dst_ip INET NOT NULL,
    dst_port INTEGER,
    protocol TEXT NOT NULL,
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 1,
    sensors JSONB NOT NULL DEFAULT '[]'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_network_flows_correlation ON network_flows (correlation_id);
CREATE INDEX IF NOT EXISTS idx_network_flows_last_seen ON network_flows (last_seen DESC);

CREATE TABLE IF NOT EXISTS security_events (
    event_id TEXT PRIMARY KEY,
    correlation_id TEXT NOT NULL,
    source_sensor TEXT NOT NULL,
    source_file TEXT NOT NULL,
    source_record_id TEXT,
    event_type TEXT NOT NULL,
    severity INTEGER NOT NULL DEFAULT 1,
    occurred_at TIMESTAMPTZ NOT NULL,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    src_ip INET,
    src_port INTEGER,
    dst_ip INET,
    dst_port INTEGER,
    protocol TEXT,
    signature TEXT,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    provenance JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_security_events_occurred_at ON security_events (occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_correlation ON security_events (correlation_id);
CREATE INDEX IF NOT EXISTS idx_security_events_sensor_type ON security_events (source_sensor, event_type);
CREATE INDEX IF NOT EXISTS idx_security_events_ips ON security_events (src_ip, dst_ip);

CREATE TABLE IF NOT EXISTS ingestion_failures (
    id BIGSERIAL PRIMARY KEY,
    source_sensor TEXT NOT NULL,
    source_file TEXT NOT NULL,
    reason TEXT NOT NULL,
    raw_preview TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ingestion_failures_recorded_at ON ingestion_failures (recorded_at DESC);

