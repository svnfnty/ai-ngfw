import { X } from "lucide-react";

export default function EventDrawer({ item, onClose, onAnalyze, analyzing = false }) {
  if (!item) return null;

  const isIncident = Boolean(item.incident_key);

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <div className="drawer" onClick={(e) => e.stopPropagation()}>
        <div className="card-header" style={{ marginBottom: 4 }}>
          <div>
            <div className="muted" style={{ fontSize: 11 }}>
              {isIncident ? "INCIDENT EVIDENCE INSPECTOR" : "NORMALIZED TELEMETRY RECORD"}
            </div>
            <h3 style={{ margin: "3px 0 0", fontSize: 16 }}>
              {isIncident ? item.title : item.signature || item.event_type}
            </h3>
          </div>
          <button type="button" className="btn secondary" onClick={onClose}>
            <X size={15} />
          </button>
        </div>

        <div className="row">
          {isIncident ? (
            <>
              <span className="badge warn">{item.severity}</span>
              <span className="badge">{item.status}</span>
              <code className="mono muted">{item.incident_key}</code>
            </>
          ) : (
            <>
              <span className="badge primary">{item.source_sensor}</span>
              <span className="badge">{item.event_type}</span>
              <span className={`badge ${item.severity >= 3 ? "bad" : item.severity === 2 ? "warn" : "good"}`}>
                Severity {item.severity}
              </span>
            </>
          )}
        </div>

        {!isIncident && (
          <div className="card" style={{ marginBottom: 0 }}>
            <div className="muted" style={{ fontWeight: 600, marginBottom: 6 }}>Flow & Provenance</div>
            <div style={{ display: "grid", gap: 6, fontSize: 12.5 }}>
              <div><strong>Event ID:</strong> <code className="mono">{item.event_id}</code></div>
              <div><strong>Correlation ID:</strong> <code className="mono">{item.correlation_id}</code></div>
              <div>
                <strong>5-Tuple:</strong>{" "}
                <code className="mono">
                  {item.protocol || "-"} {item.src_ip || "-"}:{item.src_port ?? "-"} {"->"} {item.dst_ip || "-"}:{item.dst_port ?? "-"}
                </code>
              </div>
              <div><strong>Occurred At:</strong> {item.occurred_at}</div>
            </div>
          </div>
        )}

        {isIncident && (
          <div className="card" style={{ marginBottom: 0 }}>
            <div className="muted" style={{ fontWeight: 600, marginBottom: 6 }}>Incident Summary</div>
            <p style={{ margin: 0, fontSize: 13, lineHeight: 1.5 }}>{item.summary}</p>
            <div style={{ marginTop: 12 }}>
              <button type="button" className="btn" disabled={analyzing} onClick={() => onAnalyze?.(item.incident_key)}>
                {analyzing ? "Analyzing…" : "Investigate with LLM Analyst"}
              </button>
            </div>
          </div>
        )}

        <div>
          <div className="muted" style={{ fontWeight: 600, marginBottom: 6 }}>
            {isIncident ? "Structured LLM Report" : "Minimized Metadata & Provenance"}
          </div>
          <pre className="code-box">
            {JSON.stringify(
              isIncident ? item.llm_report || { note: "Not analyzed yet." } : { metadata: item.metadata, provenance: item.provenance },
              null,
              2
            )}
          </pre>
        </div>
      </div>
    </div>
  );
}

