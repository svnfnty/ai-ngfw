import { X } from "lucide-react";

export default function EventDrawer({ item, onClose, onAnalyze, analyzing = false }) {
  if (!item) return null;

  const isIncident = Boolean(item.incident_key);

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <div className="drawer" role="dialog" aria-modal="true" aria-label="Record inspector" onClick={(e) => e.stopPropagation()}>
        <div className="card-header" style={{ marginBottom: 4 }}>
          <div>
            <div className="muted" style={{ fontSize: 11 }}>
              {isIncident ? "INCIDENT EVIDENCE INSPECTOR" : "NORMALIZED TELEMETRY RECORD"}
            </div>
            <h3 style={{ margin: "3px 0 0", fontSize: 16 }}>
              {isIncident ? item.title : item.signature || item.event_type}
            </h3>
          </div>
          <button type="button" className="btn secondary" aria-label="Close inspector" title="Close inspector" onClick={onClose}>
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
                {analyzing ? "Analyzing incident…" : item.llm_report ? "Run AI analysis again" : "Analyze with AI"}
              </button>
            </div>
            <p className="muted" style={{ margin: "8px 0 0", fontSize: 11 }}>
              AI findings are advisory. Review evidence before taking action.
            </p>
          </div>
        )}

        {analyzing && isIncident && (
          <div className="card muted" role="status" style={{ marginBottom: 0 }}>
            Reviewing redacted incident evidence…
          </div>
        )}

        {isIncident && !item.llm_report && !analyzing && (
          <div className="card muted" style={{ marginBottom: 0 }}>
            No AI analysis has been run for this incident yet.
          </div>
        )}

        {isIncident && item.llm_report && (
          <div className="card" style={{ marginBottom: 0 }}>
            <div className="card-header" style={{ marginBottom: 8 }}>
              <div className="muted" style={{ fontWeight: 600 }}>AI Analysis</div>
              <div className="row" style={{ gap: 6 }}>
                {item.llm_report.severity && <span className="badge warn">{item.llm_report.severity}</span>}
                {item.llm_report.model_name && <span className="badge">{item.llm_report.model_name}</span>}
                {item.llm_report.redaction_count !== undefined && (
                  <span className="badge good">{item.llm_report.redaction_count} secrets redacted</span>
                )}
              </div>
            </div>
            {item.llm_report.summary && (
              <p style={{ margin: "0 0 12px", fontSize: 13, lineHeight: 1.55 }}>{item.llm_report.summary}</p>
            )}
            {item.llm_report.correlated_event_ids?.length > 0 && (
              <div style={{ marginBottom: 12 }}>
                <div className="muted" style={{ fontWeight: 600, marginBottom: 6 }}>Evidence events</div>
                <div className="row" style={{ gap: 6 }}>
                  {item.llm_report.correlated_event_ids.map((eventId) => (
                    <code key={eventId} className="badge primary mono">{eventId}</code>
                  ))}
                </div>
              </div>
            )}
            {item.llm_report.investigative_steps?.length > 0 && (
              <div style={{ marginBottom: 10 }}>
                <div className="muted" style={{ fontWeight: 600, marginBottom: 6 }}>Suggested investigation</div>
                <ol style={{ margin: 0, paddingLeft: 20, fontSize: 12.5, lineHeight: 1.55 }}>
                  {item.llm_report.investigative_steps.map((step, index) => <li key={index}>{step}</li>)}
                </ol>
              </div>
            )}
            {item.llm_report.limitations && (
              <div className="muted" style={{ fontSize: 11.5 }}>
                <strong>Limitations:</strong> {item.llm_report.limitations}
              </div>
            )}
          </div>
        )}

        {!isIncident && (
          <div>
            <div className="muted" style={{ fontWeight: 600, marginBottom: 6 }}>
              Minimized Metadata &amp; Provenance
            </div>
            <pre className="code-box">
              {JSON.stringify({ metadata: item.metadata, provenance: item.provenance }, null, 2)}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}

