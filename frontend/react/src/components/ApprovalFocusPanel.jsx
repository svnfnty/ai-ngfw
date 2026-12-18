import { useState } from "react";
import { CheckCircle2, Lock, RotateCcw, ShieldAlert, UploadCloud } from "lucide-react";
import PaginationBar from "./PaginationBar.jsx";

export default function ApprovalFocusPanel({
  policies = [],
  pagination,
  onPageChange,
  onPerPageChange,
  busy = false,
  canEnforce,
  onCreatePolicy,
  onPolicyAction,
}) {
  const [selectedId, setSelectedId] = useState(policies[0]?.id ?? null);
  const [policyId, setPolicyId] = useState("lab-edge-rule");
  const [version, setVersion] = useState("1.0.1");
  const [action, setAction] = useState("drop");
  const [protocol, setProtocol] = useState("tcp");
  const [srcCidr, setSrcCidr] = useState("172.28.10.0/24");
  const [dstCidr, setDstCidr] = useState("172.28.20.0/24");
  const [dstPort, setDstPort] = useState("8080");
  const [rateLimit, setRateLimit] = useState("");
  const [description, setDescription] = useState("Operator-drafted deterministic rule");

  const activePolicy = policies.find((p) => p.id === selectedId) || policies[0] || null;

  async function handleSubmit(e) {
    e.preventDefault();
    const rule = {
      rule_id: `rule-${protocol}-${action}`,
      action,
      protocol,
      src_cidr: srcCidr,
      dst_cidr: dstCidr,
      ...(protocol !== "icmp" && dstPort ? { dst_port: Number(dstPort) } : {}),
      ...(rateLimit ? { rate_limit: rateLimit } : {}),
    };
    await onCreatePolicy({
      policy_id: policyId,
      version,
      description,
      rules: [rule],
    });
  }

  function stepState(pol, step) {
    if (!pol) return "";
    if (pol.status === "deployed") return "done";
    if (pol.status === "approved") return step === "draft" || step === "approve" ? "done" : "current";
    if (pol.status === "pending_approval" || pol.status === "draft") return step === "draft" ? "current" : "";
    return "";
  }

  return (
    <div style={{ display: "grid", gap: 16 }}>
      {canEnforce ? (
        <div className="card" style={{ marginBottom: 0 }}>
          <div className="card-header">
            <h3 className="card-title">Draft Candidate Firewall Policy</h3>
            <span className="badge primary">Requires Approval Before Deploy</span>
          </div>
          <form onSubmit={handleSubmit} className="form-grid">
            <div className="field">
              <label>Policy ID</label>
              <input className="input" value={policyId} onChange={(e) => setPolicyId(e.target.value)} required />
            </div>
            <div className="field">
              <label>Version</label>
              <input className="input" value={version} onChange={(e) => setVersion(e.target.value)} required />
            </div>
            <div className="field">
              <label>Action</label>
              <select className="select" value={action} onChange={(e) => setAction(e.target.value)}>
                <option value="drop">drop (Block Silently)</option>
                <option value="reject">reject (Send Reset/ICMP)</option>
                <option value="accept">accept (Allow Traffic)</option>
              </select>
            </div>
            <div className="field">
              <label>Protocol</label>
              <select className="select" value={protocol} onChange={(e) => setProtocol(e.target.value)}>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="icmp">ICMP</option>
              </select>
            </div>
            <div className="field">
              <label>Source CIDR</label>
              <input className="input" value={srcCidr} onChange={(e) => setSrcCidr(e.target.value)} required />
            </div>
            <div className="field">
              <label>Destination CIDR</label>
              <input className="input" value={dstCidr} onChange={(e) => setDstCidr(e.target.value)} required />
            </div>
            <div className="field">
              <label>Destination Port</label>
              <input
                className="input"
                type="number"
                min="1"
                max="65535"
                disabled={protocol === "icmp"}
                value={protocol === "icmp" ? "" : dstPort}
                onChange={(e) => setDstPort(e.target.value)}
                placeholder={protocol === "icmp" ? "N/A for ICMP" : "8080"}
              />
            </div>
            <div className="field">
              <label>Rate Limit</label>
              <select className="select" value={rateLimit} onChange={(e) => setRateLimit(e.target.value)}>
                <option value="">None</option>
                <option value="5/second">5 / second</option>
                <option value="30/minute">30 / minute</option>
                <option value="120/minute">120 / minute</option>
              </select>
            </div>
            <div className="field" style={{ gridColumn: "1 / -1" }}>
              <label>Change Justification</label>
              <div className="row">
                <input className="input" style={{ flex: 1 }} value={description} onChange={(e) => setDescription(e.target.value)} />
                <button className="btn" type="submit">Submit Candidate Policy</button>
              </div>
            </div>
          </form>
        </div>
      ) : (
        <div className="page-intro">
          <span className="row">
            <Lock size={15} />
            <span>You are signed in with a read-only <strong>viewer</strong> role. Policy creation, approval, deployment, and rollback require <strong>secops</strong> or <strong>admin</strong> privileges.</span>
          </span>
        </div>
      )}

      <div className="split-2">
        <div className="card" style={{ marginBottom: 0 }}>
          <div className="card-header">
            <h3 className="card-title">Policy Versions</h3>
            <span className="muted">{pagination?.total ?? policies.length} total</span>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Policy</th><th>Version</th><th>Status</th></tr>
              </thead>
              <tbody>
                {policies.length === 0 && (
                  <tr>
                    <td colSpan={3} className="muted">No policies drafted yet.</td>
                  </tr>
                )}
                {policies.map((pol) => (
                  <tr
                    key={pol.id}
                    className="clickable"
                    style={activePolicy?.id === pol.id ? { background: "var(--primary-soft)" } : undefined}
                    onClick={() => setSelectedId(pol.id)}
                  >
                    <td><strong>{pol.policy_id}</strong></td>
                    <td className="mono">{pol.version}</td>
                    <td>
                      <span className={`badge ${pol.status === "deployed" ? "good" : pol.status === "rolled_back" ? "bad" : "warn"}`}>
                        {pol.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {pagination && onPageChange && onPerPageChange && (
            <PaginationBar
              pagination={pagination}
              onPageChange={onPageChange}
              onPerPageChange={onPerPageChange}
              busy={busy}
              label="policy versions"
            />
          )}
        </div>

        <div className="card" style={{ marginBottom: 0 }}>
          <div className="card-header">
            <h3 className="card-title">
              <ShieldAlert size={16} color="var(--primary)" />
              <span>Approval & Rollout Gate</span>
            </h3>
            {activePolicy && <span className="badge primary">v{activePolicy.version}</span>}
          </div>

          {activePolicy ? (
            <>
              <div className="muted">{activePolicy.description || "No description"}</div>

              <div className="stepper">
                <span className={`step-pill ${stepState(activePolicy, "draft")}`}>1. Drafted & Validated</span>
                <span className={`step-pill ${stepState(activePolicy, "approve")}`}>2. Human Approved & Signed</span>
                <span className={`step-pill ${stepState(activePolicy, "deploy")}`}>3. Deployed to Gateway</span>
              </div>

              <div className="muted" style={{ marginBottom: 6 }}>
                <strong>SHA-256 Digest:</strong>{" "}
                <code className="mono">{activePolicy.signature_sha256 || "Pending approval"}</code>
              </div>

              <div className="row policy-actions" style={{ margin: "12px 0" }}>
                <button
                  type="button"
                  className="btn good"
                  disabled={!canEnforce || !["draft", "pending_approval"].includes(activePolicy.status)}
                  onClick={() => onPolicyAction(activePolicy.id, "approve")}
                >
                  <CheckCircle2 size={14} /> Approve & Sign
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={!canEnforce || activePolicy.status !== "approved"}
                  onClick={() => onPolicyAction(activePolicy.id, "deploy")}
                >
                  <UploadCloud size={14} /> Deploy to Gateways
                </button>
                <button
                  type="button"
                  className="btn danger"
                  disabled={!canEnforce || activePolicy.status !== "deployed"}
                  onClick={() => onPolicyAction(activePolicy.id, "rollback")}
                >
                  <RotateCcw size={14} /> Rollback
                </button>
              </div>

              <pre className="code-box">{JSON.stringify(activePolicy.rules, null, 2)}</pre>
            </>
          ) : (
            <div className="muted">Select a policy version to inspect its rules and approval state.</div>
          )}
        </div>
      </div>
    </div>
  );
}

