import { useState } from "react";
import { KeyRound, X } from "lucide-react";
import { apiRequest } from "../api.js";

export default function ChangePasswordDialog({ open, onClose, token }) {
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  if (!open) return null;

  async function handleSubmit(e) {
    e.preventDefault();
    try {
      setSaving(true);
      setError("");
      setStatus("");
      await apiRequest("/api/v1/auth/change-password", {
        method: "POST",
        token,
        body: { current_password: currentPassword, new_password: newPassword },
      });
      setStatus("Password updated successfully.");
      setCurrentPassword("");
      setNewPassword("");
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="cmd-backdrop" role="presentation" onClick={onClose}>
      <div className="cmd-modal" role="dialog" aria-modal="true" aria-label="Change password" style={{ width: "min(420px, 92vw)", padding: 20 }} onClick={(e) => e.stopPropagation()}>
        <div className="card-header">
          <h3 className="card-title"><KeyRound size={15} /> Change Password</h3>
          <button type="button" className="icon-btn" aria-label="Close change password" onClick={onClose}><X size={15} /></button>
        </div>

        {error && <div className="error-banner">{error}</div>}
        {status && <div className="status-row" style={{ marginBottom: 12, color: "var(--good)" }}>{status}</div>}

        <form onSubmit={handleSubmit} style={{ display: "grid", gap: 12 }}>
          <div className="field">
            <label>Current Password</label>
            <input className="input" type="password" value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} required />
          </div>
          <div className="field">
            <label>New Password (min 8 chars)</label>
            <input className="input" type="password" minLength={8} value={newPassword} onChange={(e) => setNewPassword(e.target.value)} required />
          </div>
          <div className="row" style={{ justifyContent: "flex-end" }}>
            <button type="button" className="btn secondary" onClick={onClose}>Cancel</button>
            <button type="submit" className="btn" disabled={saving}>{saving ? "Saving..." : "Update Password"}</button>
          </div>
        </form>
      </div>
    </div>
  );
}

