import { useEffect, useState } from "react";
import Table from "../components/Table";
import Panel from "../components/Panel";

const boolField = (label, field, policy, onChange) => (
  <label className="check-control" key={field}>
    <input type="checkbox" checked={Boolean(policy[field])}
      onChange={event => onChange(field, event.target.checked)} />
    {label}
  </label>
);

export default function Detection({ backend }) {
  const policy = backend.data?.policy;
  const signatures = backend.data?.detection_and_prevention?.signatures || [];
  const alerts = backend.data?.detection_and_prevention?.alerts || [];
  const [draft, setDraft] = useState({});
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [form, setForm] = useState({
    sig_id: "", name: "", category: "", base_severity: "High",
    cvss_score: "5", pattern: "", protocol: "ANY",
  });
  const [formBusy, setFormBusy] = useState(false);
  const [formMessage, setFormMessage] = useState("");

  useEffect(() => {
    if (policy && !dirty) setDraft(policy);
  }, [policy, dirty]);

  const changePolicy = (field, value) => {
    setDraft(current => ({ ...current, [field]: value }));
    setDirty(true);
  };

  const savePolicy = async () => {
    if (!policy) return;
    setSaving(true);
    try {
      const result = await backend.perform("/api/policy", {
        drop_threshold: draft.drop_threshold,
        halt_on_drop: draft.halt_on_drop,
        validate_checksums: draft.validate_checksums,
        drop_ipv4_fragments: draft.drop_ipv4_fragments,
        idle_timeout_sec: Number(draft.idle_timeout_sec),
        reorder_timeout_sec: Number(draft.reorder_timeout_sec),
        fail_closed: draft.fail_closed,
      });
      setDraft(result.policy);
      setDirty(false);
    } catch (error) {
      backend.setError(error.message);
    } finally {
      setSaving(false);
    }
  };

  const addSignature = async event => {
    event.preventDefault();
    setFormBusy(true);
    setFormMessage("");
    try {
      await backend.perform("/api/signatures", {
        ...form,
        cvss_score: Number(form.cvss_score),
      });
      setFormMessage("Signature compiled and loaded.");
      setForm({ sig_id: "", name: "", category: "", base_severity: "High", cvss_score: "5", pattern: "", protocol: "ANY" });
    } catch (error) {
      setFormMessage(error.message);
    } finally {
      setFormBusy(false);
    }
  };

  return <>
    <Panel title="Policy">
      {policy ? <>
      <div className="policy-grid">
        <label>Drop threshold
          <select value={draft.drop_threshold ?? policy.drop_threshold} onChange={event => changePolicy("drop_threshold", event.target.value)}>
            {["Low", "Medium", "High", "Critical"].map(value => <option key={value}>{value}</option>)}
          </select>
        </label>
        <label>Flow idle timeout (sec)
          <input type="number" min="0" step="1" value={draft.idle_timeout_sec ?? policy.idle_timeout_sec}
            onChange={event => changePolicy("idle_timeout_sec", event.target.value)} />
        </label>
        <label>Reorder gap timeout (sec)
          <input type="number" min="0" step="0.1" value={draft.reorder_timeout_sec ?? policy.reorder_timeout_sec}
            onChange={event => changePolicy("reorder_timeout_sec", event.target.value)} />
        </label>
        {boolField("Halt on drop", "halt_on_drop", draft, changePolicy)}
        {boolField("Validate checksums", "validate_checksums", draft, changePolicy)}
        {boolField("Drop IPv4 fragments", "drop_ipv4_fragments", draft, changePolicy)}
        {boolField("Fail closed", "fail_closed", draft, changePolicy)}
      </div>
      <div className="row">
        <button className="primary" onClick={savePolicy} disabled={saving}>{saving ? "Saving…" : "Save policy"}</button>
        <button onClick={() => { setDraft(policy); setDirty(false); }}>Reset</button>
      </div>
      </> : <small>Waiting for policy data from the backend…</small>}
    </Panel>
    <div className="split">
      <Panel title="Detection events">
        <div className="table-scroll">
          <Table head={["Time", "Connection", "Source", "Destination", "Sig ID", "Signature", "Category", "Base severity", "Running severity", "CVSS", "Action", "Repeats"]}
            rows={alerts.map(alert => [
              alert.time, alert.conn_id, alert.src, alert.dst, alert.sig_id, alert.signature_name,
              alert.category, alert.base_severity, alert.running_severity, alert.cvss, alert.action, alert.repeat_count,
            ])} />
        </div>
      </Panel>
      <Panel title="Loaded signatures">
        <div className="table-scroll">
          <Table head={["ID", "Name", "Pattern", "Category", "Severity", "CVSS", "Protocol"]}
            rows={signatures.map(rule => [
              rule.sig_id, rule.name, rule.pattern, rule.category, rule.base_severity, rule.cvss_score, rule.protocol,
            ])} />
        </div>
      </Panel>
    </div>
    <Panel title="Add signature">
      <form className="signature-form" onSubmit={addSignature}>
        <label>Signature ID<input required value={form.sig_id} onChange={event => setForm({ ...form, sig_id: event.target.value })} /></label>
        <label>Name<input required value={form.name} onChange={event => setForm({ ...form, name: event.target.value })} /></label>
        <label>Category<input required value={form.category} onChange={event => setForm({ ...form, category: event.target.value })} /></label>
        <label>Base severity
          <select value={form.base_severity} onChange={event => setForm({ ...form, base_severity: event.target.value })}>
            {["Low", "Medium", "High", "Critical"].map(value => <option key={value}>{value}</option>)}
          </select>
        </label>
        <label>CVSS score<input required type="number" min="0" max="10" step="0.1" value={form.cvss_score}
          onChange={event => setForm({ ...form, cvss_score: event.target.value })} /></label>
        <label>Protocol<input required value={form.protocol} onChange={event => setForm({ ...form, protocol: event.target.value })} /></label>
        <label className="form-wide">Pattern<input required value={form.pattern} onChange={event => setForm({ ...form, pattern: event.target.value })} /></label>
        <button className="primary" disabled={formBusy}>{formBusy ? "Compiling…" : "Add Signature"}</button>
        {formMessage && <small role="status">{formMessage}</small>}
      </form>
    </Panel>
  </>;
}
