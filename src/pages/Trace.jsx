import { useEffect, useState } from "react";
import Table from "../components/Table";
import Panel from "../components/Panel";

export default function Trace({ backend, tracePrefill }) {
  const [payload, setPayload] = useState("");
  const [protocol, setProtocol] = useState("HTTP");
  const [normalize, setNormalize] = useState(true);
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  useEffect(() => {
    if (!tracePrefill) return;
    setPayload(tracePrefill.payload || "");
    setProtocol(tracePrefill.protocol || "HTTP");
  }, [tracePrefill]);

  const runTrace = async event => {
    event.preventDefault();
    setBusy(true);
    setMessage("");
    try {
      setResult(await backend.perform("/api/dfa/trace", { payload, protocol, normalize }));
    } catch (error) {
      setMessage(error.message);
    } finally {
      setBusy(false);
    }
  };

  return <>
    <Panel title="DFA trace input">
      <form className="trace-form" onSubmit={runTrace}>
        <label>Payload
          <textarea value={payload} onChange={event => setPayload(event.target.value)} rows="4"
            placeholder="Enter payload bytes as text" />
        </label>
        <div className="row">
          <label>Protocol
            <select value={protocol} onChange={event => setProtocol(event.target.value)}>
              {["HTTP", "FTP", "DNS", "TELNET", "RAW"].map(value => <option key={value}>{value}</option>)}
            </select>
          </label>
          <label className="check-control">
            <input type="checkbox" checked={normalize} onChange={event => setNormalize(event.target.checked)} />
            Normalize before scan
          </label>
          <button className="primary" disabled={busy}>{busy ? "Tracing…" : "Trace payload"}</button>
        </div>
      </form>
      {message && <small role="alert">{message}</small>}
    </Panel>
    {result && <>
      <Panel title="Normalization and matches">
        <p><strong>Normalized input:</strong> <code className="wrapped-code">{result.normalized_input}</code></p>
        <p><strong>Final DFA state:</strong> {result.final_state}</p>
        <Table head={["Sig ID", "Name", "Category", "Severity", "CVSS", "Offset"]}
          rows={result.matched_rules.map(rule => [
            rule.sig_id, rule.name, rule.category, rule.base_severity, rule.cvss_score, rule.offset,
          ])} />
      </Panel>
      <Panel title={`DFA transitions (${result.steps.length} bytes)`}>
        <div className="transition-strip">
          {result.steps.map((step, index) => <div className={`transition-step ${step.is_accepting ? "accepting" : ""}`}
            key={`${step.offset}-${index}`}>
            <strong>q{step.prev_state} → q{step.next_state}</strong>
            <span>offset {step.offset} · {step.byte_hex}</span>
            <code>{step.char}</code>
            <small>{step.is_accepting ? "Accepting" : "Non-accepting"}</small>
            {step.matched_signatures?.length > 0 && <small>{step.matched_signatures.join(", ")}</small>}
          </div>)}
        </div>
        <Table head={["Offset", "Byte hex", "Character", "Previous state", "Next state", "Accepting", "Matched signatures"]}
          rows={result.steps.map(step => [
            step.offset, step.byte_hex, step.char, step.prev_state, step.next_state,
            step.is_accepting ? "Yes" : "No", step.matched_signatures?.join(", ") || "—",
          ])} />
      </Panel>
    </>}
  </>;
}
