import { useEffect, useState } from "react";
import Panel from "../components/Panel";
import Stats from "../components/Stats";
import Table from "../components/Table";

export default function AttackDemo({ backend, onTracePayload }) {
  const [scenarios, setScenarios] = useState([]);
  const [mode, setMode] = useState("Prevention");
  const [busy, setBusy] = useState("");
  const [results, setResults] = useState([]);
  const [summary, setSummary] = useState(null);
  const [message, setMessage] = useState("");

  useEffect(() => {
    backend.get("/api/demo/scenarios")
      .then(data => setScenarios(data.scenarios || []))
      .catch(error => setMessage(error.message));
  }, [backend]);

  const run = async scenarioId => {
    setBusy(scenarioId);
    setMessage("");
    try {
      const data = await backend.perform("/api/demo/run", { scenario_id: scenarioId, mode });
      setResults(data.results || []);
      setSummary(data.summary || null);
    } catch (error) {
      setMessage(error.message);
    } finally {
      setBusy("");
    }
  };

  const reset = async () => {
    setBusy("reset");
    setMessage("");
    try {
      await backend.perform("/api/demo/reset", {});
      setResults([]);
      setSummary(null);
    } catch (error) {
      setMessage(error.message);
    } finally {
      setBusy("");
    }
  };

  const tracePayload = payload => onTracePayload(payload || "", "HTTP");

  return <>
    <Panel title="Synthetic attack demo controls">
      <div className="row demo-controls">
        <label className="compact-control">Policy
          <select value={mode} onChange={event => setMode(event.target.value)}>
            <option>Prevention</option>
            <option>Detection</option>
          </select>
        </label>
        <button className="primary" disabled={Boolean(busy)} onClick={() => run("all")}>
          {busy === "all" ? "Running all…" : "Run all"}
        </button>
        <button disabled={Boolean(busy)} onClick={reset}>
          {busy === "reset" ? "Resetting…" : "Reset"}
        </button>
      </div>
      {message && <small role="alert">{message}</small>}
    </Panel>

    {summary && <Panel title="Demo summary">
      <Stats items={[
        ["Scenarios passed", `${summary.passed}/${summary.total}`],
        ["Detection rate", `${(summary.detection_rate * 100).toFixed(1)}%`],
        ["False positives", summary.false_positive_flows ?? 0],
        ["Precision", summary.precision ?? 0],
        ["Recall", summary.recall ?? 0],
        ["F1", summary.f1 ?? 0],
      ]} />
    </Panel>}

    <Panel title="Scenarios">
      <div className="demo-scenario-list">
        {scenarios.map(scenario => {
          const result = results.find(item => item.id === scenario.id);
          return <section className="demo-scenario" key={scenario.id}>
            <div className="row demo-scenario-heading">
              <div>
                <h3>{scenario.title}</h3>
                <p>{scenario.what_demonstrates}</p>
              </div>
              <div className="row">
                {result && <span className={`status-badge ${result.status.toLowerCase()}`}>{result.status}</span>}
                <button disabled={Boolean(busy)} onClick={() => run(scenario.id)}>
                  {busy === scenario.id ? "Running…" : "Run"}
                </button>
              </div>
            </div>

            {result && <>
              <div className="row demo-result-meta">
                <span><strong>Expected:</strong> {scenario.expected_sig_ids.join(", ") || "None"}</span>
                <span><strong>Actual:</strong> {result.matched_sig_ids.join(", ") || "None"}</span>
                <span><strong>Severity:</strong> {result.final_severity}</span>
                {result.split_count && <span><strong>{result.split_count}</strong></span>}
              </div>
              <Table head={["Sig ID", "Name / category", "Severity", "Offset"]}
                rows={result.matched_signatures.map(match => {
                  const rule = backend.data?.detection_and_prevention?.signatures?.find(s => s.sig_id === match.sig_id);
                  return [match.sig_id, rule ? `${rule.name} — ${rule.category}` : "—",
                    rule?.base_severity || "—", match.offset ?? "—"];
                })} />
              <div className="demo-timeline">
                {result.packets.map((packet, index) => <div className="demo-step" key={`${packet.seq}-${index}`}>
                  <div className="demo-arrow">
                    {packet.direction === "attacker_to_victim" ? "Attacker → Victim" : "Victim → Attacker"}
                  </div>
                  <code>{packet.payload_preview || `[${packet.kind}]`}</code>
                  <span className={`packet-verdict ${packet.dropped ? "dropped" : "forwarded"}`}>
                    {packet.dropped ? "DROPPED" : "FORWARDED"}
                  </span>
                  {packet.dfa_state !== null && <small>saved q={packet.dfa_state}</small>}
                </div>)}
              </div>
              {result.trace_payload && <button type="button" onClick={() => tracePayload(result.trace_payload)}>
                Trace this payload
              </button>}
            </>}
          </section>;
        })}
      </div>
    </Panel>
  </>;
}
