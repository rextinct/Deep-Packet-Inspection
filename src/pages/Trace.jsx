import { useState, useMemo, useEffect } from "react";
import Table from "../components/Table";
import Panel from "../components/Panel";
import Select from "../components/Select";
import { buildDfaTrace } from "../engine/automata/compiler";
import { SEVERITY_RANK, computeRunningSeverity } from "../engine/pipeline/verdict";

const PRESETS = [
  {
    id: "traversal",
    name: "Directory Traversal (/../etc)",
    payload: "/../etc",
    segmentBreakAt: null,
    signatures: [
      { id: "S-001", pattern: "../", isRegex: false, category: "Directory traversal", baseSeverity: "High", enabled: true },
      { id: "S-002", pattern: "/etc", isRegex: false, category: "Directory traversal", baseSeverity: "High", enabled: true },
    ],
  },
  {
    id: "figure4",
    name: "Paper Fig. 4 — Overlapping Rules (UNION SELECT / SELECT / DROP)",
    payload: "UNION SELECT DROP",
    segmentBreakAt: null,
    signatures: [
      { id: "R-101", pattern: "DROP", isRegex: false, category: "Reconnaissance", baseSeverity: "Low", enabled: true },
      { id: "R-102", pattern: "SELECT", isRegex: false, category: "SQL injection", baseSeverity: "High", enabled: true },
      { id: "R-103", pattern: "UNION SELECT", isRegex: false, category: "SQL injection", baseSeverity: "High", enabled: true },
    ],
  },
  {
    id: "figure2",
    name: "Paper Fig. 2 — Cross-Packet Split XSS (<scr | ipt>)",
    payload: "<script>",
    segmentBreakAt: 4,
    signatures: [
      { id: "S-009", pattern: "<script>", isRegex: false, category: "Cross-site scripting (XSS)", baseSeverity: "Medium", enabled: true },
    ],
  },
];

const Trace = () => {
  const [presetId, setPresetId] = useState("traversal");
  const [customPayload, setCustomPayload] = useState("/../etc");
  const [step, setStep] = useState(0);
  const [autoPlaying, setAutoPlaying] = useState(false);

  const preset = PRESETS.find((p) => p.id === presetId) || PRESETS[0];

  const handlePresetChange = (id) => {
    const next = PRESETS.find((p) => p.id === id) || PRESETS[0];
    setPresetId(id);
    setCustomPayload(next.payload);
    setStep(0);
    setAutoPlaying(false);
  };

  const trace = useMemo(
    () => buildDfaTrace(preset.signatures, customPayload),
    [preset, customPayload]
  );

  const totalSteps = trace.steps.length - 1;
  const safeStep = Math.min(step, totalSteps);
  const current = trace.steps[safeStep];

  useEffect(() => {
    if (!autoPlaying) return;
    if (safeStep >= totalSteps) {
      setAutoPlaying(false);
      return;
    }
    const t = setTimeout(() => setStep((s) => Math.min(totalSteps, s + 1)), 650);
    return () => clearTimeout(t);
  }, [autoPlaying, safeStep, totalSteps]);

  // Unique states visited along this trace path (plus start state) so the state chain is crystal clear
  const pathNodes = useMemo(() => {
    return trace.steps.map((st, idx) => ({
      idx,
      byteChar: st.byteChar,
      state: st.state,
      label: st.stateLabel,
      isAccepting: st.isAccepting,
      lambda: st.lambda,
    }));
  }, [trace]);

  // Accumulated detection events up to current step
  const eventsSoFar = useMemo(() => {
    const list = [];
    const sigById = new Map(preset.signatures.map((s) => [s.id, s]));
    const categoriesSeen = new Set();
    let maxBase = 0;

    for (let i = 1; i <= safeStep; i++) {
      const s = trace.steps[i];
      if (s.isAccepting && s.lambda.length > 0) {
        for (const sid of s.lambda) {
          const rule = sigById.get(sid);
          if (rule) {
            categoriesSeen.add(rule.category);
            maxBase = Math.max(maxBase, SEVERITY_RANK[rule.baseSeverity] || 1);
          }
        }
        const running = computeRunningSeverity(maxBase, categoriesSeen.size);
        list.push({
          step: i,
          offset: i - 1,
          state: s.state,
          lambda: s.lambda,
          details: s.lambda.map((id) => {
            const r = sigById.get(id);
            return r ? `${r.id} (${r.category}, ${r.baseSeverity})` : id;
          }),
          runningSeverity: running?.severity || "Low",
          escalated: running?.escalated || false,
        });
      }
    }
    return { list, categoriesSeen, maxBase };
  }, [trace, safeStep, preset]);

  const runningSummary = computeRunningSeverity(
    eventsSoFar.maxBase,
    eventsSoFar.categoriesSeen.size
  );

  return (
    <>
      <Panel title="Scenario">
        <div className="row">
          <Select
            value={presetId}
            onChange={(e) => handlePresetChange(e.target.value)}
            options={PRESETS.map((p) => ({ value: p.id, label: p.name }))}
          />
          <label style={{ display: "flex", alignItems: "center", gap: 6 }}>
            Payload:
            <input
              value={customPayload}
              onChange={(e) => {
                setCustomPayload(e.target.value);
                setStep(0);
                setAutoPlaying(false);
              }}
              style={{ fontFamily: "monospace", minWidth: 200 }}
            />
          </label>
        </div>
        <p>
          <strong>Signatures:</strong>{" "}
          {preset.signatures.map((s, i) => (
            <span key={s.id}>
              {i > 0 && ", "}
              {s.id} <code>{s.pattern}</code> ({s.category}, {s.baseSeverity})
            </span>
          ))}
          . <strong>Compiled minimized DFA:</strong> |Q| = {trace.dfa.numStates} states,{" "}
          {trace.dfa.numClasses} byte-equivalence classes.
        </p>
        <small>
          One combined DFA scans the stream one byte at a time in O(1) per byte with zero backtracking. Press Next byte or Auto-play to trace δ(q, a).
        </small>
        <div className="row">
          <button
            disabled={safeStep === 0}
            onClick={() => {
              setAutoPlaying(false);
              setStep((s) => Math.max(0, s - 1));
            }}
          >
            ◀ Back
          </button>
          <button
            className="primary"
            disabled={safeStep >= totalSteps}
            onClick={() => {
              setAutoPlaying(false);
              setStep((s) => Math.min(totalSteps, s + 1));
            }}
          >
            Next byte ▶
          </button>
          <button
            onClick={() => {
              if (safeStep >= totalSteps) setStep(0);
              setAutoPlaying((a) => !a);
            }}
          >
            {autoPlaying ? "Pause ⏸" : "Auto-play ⏩"}
          </button>
          <button
            onClick={() => {
              setAutoPlaying(false);
              setStep(0);
            }}
          >
            Reset
          </button>
          <strong>
            Step {safeStep} / {totalSteps}
          </strong>
        </div>
      </Panel>

      <Panel title="Payload stream">
        <div className="row bytes">
          {trace.bytes.map((b, i) => {
            const idx = i + 1;
            const cls = idx < safeStep ? "read" : idx === safeStep ? "now" : "unread";
            const isSegBreak = preset.segmentBreakAt && i === preset.segmentBreakAt;
            return (
              <div key={i} className="row" style={{ gap: 6 }}>
                {isSegBreak && (
                  <span className="seg-divider" title="TCP Segment boundary — DFA state persists!">
                    TCP Seg 1 | Seg 2
                  </span>
                )}
                <span className={cls} onClick={() => setStep(idx)} style={{ cursor: "pointer" }}>
                  {b === " " ? "␣" : b}
                  <small>{idx}</small>
                </span>
              </div>
            );
          })}
        </div>
        <small>
          Solid = already read, highlighted = byte being read now, dashed = not read yet. Click any byte to jump to that step.
        </small>
      </Panel>

      <Panel title="Combined DFA state trace">
        <div className="row states">
          {pathNodes.map((node, i) => {
            const isNow = i === safeStep;
            const isVisited = i < safeStep;
            const cls = [
              isNow ? "now" : isVisited ? "visited" : "",
              node.isAccepting ? "accept" : "",
            ]
              .filter(Boolean)
              .join(" ");
            return (
              <div className="row" key={i} style={{ gap: 6 }}>
                {i > 0 && (
                  <span className={`edge-label ${isNow ? "edge-now" : ""}`}>
                    —{node.byteChar === " " ? "␣" : node.byteChar}→
                  </span>
                )}
                <span
                  className={`state-circle ${cls}`}
                  onClick={() => setStep(i)}
                  style={{ cursor: "pointer" }}
                  title={`Click to jump to step ${i}`}
                >
                  {`q${node.state}\n{${node.label}}`}
                </span>
              </div>
            );
          })}
        </div>
        <small>
          Double border = accepting state (q ∈ F, a signature just completed). Each state represents the set of partial matches still alive without backtracking.
        </small>
      </Panel>

      <div className="grid">
        <Panel title="Current step">
          <Table
            rows={[
              [
                "Byte read",
                current.byteChar ? `'${current.byteChar}' (${current.byteHex})` : "—",
              ],
              [
                "Transition",
                current.prevState === null
                  ? `q = s = q${current.state}`
                  : `δ(q${current.prevState}, '${current.byteChar}') = q${current.state}`,
              ],
              ["State means", `{ ${current.stateLabel} }`],
              [
                "Accepting (q ∈ F)?",
                current.isAccepting ? (
                  <strong style={{ color: "var(--accent)" }}>Yes (q ∈ F)</strong>
                ) : (
                  "No"
                ),
              ],
              [
                "λ(q)",
                current.lambda.length > 0 ? `{ ${current.lambda.join(", ")} }` : "—",
              ],
            ]}
          />
          <small>
            {current.prevState === null
              ? "Start state s. No part of any signature has been seen yet."
              : current.isAccepting
              ? `Accepting state reached! All-match mode emits λ(q${current.state}) and continues scanning from q${current.state} without resetting.`
              : `Deterministic O(1) transition completed. Current state q${current.state} preserves all live partial prefixes.`}
          </small>
        </Panel>

        <Panel title="Detection events & verdict">
          {eventsSoFar.list.length === 0 ? (
            <div className="box">No events yet</div>
          ) : (
            <Table
              head={["Step", "State", "Matched λ(q)", "Severity"]}
              rows={eventsSoFar.list.map((ev) => [
                ev.step,
                `q${ev.state}`,
                ev.details.join("; "),
                <span className={`tag sev-${ev.runningSeverity.toLowerCase()}`}>
                  {ev.runningSeverity}
                  {ev.escalated ? " ↑" : ""}
                </span>,
              ])}
            />
          )}
          <p>
            <strong>Verdict:</strong>{" "}
            {eventsSoFar.list.length > 0 ? (
              <>
                Signature matched — Running severity:{" "}
                <strong>
                  {runningSummary.severity}
                  {runningSummary.escalated ? " (Escalated +1 for multi-category)" : ""}
                </strong>
                .{" "}
                {safeStep < totalSteps
                  ? "All-match mode continues scanning remaining bytes."
                  : "Stream scan complete."}
              </>
            ) : safeStep >= totalSteps ? (
              "No Known Signature Detected (Unflagged). Note: Unflagged ≠ safe."
            ) : (
              "Scanning. No match yet."
            )}
          </p>
        </Panel>
      </div>
    </>
  );
};

export default Trace;
