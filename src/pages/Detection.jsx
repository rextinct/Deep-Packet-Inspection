import { useState, useEffect, useMemo } from "react";
import Table from "../components/Table";
import Panel from "../components/Panel";
import Select from "../components/Select";
import { useDpi } from "../context/DpiContext";
import { ATTACK_CATEGORIES } from "../engine/pipeline/verdict";

const SEVERITIES = ["Low", "Medium", "High", "Critical"];

const Detection = () => {
  const {
    snapshot,
    updatePolicy,
    resetPolicy,
    toggleSignature,
    addCustomSignature,
    unblockConnection,
  } = useDpi();

  const [draft, setDraft] = useState(snapshot.policy);
  const [savedToast, setSavedToast] = useState(false);

  // Sync draft when external changes occur (e.g. Navbar mode toggle)
  useEffect(() => {
    setDraft(snapshot.policy);
  }, [snapshot.policy]);

  const [catFilter, setCatFilter] = useState("All");
  const [sevFilter, setSevFilter] = useState("All");
  const [actFilter, setActFilter] = useState("All");
  const [selectedEventId, setSelectedEventId] = useState(null);
  const [sigCatFilter, setSigCatFilter] = useState("All");
  const [sigSearch, setSigSearch] = useState("");

  // Custom signature tester (demonstrates bounded-regex validation rejecting .*)
  const [newPattern, setNewPattern] = useState("");
  const [newIsRegex, setNewIsRegex] = useState(false);
  const [newCat, setNewCat] = useState(ATTACK_CATEGORIES[0]);
  const [newSev, setNewSev] = useState("High");
  const [sigError, setSigError] = useState(null);

  const handleSavePolicy = () => {
    updatePolicy({
      ...draft,
      flowIdleTimeoutSec: Math.max(5, Number(draft.flowIdleTimeoutSec) || 60),
      reorderGapTimeoutMs: Math.max(50, Number(draft.reorderGapTimeoutMs) || 500),
      dfaStateLimit: Math.max(32, Number(draft.dfaStateLimit) || 4096),
    });
    setSavedToast(true);
    setTimeout(() => setSavedToast(false), 1800);
  };

  const handleResetPolicy = () => {
    resetPolicy();
    setSavedToast(true);
    setTimeout(() => setSavedToast(false), 1800);
  };

  const handleAddSignature = (e) => {
    e.preventDefault();
    setSigError(null);
    if (!newPattern.trim()) return;
    const nextNum = snapshot.signatures.length + 1;
    const id = `S-${String(nextNum).padStart(3, "0")}`;
    try {
      addCustomSignature({
        id,
        pattern: newPattern,
        isRegex: newIsRegex,
        category: newCat,
        baseSeverity: newSev,
        protocol: "ANY",
        description: "Custom user-added signature",
      });
      setNewPattern("");
    } catch (err) {
      setSigError(err.message);
    }
  };

  const filteredEvents = useMemo(() => {
    return snapshot.events.filter((ev) => {
      if (catFilter !== "All" && ev.category !== catFilter) return false;
      if (sevFilter !== "All" && ev.severity !== sevFilter) return false;
      if (actFilter !== "All" && ev.action !== actFilter) return false;
      return true;
    });
  }, [snapshot.events, catFilter, sevFilter, actFilter]);

  const selectedEvent = useMemo(() => {
    if (selectedEventId) {
      return snapshot.events.find((e) => e.id === selectedEventId) || filteredEvents[0] || null;
    }
    return filteredEvents[0] || null;
  }, [selectedEventId, snapshot.events, filteredEvents]);

  const filteredSigs = useMemo(() => {
    const q = sigSearch.trim().toLowerCase();
    return snapshot.signatures.filter((s) => {
      if (sigCatFilter !== "All" && s.category !== sigCatFilter) return false;
      if (q && !`${s.id} ${s.pattern} ${s.category} ${s.description}`.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [snapshot.signatures, sigCatFilter, sigSearch]);

  const auto = snapshot.automataStats;

  return (
    <>
      <Panel title="Policy">
        <div className="row">
          <label>
            Mode
            <span className="box">
              <input
                type="radio"
                name="mode"
                checked={draft.mode === "Detection"}
                onChange={() => setDraft({ ...draft, mode: "Detection" })}
              />{" "}
              Detection (alert + forward)
              <br />
              <input
                type="radio"
                name="mode"
                checked={draft.mode === "Prevention"}
                onChange={() => setDraft({ ...draft, mode: "Prevention" })}
              />{" "}
              Prevention (alert + drop)
            </span>
          </label>
          <label>
            Drop threshold
            <Select
              value={draft.dropThreshold}
              onChange={(e) => setDraft({ ...draft, dropThreshold: e.target.value })}
              options={SEVERITIES}
            />
          </label>
          <label>
            Flow idle timeout (s)
            <input
              type="number"
              min="5"
              value={draft.flowIdleTimeoutSec}
              onChange={(e) => setDraft({ ...draft, flowIdleTimeoutSec: e.target.value })}
              style={{ width: 96 }}
            />
          </label>
          <label>
            Reorder gap timeout (ms)
            <input
              type="number"
              min="50"
              value={draft.reorderGapTimeoutMs}
              onChange={(e) => setDraft({ ...draft, reorderGapTimeoutMs: e.target.value })}
              style={{ width: 110 }}
            />
          </label>
          <label>
            Flow table full
            <Select
              value={draft.flowTableFull}
              onChange={(e) => setDraft({ ...draft, flowTableFull: e.target.value })}
              options={["Fail-open", "Fail-closed"]}
            />
          </label>
          <label>
            Checksum validation
            <Select
              value={draft.checksumValidation ? "On" : "Off"}
              onChange={(e) => setDraft({ ...draft, checksumValidation: e.target.value === "On" })}
              options={["On", "Off"]}
            />
          </label>
          <label>
            Fragments
            <Select
              value={draft.fragments}
              onChange={(e) => setDraft({ ...draft, fragments: e.target.value })}
              options={["Forward", "Drop"]}
            />
          </label>
          <label>
            DFA state limit
            <input
              type="number"
              min="32"
              value={draft.dfaStateLimit}
              onChange={(e) => setDraft({ ...draft, dfaStateLimit: e.target.value })}
              style={{ width: 100 }}
              title="Lower this (e.g. to 180) to trigger multi-DFA fallback (k > 1)!"
            />
          </label>
        </div>
        <div className="row">
          <button className="primary" onClick={handleSavePolicy}>
            Save policy
          </button>
          <button onClick={handleResetPolicy}>Reset</button>
          {savedToast && <span className="pill">Policy updated</span>}
        </div>
      </Panel>

      <div className="split">
        <Panel title={`Detection events (${filteredEvents.length})`}>
          <div className="row">
            <Select
              value={catFilter}
              onChange={(e) => setCatFilter(e.target.value)}
              options={[
                { value: "All", label: "Category: All" },
                ...ATTACK_CATEGORIES.map((c) => ({ value: c, label: c })),
              ]}
            />
            <Select
              value={sevFilter}
              onChange={(e) => setSevFilter(e.target.value)}
              options={[
                { value: "All", label: "Severity: All" },
                ...SEVERITIES.map((s) => ({ value: s, label: s })),
              ]}
            />
            <Select
              value={actFilter}
              onChange={(e) => setActFilter(e.target.value)}
              options={[
                { value: "All", label: "Action: All" },
                { value: "Dropped", label: "Dropped" },
                { value: "Alert only", label: "Alert only" },
              ]}
            />
          </div>
          <div className="table-scroll">
            <Table
              head={["Time", "Sig ID", "Category", "Severity", "Flow (5-tuple)", "Offset", "Action"]}
              rows={filteredEvents.slice(0, 30).map((ev) => [
                ev.time,
                <>
                  {ev.sigId}
                  {ev.repeatCount > 1 && <small> ×{ev.repeatCount}</small>}
                </>,
                ev.category,
                <span className={`tag sev-${ev.severity.toLowerCase()}`}>
                  {ev.severity}
                  {ev.escalated ? " ↑" : ""}
                </span>,
                ev.flow,
                ev.offset,
                <span className={ev.action === "Dropped" ? "sev-critical-text" : ""}>{ev.action}</span>,
              ])}
              selectedIndex={filteredEvents.slice(0, 30).findIndex((e) => e.id === selectedEvent?.id)}
              onRowClick={(idx) => setSelectedEventId(filteredEvents[idx]?.id || null)}
              emptyText="No detection events match current filter"
            />
          </div>
          <small>
            One alert per signature per connection, with repeat counter. Severity escalates one tier (↑) if 2+ categories hit in a flow.
          </small>
        </Panel>

        <Panel title={`Blocked connections (${snapshot.blockedConnections.length})`}>
          <div className="table-scroll" style={{ maxHeight: 190 }}>
            <Table
              head={["Connection", "Severity", ""]}
              rows={snapshot.blockedConnections.map((b) => [
                b.endpoints,
                <span className={`tag sev-${b.severity.toLowerCase()}`}>{b.severity}</span>,
                <button onClick={() => unblockConnection(b.key)}>Unblock</button>,
              ])}
              emptyText="No active blocked connections"
            />
          </div>
          <h2>Event detail</h2>
          {selectedEvent ? (
            <div className="detail-box">
              <div className="row">
                <strong>λ(q) = {`{ ${selectedEvent.lambda.join(", ")} }`}</strong>
                <span className={`tag sev-${selectedEvent.severity.toLowerCase()}`}>
                  {selectedEvent.severity}
                  {selectedEvent.escalated ? " (Escalated +1)" : ""}
                </span>
              </div>
              <p>
                <strong>Category:</strong> {selectedEvent.category} ·{" "}
                <strong>Base severity:</strong> {selectedEvent.baseSeverity} ·{" "}
                <strong>Pattern:</strong> <code>{selectedEvent.pattern}</code>
              </p>
              <p>
                <strong>Completing Seq:</strong> {selectedEvent.seq} ·{" "}
                <strong>Normalized offset:</strong> {selectedEvent.offset} ·{" "}
                <strong>Repeats:</strong> {selectedEvent.repeatCount}
              </p>
              {selectedEvent.categoriesInFlow?.length > 1 && (
                <p>
                  <strong>Multi-stage categories in flow:</strong>{" "}
                  {selectedEvent.categoriesInFlow.join(" + ")}
                </p>
              )}
              <small>Normalized payload snippet:</small>
              <pre className="snippet">{selectedEvent.snippet || "(binary / empty)"}</pre>
            </div>
          ) : (
            <div className="chart">Click any detection event to inspect λ(q) and payload snippet</div>
          )}
        </Panel>
      </div>

      <div className="split">
        <Panel title={`Signature rules (${snapshot.signatures.length} total, ${auto.enabledCount} enabled)`}>
          <div className="row">
            <Select
              value={sigCatFilter}
              onChange={(e) => setSigCatFilter(e.target.value)}
              options={[
                { value: "All", label: "Category: All" },
                ...ATTACK_CATEGORIES.map((c) => ({ value: c, label: c })),
              ]}
            />
            <input
              placeholder="Filter rules by ID / pattern"
              value={sigSearch}
              onChange={(e) => setSigSearch(e.target.value)}
            />
          </div>
          <div className="table-scroll" style={{ maxHeight: 300 }}>
            <Table
              head={["ID", "Pattern", "Type", "Category", "Base severity", "Enabled"]}
              rows={filteredSigs.map((s) => [
                s.id,
                <code>{s.pattern}</code>,
                s.isRegex ? "Bounded regex" : "Byte literal",
                s.category,
                <span className={`tag sev-${s.baseSeverity.toLowerCase()}`}>{s.baseSeverity}</span>,
                <input
                  type="checkbox"
                  checked={s.enabled !== false}
                  onChange={(e) => toggleSignature(s.id, e.target.checked)}
                />,
              ])}
            />
          </div>

          <form className="row" onSubmit={handleAddSignature} style={{ marginTop: 6 }}>
            <input
              placeholder="Add pattern (try .* in regex mode to see rejection)"
              value={newPattern}
              onChange={(e) => setNewPattern(e.target.value)}
              style={{ flex: "1 1 200px" }}
            />
            <label style={{ display: "flex", alignItems: "center", gap: 4 }}>
              <input
                type="checkbox"
                checked={newIsRegex}
                onChange={(e) => setNewIsRegex(e.target.checked)}
              />
              Regex
            </label>
            <Select value={newCat} onChange={(e) => setNewCat(e.target.value)} options={ATTACK_CATEGORIES} />
            <Select value={newSev} onChange={(e) => setNewSev(e.target.value)} options={SEVERITIES} />
            <button type="submit" className="primary">
              + Compile rule
            </button>
          </form>
          {sigError && <span className="pill sev-critical">{sigError}</span>}
          <small>
            Categories: SQLi, XSS, directory traversal, FTP brute-force, recon, shellcode/RCE, C2. Toggling any rule recompiles the combined DFA live.
          </small>
        </Panel>

        <Panel title="Automata engine">
          <Table
            rows={[
              ["Combined DFA states |Q|", auto.totalStates.toLocaleString()],
              ["Unminimized subset states", auto.unminimizedStates.toLocaleString()],
              ["Byte equivalence classes", `${auto.equivalenceClasses} / 256`],
              ["Transition table size", `${(auto.transitionTableBytes / 1024).toFixed(1)} KB`],
              ["State limit", auto.stateLimit.toLocaleString()],
              ["Active DFAs (k)", auto.activeDfas],
              [
                "Rules over limit",
                auto.rulesOverLimit.length > 0 ? auto.rulesOverLimit.join(", ") : "none",
              ],
              ["Compile time", `${auto.compileTimeMs} ms`],
            ]}
          />
          <small>
            Tip: Lower <strong>DFA state limit</strong> in Policy (e.g. to 180) and click Save to demonstrate automatic Yu et al. (2006) multi-DFA splitting (k &gt; 1).
          </small>
        </Panel>
      </div>
    </>
  );
};

export default Detection;
