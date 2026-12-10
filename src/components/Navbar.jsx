import Select from "./Select";
import { useDpi } from "../context/DpiContext";
import { NAMED_DEMO_ATTACKS } from "../engine/simulator";

export default function Navbar({ pages, active, onSelect }) {
  const trace = pages[active][0] === "DFA Trace Demo";
  const { snapshot, running, setRunning, updatePolicy, injectAttack } = useDpi();
  const mode = snapshot.policy.mode;

  const handleModeChange = (e) => {
    const next = e.target.value;
    if (next === "Prevention" || next === "Detection") {
      updatePolicy({ mode: next });
    }
  };

  const handleInject = (e) => {
    const id = e.target.value;
    if (id) {
      injectAttack(id);
      e.target.value = "";
    }
  };

  return (
    <header>
      <strong>DPI-IPS</strong>
      <nav>
        {pages.map(([name], i) => (
          <button
            key={name}
            className={i === active ? "primary" : ""}
            onClick={() => onSelect(i)}
          >
            {i + 1}. {name}
          </button>
        ))}
      </nav>
      <div className="row">
        {!trace && (
          <select defaultValue="" onChange={handleInject} title="Inject a live crafted attack flow">
            <option value="">⚡ Inject demo attack…</option>
            {NAMED_DEMO_ATTACKS.map((a) => (
              <option key={a.id} value={a.id}>
                {a.label}
              </option>
            ))}
          </select>
        )}
        {trace ? (
          <Select options={["Mode: Detection (all-match)"]} disabled />
        ) : (
          <Select
            value={mode}
            onChange={handleModeChange}
            options={[
              { value: "Prevention", label: "Mode: Prevention" },
              { value: "Detection", label: "Mode: Detection" },
            ]}
          />
        )}
        <button
          className="box"
          onClick={() => setRunning((r) => !r)}
          title="Click to pause or resume live packet stream"
        >
          Engine:{" "}
          <span style={{ color: running ? "var(--accent)" : "#f0c24b" }}>
            {running ? "● Running" : "⏸ Paused"}
          </span>
        </button>
      </div>
    </header>
  );
}
