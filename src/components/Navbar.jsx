import Select from "./Select";

export default function Navbar({ pages, active, onSelect }) {
  const trace = pages[active][0] === "DFA Trace Demo";

  return (
    <header>
      <strong>DPI-IPS</strong>
      <nav>
        {pages.map(([name], i) => (
          <button key={name} className={i === active ? "primary" : ""} onClick={() => onSelect(i)}>{i + 1}. {name}</button>
        ))}
      </nav>
      <div className="row">
        <Select key={trace ? "trace" : "mode"} options={trace ? ["Mode: Detection (all-match)"] : ["Mode: Prevention", "Mode: Detection"]} />
        <span className="box">Engine: ● Running</span>
      </div>
    </header>
  );
}
