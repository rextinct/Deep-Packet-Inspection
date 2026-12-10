import { useEffect, useState } from "react";

export default function Navbar({ pages, active, onSelect, backend }) {
  const [interfaces, setInterfaces] = useState([]);
  const [selectedInterface, setSelectedInterface] = useState("all");
  const [busy, setBusy] = useState(false);
  const mode = backend.data?.policy?.mode || "";
  const engineStatus = backend.data?.engine?.status || "Unknown";

  useEffect(() => {
    let activeRequest = true;
    backend.get("/api/interfaces").then(result => {
      if (!activeRequest) return;
      const items = result.interfaces || [];
      setInterfaces(items);
      if (items.length && !items.some(item => item.name === selectedInterface)) {
        setSelectedInterface(items[0].name);
      }
    }).catch(requestError => backend.setError(requestError.message));
    return () => { activeRequest = false; };
  }, [backend.get]);

  const setMode = async event => {
    try {
      await backend.perform("/api/policy", { mode: event.target.value });
    } catch (requestError) {
      backend.setError(requestError.message);
    }
  };

  const toggleCapture = async () => {
    setBusy(true);
    try {
      await backend.perform("/api/capture", engineStatus === "Running"
        ? { action: "stop" }
        : { action: "start", iface_primary: selectedInterface });
    } catch (requestError) {
      backend.setError(requestError.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <header>
      <strong>DPI-IPS</strong>
      <nav>
        {pages.map(([name], i) => (
          <button key={name} className={i === active ? "primary" : ""} onClick={() => onSelect(i)}>{i + 1}. {name}</button>
        ))}
      </nav>
      <div className="row">
        <label className="compact-control">Mode
          <select value={mode} onChange={setMode} disabled={!backend.data?.policy}>
            {!mode && <option value="">Loading…</option>}
            <option value="Prevention">Prevention</option>
            <option value="Detection">Detection</option>
          </select>
        </label>
        <label className="compact-control">Interface
          <select value={selectedInterface} onChange={event => setSelectedInterface(event.target.value)}>
            {interfaces.length === 0 && <option value="all">all</option>}
            {interfaces.map(item => <option key={item.name} value={item.name}>{item.description || item.name}</option>)}
          </select>
        </label>
        <button onClick={toggleCapture} disabled={busy || engineStatus === "Unknown"}>
          {busy ? "Working…" : engineStatus === "Running" ? "Stop capture" : "Start capture"}
        </button>
        <span className={`box engine-status ${engineStatus === "Running" ? "is-running" : ""}`}>
          Engine: {engineStatus} · {backend.connection}
        </span>
      </div>
    </header>
  );
}
