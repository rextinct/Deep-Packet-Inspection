import { useEffect, useMemo, useState } from "react";
import Table from "../components/Table";
import Panel from "../components/Panel";
import Chart from "../components/Chart";
import Stats from "../components/Stats";

const EMPTY_ROWS = [];
const number = value => value == null ? "—" : Number(value).toLocaleString(undefined, { maximumFractionDigits: 2 });

export default function Traffic({ backend }) {
  const data = backend.data;
  const [protocol, setProtocol] = useState("All");
  const [status, setStatus] = useState("All");
  const [search, setSearch] = useState("");
  const [paused, setPaused] = useState(false);
  const [frozenRows, setFrozenRows] = useState([]);
  const [selectedFlow, setSelectedFlow] = useState(null);
  const [flowLoading, setFlowLoading] = useState(false);
  const liveRows = data?.live_traffic || EMPTY_ROWS;

  useEffect(() => {
    if (!paused) setFrozenRows(liveRows);
  }, [liveRows, paused]);

  const protocols = useMemo(() => ["All", ...new Set(liveRows.flatMap(row =>
    [row.proto, row.l7].filter(Boolean)))], [liveRows]);
  const statuses = useMemo(() => ["All", ...new Set(liveRows.map(row => row.status).filter(Boolean))], [liveRows]);
  const sourceRows = paused ? frozenRows : liveRows;
  const searchTerms = search.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const rows = sourceRows
    .filter(row => (protocol === "All" || row.proto === protocol || row.l7 === protocol)
      && (status === "All" || row.status === status)
      && searchTerms.every(term => `${row.src || ""} ${row.dst || ""}`.toLowerCase().includes(term)))
    .map((row, index) => ({
      key: `${row.conn_id || "packet"}-${row.timestamp || row.time}-${row.src}-${row.dst}-${index}`,
      packet: row,
      cells: [row.time, row.src, row.dst, row.proto, row.l7, row.status, row.action],
    }));

  const openFlow = async row => {
    if (!row.packet?.conn_id) return;
    const cached = data?.flows?.filter(flow => flow.conn_id === row.packet.conn_id) || [];
    if (cached.length) {
      setSelectedFlow({ conn_id: row.packet.conn_id, directions: cached });
      return;
    }
    setFlowLoading(true);
    try {
      setSelectedFlow(await backend.get(`/api/flows/${encodeURIComponent(row.packet.conn_id)}`));
    } catch {
      setSelectedFlow(null);
    } finally {
      setFlowLoading(false);
    }
  };

  const summary = data?.summary || {};
  const kpis = data?.kpis || {};

  return <>
    <Stats items={[
      ["Packets / sec", number(kpis.packets_per_sec)],
      ["Throughput (Mbps)", number(kpis.throughput_mbps)],
      ["Active flows", number(kpis.active_flows)],
      ["Uninspected (encrypted)", number(kpis.uninspected_encrypted)],
      ["Dropped", number(kpis.dropped)],
    ]} />
    <div className="split">
      <Panel title="Live traffic">
        <div className="row">
          <label className="compact-control">Protocol
            <select value={protocol} onChange={event => setProtocol(event.target.value)}>
              {protocols.map(item => <option key={item}>{item}</option>)}
            </select>
          </label>
          <label className="compact-control">Status
            <select value={status} onChange={event => setStatus(event.target.value)}>
              {statuses.map(item => <option key={item}>{item}</option>)}
            </select>
          </label>
          <input type="search" value={search} onChange={event => setSearch(event.target.value)}
            placeholder="Search IP / port" aria-label="Search IP / port" />
          {search && <button type="button" onClick={() => setSearch("")}>Clear</button>}
          <button onClick={() => setPaused(value => !value)}>{paused ? "Resume ▶" : "Pause ⏸"}</button>
          {paused && <small>Table updates paused locally; backend capture continues.</small>}
          <small className="filter-count">Showing {rows.length} of {sourceRows.length} recent packets</small>
        </div>
        <div className="live-traffic-scroll">
          <Table head={["Time", "Source IP:port", "Destination IP:port", "Proto", "L7", "Status", "Action"]}
            rows={rows} onRowClick={openFlow} emptyText="No packets match the current filters." />
        </div>
        <small>Unflagged traffic has not matched a loaded signature; it is not a safety verdict.</small>
      </Panel>
      <Panel title="Summary">
        <Table head={["Inspection coverage", "Count"]} rows={[
          ["Inspected (plaintext)", number(summary.inspected_plaintext)],
          ["Uninspected (TLS/SSH)", number(summary.uninspected_tls_ssh)],
          ["Forwarded, not inspected", number(summary.forwarded_not_inspected)],
          ["Integrity-check drops", number(summary.integrity_check_drops)],
        ]} />
        <h3>Protocol breakdown</h3>
        <div className="grid chart-pair">
          <div><small>Layer 4</small><Chart data={summary.l4_breakdown} /></div>
          <div><small>Layer 7</small><Chart data={summary.l7_breakdown} /></div>
        </div>
      </Panel>
    </div>
    <div className="grid">
      <Panel title="Traffic over time">
        <Chart type="lines" data={data?.traffic_over_time || []} />
      </Panel>
      <Panel title="Top talkers">
        <h3>Source IPs</h3>
        <Chart data={data?.top_talkers?.source_ips || []} labelKey="ip" valueKey="packets" />
        <h3>Destination ports</h3>
        <Chart data={data?.top_talkers?.destination_ports || []} labelKey="port" valueKey="packets" />
      </Panel>
    </div>
    {(selectedFlow || flowLoading) && <div className="modal-backdrop" onClick={() => setSelectedFlow(null)}>
      <section className="flow-modal" role="dialog" aria-modal="true" aria-labelledby="flow-title"
        onClick={event => event.stopPropagation()}>
        <div className="row modal-heading">
          <h2 id="flow-title">Flow detail {selectedFlow?.conn_id || ""}</h2>
          <button onClick={() => setSelectedFlow(null)}>Close</button>
        </div>
        {flowLoading ? <p>Loading flow…</p> : (selectedFlow?.directions || []).length
          ? <Table head={["5-tuple", "Direction", "DFA state", "Expected TCP seq", "Reorder segments", "Reorder bytes"]}
              rows={selectedFlow.directions.map((flow, index) => [
                flow.five_tuple || `${flow.protocol} ${flow.src} → ${flow.dst}`,
                index === 0 ? "Forward" : "Reverse",
                flow.dfa_state,
                flow.next_expected_seq ?? "—",
                flow.reorder_buffer_segments,
                flow.reorder_buffer_bytes,
              ])} />
          : <p>No current flow details are available for this connection.</p>}
      </section>
    </div>}
  </>;
}
