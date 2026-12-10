import { useState, useMemo, useRef } from "react";
import Table from "../components/Table";
import Panel from "../components/Panel";
import Select from "../components/Select";
import Stats from "../components/Stats";
import { DualLineChart, HorizontalBarChart } from "../components/Charts";
import { useDpi } from "../context/DpiContext";

const Traffic = () => {
  const { snapshot, running, setRunning, getFlowDetail, replayPcapFile, statusMessage } = useDpi();
  const [protoFilter, setProtoFilter] = useState("All");
  const [statusFilter, setStatusFilter] = useState("All");
  const [search, setSearch] = useState("");
  const [selectedConnKey, setSelectedConnKey] = useState(null);
  const [pcapError, setPcapError] = useState(null);
  const fileInputRef = useRef(null);

  const filteredTraffic = useMemo(() => {
    const q = search.trim().toLowerCase();
    return snapshot.trafficLog.filter((row) => {
      if (protoFilter !== "All" && row.proto !== protoFilter && row.l7 !== protoFilter) return false;
      if (statusFilter !== "All" && !row.status.toLowerCase().includes(statusFilter.toLowerCase())) {
        return false;
      }
      if (q && !`${row.src} ${row.dst} ${row.proto} ${row.l7}`.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [snapshot.trafficLog, protoFilter, statusFilter, search]);

  const selectedFlowDetail = useMemo(
    () => (selectedConnKey ? getFlowDetail(selectedConnKey) : null),
    [selectedConnKey, getFlowDetail, snapshot]
  );

  const handlePcapUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setPcapError(null);
    try {
      await replayPcapFile(file);
    } catch (err) {
      setPcapError(err.message);
    }
    e.target.value = "";
  };

  const protoChartItems = Object.entries(snapshot.protocolCounts).map(([label, value]) => ({
    label,
    value,
    color: label === "HTTPS" || label === "SSH" ? "#58b7ff" : "#34d27b",
  }));

  const talkerChartItems = snapshot.topTalkers.map((t) => ({
    label: `${t.ip} (:${t.topPort || "—"})`,
    value: t.packets,
    color: "#34d27b",
  }));

  return (
    <>
      <Stats
        items={[
          ["Packets / sec", snapshot.stats.pps.toLocaleString()],
          ["Throughput (Mbps)", snapshot.stats.mbps.toFixed(2)],
          ["Active flows", snapshot.stats.activeFlows.toLocaleString()],
          ["Uninspected (encrypted)", snapshot.stats.uninspectedFlows.toLocaleString()],
          ["Dropped", snapshot.stats.droppedPackets.toLocaleString()],
        ]}
      />

      {(statusMessage || pcapError) && (
        <div className="row">
          {statusMessage && <span className="pill">{statusMessage}</span>}
          {pcapError && <span className="pill sev-critical">{pcapError}</span>}
        </div>
      )}

      <div className="split">
        <Panel title="Live traffic">
          <div className="row">
            <Select
              value={protoFilter}
              onChange={(e) => setProtoFilter(e.target.value)}
              options={[
                { value: "All", label: "Protocol: All" },
                { value: "TCP", label: "Protocol: TCP" },
                { value: "UDP", label: "Protocol: UDP" },
                { value: "HTTP", label: "L7: HTTP" },
                { value: "HTTPS", label: "L7: HTTPS/TLS" },
                { value: "DNS", label: "L7: DNS" },
                { value: "FTP", label: "L7: FTP" },
                { value: "SSH", label: "L7: SSH" },
              ]}
            />
            <Select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              options={[
                { value: "All", label: "Status: All" },
                { value: "Matched", label: "Status: Matched" },
                { value: "Unflagged", label: "Status: Unflagged" },
                { value: "Uninspected", label: "Status: Uninspected" },
                { value: "Buffered", label: "Status: Buffered (OOO)" },
                { value: "Integrity", label: "Status: Integrity drop" },
                { value: "Blocked", label: "Status: Blocked" },
              ]}
            />
            <input
              placeholder="Search IP / port"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <button onClick={() => setRunning((r) => !r)}>
              {running ? "Pause ⏸" : "Resume ▶"}
            </button>
            <input
              ref={fileInputRef}
              type="file"
              accept=".pcap"
              style={{ display: "none" }}
              onChange={handlePcapUpload}
            />
            <button onClick={() => fileInputRef.current?.click()} title="Replay a real Wireshark .pcap capture">
              Replay .pcap ⤒
            </button>
          </div>
          <div className="table-scroll">
            <Table
              head={["Time", "Source IP:port", "Destination IP:port", "Proto", "L7", "Status", "Action"]}
              rows={filteredTraffic.slice(0, 25).map((r) => [
                r.time,
                r.src,
                r.dst,
                r.proto,
                r.l7,
                <span className={`tag status-${r.status.toLowerCase().split(" ")[0]}`}>{r.status}</span>,
                <span className={r.action === "Dropped" ? "sev-critical-text" : ""}>{r.action}</span>,
              ])}
              selectedIndex={filteredTraffic.slice(0, 25).findIndex((r) => r.connKey && r.connKey === selectedConnKey)}
              onRowClick={(idx) => {
                const row = filteredTraffic[idx];
                if (row?.connKey) setSelectedConnKey(row.connKey);
              }}
              emptyText="No traffic matches current filter"
            />
          </div>
          <small>Row click opens flow detail (5-tuple, directions, DFA state, reorder buffer). Unflagged ≠ safe.</small>
        </Panel>

        <Panel title="Summary">
          <Table
            head={["Inspection coverage", "Count"]}
            rows={[
              ["Inspected (plaintext)", snapshot.coverage.inspectedPlaintext.toLocaleString()],
              ["Uninspected (TLS/SSH)", snapshot.coverage.uninspectedEncrypted.toLocaleString()],
              [
                "Forwarded, not inspected (IPv6, ICMP, ARP, fragments)",
                snapshot.coverage.passthroughNonInspected.toLocaleString(),
              ],
              ["Integrity-check drops", snapshot.coverage.integrityDrops.toLocaleString()],
            ]}
          />
          <HorizontalBarChart items={protoChartItems} unit="pkts" />
        </Panel>
      </div>

      {selectedFlowDetail && (
        <Panel title={`Flow detail — ${selectedFlowDetail.endpoints}`}>
          <div className="row">
            <span className="pill">Proto: {selectedFlowDetail.proto}</span>
            <span className="pill">Running severity: {selectedFlowDetail.runningSeverity}{selectedFlowDetail.escalated ? " (Escalated +1)" : ""}</span>
            <span className="pill">Blocked: {selectedFlowDetail.blocked ? "Yes" : "No"}</span>
            <span className="pill">Uninspected: {selectedFlowDetail.uninspected ? "Yes" : "No"}</span>
            <span className="pill">Categories: {selectedFlowDetail.categoriesSeen.join(", ") || "None"}</span>
            <button style={{ marginLeft: "auto" }} onClick={() => setSelectedConnKey(null)}>
              Close ✕
            </button>
          </div>
          {selectedFlowDetail.directions.length > 0 ? (
            <Table
              head={["Direction (5-tuple)", "L7", "Expected Seq", "DFA State q", "Reorder Buf", "HTTP Region", "Scanned"]}
              rows={selectedFlowDetail.directions.map((d) => [
                d.direction,
                d.l7,
                d.expectedSeq,
                `[${d.dfaState.map((s) => `q${s}`).join(", ")}]`,
                `${d.reorderBufferedSegments} seg (${d.reorderBufferedBytes}B)`,
                d.normalizerRegion,
                `${d.bytesScanned} B`,
              ])}
            />
          ) : (
            <small>Connection closed (FIN/RST/timeout); connection record retained for alert/block history.</small>
          )}
        </Panel>
      )}

      <div className="grid">
        <Panel title="Traffic over time">
          <DualLineChart series={snapshot.trafficSeries} />
        </Panel>
        <Panel title="Top talkers">
          <HorizontalBarChart items={talkerChartItems} unit="pkts" />
        </Panel>
      </div>
    </>
  );
};

export default Traffic;
