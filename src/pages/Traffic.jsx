import Table from "../components/Table";
import Panel from "../components/Panel";
import Chart from "../components/Chart";
import Select from "../components/Select";
import Stats from "../components/Stats";
import { dots } from "../utils/dots";

const flow = (proto, l7, status, action) => ["hh:mm:ss", "0.0.0.0:0000", "0.0.0.0:0000", proto, l7, status, action];

const Traffic = () => (
  <>
    <Stats items={[["Packets / sec", "0,000"], ["Throughput (Mbps)", "000"], ["Active flows", "0,000"], ["Uninspected (encrypted)", "000"], ["Dropped", "000"]]} />
    <div className="split">
      <Panel title="Live traffic">
        <div className="row">
          <Select options={["Protocol: All"]} /><Select options={["Status: All"]} />
          <input placeholder="Search IP / port" /><button>Pause ⏸</button>
        </div>
        <Table head={["Time", "Source IP:port", "Destination IP:port", "Proto", "L7", "Status", "Action"]}
          rows={[flow("TCP", "HTTP", "Unflagged", "Forwarded"), flow("TCP", "HTTPS", "Uninspected", "Forwarded"), flow("UDP", "DNS", "Unflagged", "Forwarded"), flow("TCP", "FTP", "Matched", "Dropped"), dots(7)]} />
        <small>Row click opens flow detail (5-tuple, directions, DFA state, reorder buffer). Unflagged ≠ safe.</small>
      </Panel>
      <Panel title="Summary">
        <Table head={["Inspection coverage", "Count"]}
          rows={[["Inspected (plaintext)", 0], ["Uninspected (TLS/SSH)", 0], ["Forwarded, not inspected (IPv6, ICMP, ARP, fragments)", 0], ["Integrity-check drops", 0]]} />
        <Chart>Chart: traffic by protocol (TCP / UDP / L7 type)</Chart>
      </Panel>
    </div>
    <div className="grid">
      <Panel title="Traffic over time"><Chart>Line chart: packets/sec, Mbps (last 15 min)</Chart></Panel>
      <Panel title="Top talkers"><Chart>Top source IPs / destination ports</Chart></Panel>
    </div>
  </>
);

export default Traffic;
