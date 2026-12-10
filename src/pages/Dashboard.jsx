import Table from "../components/Table";
import Panel from "../components/Panel";
import Chart from "../components/Chart";
import Select from "../components/Select";
import Stats from "../components/Stats";

const Dashboard = () => (
  <>
    <div className="row">
      <Select options={["Range: Last 24 h"]} /><Select options={["Dataset / run: Live"]} /><button>Export ⤓</button>
    </div>
    <Stats items={[["Total alerts", "0,000"], ["Blocked connections", "000"], ["Unflagged flows", "0,000"], ["Uninspected flows", "000"], ["Highest severity", "Critical"]]} />
    <div className="grid">
      <Panel title="Alerts over time"><Chart>Stacked area: alerts by severity</Chart></Panel>
      <Panel title="By category"><Chart>Bar chart: 7 attack categories</Chart></Panel>
      <Panel title="Severity mix"><Chart>Donut: Low / Med / High / Critical</Chart></Panel>
    </div>
    <div className="grid">
      <Panel title="Detection metrics">
        <Table rows={[["Precision", "0.00"], ["Recall", "0.00"], ["F1", "0.00"], ["False-positive rate", "0.00"]]} />
      </Panel>
      <Panel title="Real-time performance">
        <Table rows={[["Throughput", "000 Mbps, 0000 pps"], ["Latency / packet", "000 µs"], ["Packet drop rate", "0.0%"], ["Flow table usage", "00%"]]} />
      </Panel>
      <Panel title="Baseline comparison"><Chart>Bar chart: combined DFA vs per-signature scan vs NFA simulation (throughput, memory)</Chart></Panel>
    </div>
    <div className="grid">
      <Panel title="Top attacking sources">
        <Table head={["Source IP", "Alerts", "Top category"]} rows={[["0.0.0.0", "00", "SQLi"], ["0.0.0.0", "00", "XSS"]]} />
      </Panel>
      <Panel title="Latest alerts">
        <Table head={["Time", "Sig", "Severity"]} rows={[["hh:mm", "S-000", "High"], ["hh:mm", "S-000", "Critical"]]} />
      </Panel>
    </div>
  </>
);

export default Dashboard;
