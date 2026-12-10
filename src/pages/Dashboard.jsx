import Table from "../components/Table";
import Panel from "../components/Panel";
import Chart from "../components/Chart";
import Stats from "../components/Stats";

const format = value => value == null ? "—" : Number(value).toLocaleString(undefined, { maximumFractionDigits: 2 });

export default function Dashboard({ backend }) {
  const data = backend.data;
  const stats = data?.dfa_stats || {};
  const detection = data?.detection_and_prevention || {};
  return <>
    <Stats items={[
      ["DFA states |Q|", format(stats.state_count_Q)],
      ["Transition entries", format(stats.transition_entries)],
      ["Transition table bytes", format(stats.transition_table_bytes)],
      ["Accepting states |F|", format(stats.accepting_states_F)],
      ["Loaded signatures", format(stats.signature_count)],
      ["Average latency (µs)", format(data?.engine?.avg_latency_us)],
    ]} />
    <div className="grid">
      <Panel title="Detection categories">
        <Chart data={detection.category_breakdown} />
      </Panel>
      <Panel title="Severity breakdown">
        <Chart data={detection.severity_breakdown} />
      </Panel>
    </div>
    <Panel title="DFA memory and performance">
      <Table head={["Metric", "Value"]} rows={[
        ["State count |Q|", format(stats.state_count_Q)],
        ["Transition entries", format(stats.transition_entries)],
        ["Transition table bytes", format(stats.transition_table_bytes)],
        ["Accepting states |F|", format(stats.accepting_states_F)],
        ["Signature count", format(stats.signature_count)],
        ["Average engine latency (µs)", format(data?.engine?.avg_latency_us)],
      ]} />
    </Panel>
  </>;
}
