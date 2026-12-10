import { useState } from "react";
import Table from "../components/Table";
import Panel from "../components/Panel";
import Select from "../components/Select";
import Stats from "../components/Stats";
import {
  StackedAreaSeverityChart,
  HorizontalBarChart,
  SeverityDonutChart,
  BaselineComparisonChart,
} from "../components/Charts";
import { useDpi, DATASET_OPTIONS } from "../context/DpiContext";
import { ATTACK_CATEGORIES } from "../engine/pipeline/verdict";

const Dashboard = () => {
  const { snapshot, dataset, switchDataset, exportReport, resetEngine } = useDpi();
  const [range, setRange] = useState("Last 24 h");

  const catItems = ATTACK_CATEGORIES.map((cat) => ({
    label: cat,
    value: snapshot.categoryCounts[cat] || 0,
    color:
      cat === "Shellcode / RCE" || cat === "Plaintext C2"
        ? "#f25252"
        : cat === "SQL injection" || cat === "Directory traversal"
        ? "#f28c38"
        : cat === "Reconnaissance"
        ? "#58b7ff"
        : "#f0c24b",
  }));

  const ev = snapshot.evalMetrics;

  return (
    <>
      <div className="row">
        <Select
          value={range}
          onChange={(e) => setRange(e.target.value)}
          options={[
            { value: "Last 15 min", label: "Range: Last 15 min" },
            { value: "Last 1 h", label: "Range: Last 1 h" },
            { value: "Last 24 h", label: "Range: Last 24 h" },
          ]}
        />
        <Select
          value={dataset}
          onChange={(e) => switchDataset(e.target.value)}
          options={DATASET_OPTIONS.map((d) => ({ value: d, label: `Dataset / run: ${d}` }))}
        />
        <button onClick={() => exportReport("json")}>Export JSON ⤓</button>
        <button onClick={() => exportReport("csv")}>Export CSV ⤓</button>
        <button onClick={resetEngine} style={{ marginLeft: "auto" }}>
          Clear session
        </button>
      </div>

      <Stats
        items={[
          ["Total alerts", snapshot.stats.totalAlerts.toLocaleString()],
          ["Blocked connections", snapshot.stats.blockedCount.toLocaleString()],
          ["Unflagged flows", snapshot.stats.unflaggedFlows.toLocaleString()],
          ["Uninspected flows", snapshot.stats.uninspectedFlows.toLocaleString()],
          ["Highest severity", snapshot.stats.highestSeverity],
        ]}
      />

      <div className="grid">
        <Panel title="Alerts over time">
          <StackedAreaSeverityChart series={snapshot.alertSeries} />
        </Panel>
        <Panel title="By category">
          <HorizontalBarChart items={catItems} />
        </Panel>
        <Panel title="Severity mix">
          <SeverityDonutChart counts={snapshot.severityCounts} />
        </Panel>
      </div>

      <div className="grid">
        <Panel title="Detection metrics (per flow)">
          <Table
            rows={[
              ["Precision", ev.precision.toFixed(3)],
              ["Recall (payload-visible)", ev.recall.toFixed(3)],
              ["F1 score", ev.f1.toFixed(3)],
              ["False-positive rate (FPR)", ev.fpr.toFixed(3)],
              ["Confusion matrix (TP / FP / TN / FN)", `${ev.tp} / ${ev.fp} / ${ev.tn} / ${ev.fn}`],
              ["Excluded encrypted / uninspected", ev.encryptedExcluded],
              ["Out-of-scope (DoS / port-scan)", ev.outOfScopeAttacks],
            ]}
          />
          <small>Scored per flow on payload-visible classes (Section V.6). Encrypted flows excluded from recall.</small>
        </Panel>

        <Panel title="Real-time performance">
          <Table
            rows={[
              ["Throughput", `${snapshot.stats.mbps.toFixed(2)} Mbps, ${snapshot.stats.pps} pps`],
              ["Latency / packet", `${snapshot.stats.avgLatencyUs} µs`],
              ["Packet drop rate", `${snapshot.stats.dropRatePct}%`],
              ["Flow table usage", `${snapshot.stats.flowUsagePct}% (${snapshot.stats.activeFlows}/${snapshot.policy.maxFlows})`],
              ["DFA states |Q|", `${snapshot.automataStats.totalStates.toLocaleString()} (k = ${snapshot.automataStats.activeDfas})`],
              ["Transition table", `${(snapshot.automataStats.transitionTableBytes / 1024).toFixed(1)} KB`],
            ]}
          />
        </Panel>

        <Panel title="Baseline comparison">
          <BaselineComparisonChart baselines={snapshot.baselines} />
          <small>Live browser benchmark on active {snapshot.automataStats.enabledCount}-rule set (throughput &amp; memory).</small>
        </Panel>
      </div>

      <div className="grid">
        <Panel title="Top attacking sources">
          <Table
            head={["Source IP", "Alerts", "Top category"]}
            rows={snapshot.topSources.map((s) => [s.ip, s.alerts, s.topCategory])}
            emptyText="No attacking sources detected yet"
          />
        </Panel>
        <Panel title="Latest alerts">
          <Table
            head={["Time", "Sig", "Category", "Severity", "Action"]}
            rows={snapshot.events.slice(0, 6).map((e) => [
              e.time,
              e.sigId,
              e.category,
              <span className={`tag sev-${e.severity.toLowerCase()}`}>{e.severity}</span>,
              e.action,
            ])}
            emptyText="No alerts yet"
          />
        </Panel>
      </div>
    </>
  );
};

export default Dashboard;
