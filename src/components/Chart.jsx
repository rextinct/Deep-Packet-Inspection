const colors = ["#34d27b", "#58a6ff", "#e3b341", "#f47067", "#bc8cff", "#39c5cf"];

function Bars({ data, labelKey, valueKey }) {
  const entries = Array.isArray(data)
    ? data.map(item => [item[labelKey], Number(item[valueKey]) || 0])
    : Object.entries(data || {}).map(([label, value]) => [label, Number(value) || 0]);
  const max = Math.max(1, ...entries.map(([, value]) => value));
  if (!entries.length) return <p className="chart-empty">No data available</p>;
  return <div className="bar-list">
    {entries.map(([label, value], index) => <div className="bar-row" key={`${label}-${index}`}>
      <span title={label}>{label}</span>
      <div className="bar-track"><i style={{ width: `${Math.max(1, value / max * 100)}%`, background: colors[index % colors.length] }} /></div>
      <b>{value}</b>
    </div>)}
  </div>;
}

function Lines({ data }) {
  const width = 640;
  const height = 190;
  const pad = 24;
  const series = [
    { key: "pps", label: "Packets/sec", color: colors[0] },
    { key: "mbps", label: "Mbps", color: colors[1] },
  ];
  const maxValues = Object.fromEntries(series.map(item => [
    item.key, Math.max(1, ...(data || []).map(point => Number(point[item.key]) || 0)),
  ]));
  const pathFor = key => (data || []).map((point, index) => {
    const x = pad + index * (width - pad * 2) / Math.max(data.length - 1, 1);
    const y = height - pad - (Number(point[key]) || 0) / maxValues[key] * (height - pad * 2);
    return `${index ? "L" : "M"}${x},${y}`;
  }).join(" ");
  if (!data?.length) return <p className="chart-empty">No data available</p>;
  return <>
    <svg className="line-chart" viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Traffic over time">
      {[0, 1, 2, 3].map(step => <line key={step} x1={pad} x2={width - pad}
        y1={pad + step * (height - pad * 2) / 3} y2={pad + step * (height - pad * 2) / 3} className="chart-gridline" />)}
      {series.map(item => <path key={item.key} d={pathFor(item.key)} fill="none" stroke={item.color} strokeWidth="2.5" />)}
    </svg>
    <div className="chart-legend">{series.map(item => <span key={item.key} style={{ color: item.color }}>● {item.label}</span>)}</div>
  </>;
}

const Chart = ({ type = "bars", data, labelKey, valueKey }) => (
  <div className="chart">
    {type === "lines"
      ? <Lines data={data} />
      : <Bars data={data} labelKey={labelKey} valueKey={valueKey} />}
  </div>
);

export default Chart;
