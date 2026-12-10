/**
 * Zero-dependency lightweight SVG charts tailored to the DPI-IPS dark-green theme.
 */

const SEV_COLORS = {
  Low: "#58b7ff",
  Medium: "#f0c24b",
  High: "#f28c38",
  Critical: "#f25252",
};

export function HorizontalBarChart({ items, unit = "", color = "#34d27b" }) {
  if (!items || items.length === 0) {
    return <div className="chart">No data yet</div>;
  }
  const maxVal = Math.max(1, ...items.map((d) => d.value));

  return (
    <div className="svg-chart-wrap">
      {items.map((item) => {
        const pct = Math.max(2, Math.round((item.value / maxVal) * 100));
        return (
          <div className="bar-row" key={item.label}>
            <span className="bar-label" title={item.label}>{item.label}</span>
            <div className="bar-track">
              <div
                className="bar-fill"
                style={{ width: `${item.value === 0 ? 0 : pct}%`, background: item.color || color }}
              />
            </div>
            <span className="bar-val">
              {item.value.toLocaleString()}
              {unit ? ` ${unit}` : ""}
            </span>
          </div>
        );
      })}
    </div>
  );
}

export function DualLineChart({ series }) {
  if (!series || series.length < 2) {
    return <div className="chart">Collecting live traffic samples…</div>;
  }

  const w = 440;
  const h = 150;
  const padL = 36;
  const padR = 12;
  const padT = 16;
  const padB = 24;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  const maxPps = Math.max(10, ...series.map((d) => d.pps));
  const maxMbps = Math.max(0.1, ...series.map((d) => d.mbps));

  const toX = (i) => padL + (i / (series.length - 1)) * plotW;
  const toYPps = (v) => padT + plotH - (v / maxPps) * plotH;
  const toYMbps = (v) => padT + plotH - (v / maxMbps) * plotH;

  const ppsPath = series.map((d, i) => `${i === 0 ? "M" : "L"}${toX(i).toFixed(1)},${toYPps(d.pps).toFixed(1)}`).join(" ");
  const mbpsPath = series.map((d, i) => `${i === 0 ? "M" : "L"}${toX(i).toFixed(1)},${toYMbps(d.mbps).toFixed(1)}`).join(" ");

  return (
    <div className="svg-chart-wrap">
      <svg viewBox={`0 0 ${w} ${h}`} className="svg-plot">
        {[0, 0.5, 1].map((t) => {
          const y = padT + plotH * (1 - t);
          return (
            <g key={t}>
              <line x1={padL} y1={y} x2={w - padR} y2={y} stroke="#1f3a2b" strokeDasharray="3,3" />
              <text x={padL - 5} y={y + 3} textAnchor="end" fontSize="9" fill="#86a595">
                {Math.round(maxPps * t)}
              </text>
            </g>
          );
        })}
        <path d={ppsPath} fill="none" stroke="#34d27b" strokeWidth="2" />
        <path d={mbpsPath} fill="none" stroke="#58b7ff" strokeWidth="1.8" strokeDasharray="4,2" />
        <text x={padL} y={h - 6} fontSize="9" fill="#86a595">{series[0].time}</text>
        <text x={w - padR} y={h - 6} textAnchor="end" fontSize="9" fill="#86a595">{series[series.length - 1].time}</text>
      </svg>
      <div className="chart-legend">
        <span><i style={{ background: "#34d27b" }} />Packets/sec (peak {maxPps})</span>
        <span><i style={{ background: "#58b7ff" }} />Mbps (peak {maxMbps.toFixed(2)})</span>
      </div>
    </div>
  );
}

export function StackedAreaSeverityChart({ series }) {
  if (!series || series.length < 2) {
    return <div className="chart">Collecting alert time series…</div>;
  }

  const w = 360;
  const h = 150;
  const padL = 28;
  const padR = 10;
  const padT = 12;
  const padB = 22;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  const totals = series.map((d) => d.Low + d.Medium + d.High + d.Critical);
  const maxTotal = Math.max(4, ...totals);
  const toX = (i) => padL + (i / (series.length - 1)) * plotW;
  const toY = (v) => padT + plotH - (v / maxTotal) * plotH;

  const tiers = ["Low", "Medium", "High", "Critical"];
  const cumulative = series.map(() => 0);
  const polygons = [];

  for (const tier of tiers) {
    const prev = [...cumulative];
    for (let i = 0; i < series.length; i++) {
      cumulative[i] += series[i][tier] || 0;
    }
    const topPts = cumulative.map((v, i) => `${toX(i).toFixed(1)},${toY(v).toFixed(1)}`);
    const botPts = prev.map((v, i) => `${toX(i).toFixed(1)},${toY(v).toFixed(1)}`).reverse();
    polygons.push({ tier, points: [...topPts, ...botPts].join(" "), color: SEV_COLORS[tier] });
  }

  return (
    <div className="svg-chart-wrap">
      <svg viewBox={`0 0 ${w} ${h}`} className="svg-plot">
        {[0, 0.5, 1].map((t) => {
          const y = padT + plotH * (1 - t);
          return (
            <g key={t}>
              <line x1={padL} y1={y} x2={w - padR} y2={y} stroke="#1f3a2b" strokeDasharray="3,3" />
              <text x={padL - 4} y={y + 3} textAnchor="end" fontSize="9" fill="#86a595">
                {Math.round(maxTotal * t)}
              </text>
            </g>
          );
        })}
        {polygons.map((p) => (
          <polygon key={p.tier} points={p.points} fill={p.color} fillOpacity="0.65" />
        ))}
        <text x={padL} y={h - 5} fontSize="9" fill="#86a595">{series[0].time}</text>
        <text x={w - padR} y={h - 5} textAnchor="end" fontSize="9" fill="#86a595">{series[series.length - 1].time}</text>
      </svg>
      <div className="chart-legend">
        {tiers.map((t) => (
          <span key={t}><i style={{ background: SEV_COLORS[t] }} />{t}</span>
        ))}
      </div>
    </div>
  );
}

export function SeverityDonutChart({ counts }) {
  const tiers = ["Low", "Medium", "High", "Critical"];
  const total = tiers.reduce((acc, t) => acc + (counts[t] || 0), 0);

  if (total === 0) {
    return <div className="chart">No alerts recorded yet</div>;
  }

  const r = 46;
  const cx = 64;
  const cy = 64;
  const circumference = 2 * Math.PI * r;
  let offset = 0;

  return (
    <div className="donut-wrap">
      <svg viewBox="0 0 128 128" width="128" height="128">
        {tiers.map((tier) => {
          const val = counts[tier] || 0;
          if (val === 0) return null;
          const frac = val / total;
          const dash = frac * circumference;
          const seg = (
            <circle
              key={tier}
              cx={cx}
              cy={cy}
              r={r}
              fill="none"
              stroke={SEV_COLORS[tier]}
              strokeWidth="18"
              strokeDasharray={`${dash} ${circumference - dash}`}
              strokeDashoffset={-offset}
              transform={`rotate(-90 ${cx} ${cy})`}
            />
          );
          offset += dash;
          return seg;
        })}
        <text x={cx} y={cy - 2} textAnchor="middle" fontSize="16" fontWeight="700" fill="#e2f1e8">
          {total}
        </text>
        <text x={cx} y={cy + 13} textAnchor="middle" fontSize="9" fill="#86a595">
          alerts
        </text>
      </svg>
      <div className="donut-legend">
        {tiers.map((t) => (
          <div key={t} className="donut-item">
            <i style={{ background: SEV_COLORS[t] }} />
            <span>{t}</span>
            <strong>{counts[t] || 0}</strong>
          </div>
        ))}
      </div>
    </div>
  );
}

export function BaselineComparisonChart({ baselines }) {
  if (!baselines || baselines.length === 0) {
    return <div className="chart">Running baseline benchmark…</div>;
  }

  const maxMbps = Math.max(1, ...baselines.map((b) => b.mbps));
  const maxMem = Math.max(1, ...baselines.map((b) => b.memoryKB));

  return (
    <div className="svg-chart-wrap">
      {baselines.map((b) => (
        <div key={b.label} className="baseline-group">
          <div className="baseline-head">
            <strong>{b.label}</strong>
            <small>{b.latencyUs} µs/pkt · {b.stateCount} states</small>
          </div>
          <div className="bar-row">
            <span className="bar-label">Throughput</span>
            <div className="bar-track">
              <div
                className="bar-fill"
                style={{ width: `${Math.max(4, Math.round((b.mbps / maxMbps) * 100))}%`, background: "#34d27b" }}
              />
            </div>
            <span className="bar-val">{b.mbps} Mbps</span>
          </div>
          <div className="bar-row">
            <span className="bar-label">Memory</span>
            <div className="bar-track">
              <div
                className="bar-fill"
                style={{ width: `${Math.max(4, Math.round((b.memoryKB / maxMem) * 100))}%`, background: "#58b7ff" }}
              />
            </div>
            <span className="bar-val">{b.memoryKB} KB</span>
          </div>
        </div>
      ))}
    </div>
  );
}
