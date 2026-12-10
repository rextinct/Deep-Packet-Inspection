const Stats = ({ items }) => (
  <div className="stats">{items.map(([k, v]) => <div key={k}>{k}<b>{v}</b></div>)}</div>
);

export default Stats;
