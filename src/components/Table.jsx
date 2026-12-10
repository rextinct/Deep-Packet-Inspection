const Table = ({ head, rows }) => (
  <table>
    {head && <thead><tr>{head.map((h, i) => <th key={i}>{h}</th>)}</tr></thead>}
    <tbody>
      {rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j}>{c}</td>)}</tr>)}
    </tbody>
  </table>
);

export default Table;
