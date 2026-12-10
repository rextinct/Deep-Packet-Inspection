const Table = ({ head, rows = [], onRowClick, emptyText = "No data available" }) => (
  <table>
    {head && <thead><tr>{head.map((h, i) => <th key={i}>{h}</th>)}</tr></thead>}
    <tbody>{rows.length
      ? rows.map((entry, i) => {
        const row = Array.isArray(entry) ? entry : entry.cells;
        return <tr key={entry.key || i} onClick={onRowClick ? () => onRowClick(entry) : undefined}
          className={onRowClick ? "clickable-row" : ""}>
          {row.map((c, j) => <td key={j}>{c ?? "—"}</td>)}
        </tr>;
      })
      : <tr><td className="empty-cell" colSpan={head?.length || 1}>{emptyText}</td></tr>}
    </tbody>
  </table>
);

export default Table;
