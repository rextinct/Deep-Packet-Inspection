const Table = ({ head, rows, onRowClick, selectedIndex = -1, emptyText = "No records yet" }) => (
  <table>
    {head && (
      <thead>
        <tr>
          {head.map((h, i) => (
            <th key={i}>{h}</th>
          ))}
        </tr>
      </thead>
    )}
    <tbody>
      {rows.length === 0 ? (
        <tr>
          <td colSpan={head ? head.length : 2} style={{ color: "var(--mute)", textAlign: "center" }}>
            {emptyText}
          </td>
        </tr>
      ) : (
        rows.map((r, i) => (
          <tr
            key={i}
            onClick={onRowClick ? () => onRowClick(i) : undefined}
            className={`${onRowClick ? "clickable" : ""} ${selectedIndex === i ? "selected-row" : ""}`}
          >
            {r.map((c, j) => (
              <td key={j}>{c}</td>
            ))}
          </tr>
        ))
      )}
    </tbody>
  </table>
);

export default Table;
