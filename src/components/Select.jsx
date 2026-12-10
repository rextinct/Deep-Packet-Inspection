const Select = ({ options, value, onChange, ...rest }) => (
  <select value={value} onChange={onChange} {...rest}>
    {options.map((o) => {
      const val = typeof o === "string" ? o : o.value;
      const label = typeof o === "string" ? o : o.label;
      return (
        <option key={val} value={val}>
          {label}
        </option>
      );
    })}
  </select>
);

export default Select;
