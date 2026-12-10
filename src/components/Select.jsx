const Select = ({ options }) => <select>{options.map(o => <option key={o}>{o}</option>)}</select>;

export default Select;
