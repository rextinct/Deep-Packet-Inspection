import Table from "../components/Table";
import Panel from "../components/Panel";
import Chart from "../components/Chart";
import Select from "../components/Select";
import { dots } from "../utils/dots";

const alert = (category, severity, action) => ["hh:mm:ss", "S-000", category, severity, "TCP a:p → b:p", "0000", action];
const check = <input type="checkbox" defaultChecked />;

const Detection = () => (
  <>
    <Panel title="Policy">
      <div className="row">
        <label>Mode
          <span className="box">
            <input type="radio" name="mode" defaultChecked /> Detection (alert + forward)<br />
            <input type="radio" name="mode" /> Prevention (alert + drop)
          </span>
        </label>
        <label>Drop threshold<select defaultValue="High">{["Low", "Medium", "High", "Critical"].map(o => <option key={o}>{o}</option>)}</select></label>
        <label>Flow idle timeout<input placeholder="000 s" /></label>
        <label>Reorder gap timeout<input placeholder="000 ms" /></label>
        <label>Flow table full<Select options={["Fail-open", "Fail-closed"]} /></label>
        <label>Checksum validation<Select options={["On", "Off"]} /></label>
        <label>Fragments<Select options={["Forward", "Drop"]} /></label>
      </div>
      <div className="row"><button className="primary">Save policy</button><button>Reset</button></div>
    </Panel>
    <div className="split">
      <Panel title="Detection events">
        <div className="row">
          <Select options={["Category: All"]} /><Select options={["Severity: All"]} /><Select options={["Action: All"]} />
        </div>
        <Table head={["Time", "Sig ID", "Category", "Severity", "Flow (5-tuple)", "Offset", "Action"]}
          rows={[alert("SQL injection", "High", "Dropped"), alert("XSS", "Medium", "Alert only"), alert("Plaintext C2", "Critical", "Dropped"), dots(7)]} />
        <small>One alert per signature per connection, with repeat counter. Severity escalates one tier if 2+ categories hit in a flow.</small>
      </Panel>
      <Panel title="Blocked connections">
        <Table head={["Connection", "Severity", ""]}
          rows={["High", "Critical"].map(s => ["a:p ↔ b:p", s, <button>Unblock</button>])} />
        <h2>Event detail</h2>
        <Chart>Selected alert: matched signature(s) λ(q), category, base severity, normalized payload snippet</Chart>
      </Panel>
    </div>
    <div className="split">
      <Panel title="Signature rules (50)">
        <Table head={["ID", "Pattern", "Category", "Base severity", "Enabled"]}
          rows={[["S-001", "union select", "SQL injection", "High", check], ["S-002", "../", "Directory traversal", "High", check], [...dots(4), check]]} />
        <small>Categories: SQLi, XSS, directory traversal, FTP brute-force, recon, shellcode/RCE, C2.</small>
      </Panel>
      <Panel title="Automata engine">
        <Table rows={[["Combined DFA states |Q|", "0000"], ["State limit", "0000"], ["Active DFAs (k)", 1], ["Rules over limit", "none"]]} />
      </Panel>
    </div>
  </>
);

export default Detection;
