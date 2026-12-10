import Table from "../components/Table";
import Panel from "../components/Panel";

const states = ["ε", "/", ".", "..", "../, /", "/e", "/et", "/etc"];

const Trace = () => (
  <>
    <Panel title="Scenario">
      <p>Signatures: S-001 <code>../</code> (directory traversal, High), S-002 <code>/etc</code> (directory traversal, High). Normalized payload: <code>/../etc</code></p>
      <small>One combined DFA scans the stream one byte at a time. Press Next to read the next byte and see which state the engine moves to.</small>
      <div className="row"><button disabled>◀ Back</button><button className="primary">Next byte ▶</button><button>Reset</button><strong>Step 0 / 7</strong></div>
    </Panel>
    <Panel title="Payload stream">
      <div className="row bytes">{[..."/../etc"].map((b, i) => <span key={i}>{b}<small>{i + 1}</small></span>)}</div>
      <small>Solid = already read, highlighted = byte being read now, dashed = not read yet.</small>
    </Panel>
    <Panel title="Combined DFA states">
      <div className="row states">
        {states.map((s, i) => (
          <div className="row" key={s}>
            {i > 0 && `—${"/../etc"[i - 1]}→`}
            <span className={i === 0 ? "now" : i === 4 || i === 7 ? "accept" : ""}>{`q${i}\n{${s}}`}</span>
          </div>
        ))}
      </div>
      <small>Double border = accepting state (a signature just completed). Each state is the set of partial matches still alive.</small>
    </Panel>
    <div className="grid">
      <Panel title="Current step">
        <Table rows={[["Byte read", "—"], ["Transition", "q = s = q0"], ["State means", "{ ε }"], ["Accepting (q ∈ F)?", "No"], ["λ(q)", "—"]]} />
        <small>Start state s. No part of any signature has been seen yet.</small>
      </Panel>
      <Panel title="Detection events & verdict">
        <div className="box">No events yet</div>
        <p><strong>Verdict:</strong> Scanning. No match yet.</p>
      </Panel>
    </div>
  </>
);

export default Trace;
