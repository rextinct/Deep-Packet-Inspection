import { Component, Fragment, useEffect, useMemo, useState } from "react";
import dagre from "@dagrejs/dagre";
import {
  Background,
  BaseEdge,
  Controls,
  EdgeLabelRenderer,
  MarkerType,
  Handle,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useInternalNode,
  useReactFlow,
  useEdgesState,
  useNodesState,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import Panel from "../components/Panel";
import Table from "../components/Table";

class DiagramErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
  }

  static getDerivedStateFromError(error) {
    return { error };
  }

  componentDidCatch(error) {
    console.error("DFA diagram render error:", error);
  }

  render() {
    if (this.state.error) {
      return <div className="diagram-error" role="alert">
        <strong>DFA diagram could not render</strong>
        <pre>{this.state.error.message}</pre>
      </div>;
    }
    return this.props.children;
  }
}

function layoutNodes(nodes, edges, figure6Layout=false) {
  if (figure6Layout) {
    const positions = {
      s0: { x: 275, y: -55 },
      q1: { x: -55, y: 145 },
      q3: { x: 275, y: 145 },
      q5: { x: 605, y: 145 },
      q2: { x: -55, y: 345 },
      q4: { x: 275, y: 345 },
      q6: { x: 605, y: 345 },
      q7: { x: 605, y: 545 },
    };
    const laidOut = nodes.map(node => ({
      ...node,
      position: positions[node.display_name] || {
        x: 360 + (node.id + 1) * 20,
        y: 650,
      },
    }));
    const coordinateGroups = new Map();
    laidOut.forEach(node => {
      const key = `${node.position.x},${node.position.y}`;
      if (coordinateGroups.has(key) && positions[node.display_name]) {
        console.warn("Two DFA nodes share fixed coordinates:", coordinateGroups.get(key), node.display_name);
      }
      coordinateGroups.set(key, node.display_name);
    });
    return laidOut;
  }
  const dagreGraph = new dagre.graphlib.Graph();
  dagreGraph.setDefaultEdgeLabel(() => ({}));
  dagreGraph.setGraph({ rankdir: "TB", nodesep: 90, ranksep: 110 });
  nodes.forEach(node => dagreGraph.setNode(String(node.id), { width: 110, height: 110 }));
  edges.forEach(edge => dagreGraph.setEdge(String(edge.source), String(edge.target)));
  dagre.layout(dagreGraph);
  return nodes.map(node => {
    const position = dagreGraph.node(String(node.id));
    return {
      ...node,
      position: position
        ? { x: position.x - 55, y: position.y - 55 }
        : { x: 40, y: 40 },
    };
  });
}

function DfaNode({ data }) {
  const classes = [
    "dfa-circle",
    data.isStart ? "dfa-start" : "",
    data.isAccepting ? "dfa-accepting" : "",
    data.isCurrent ? "dfa-current" : "",
    data.isMultiMatch ? "dfa-multi-match" : "",
  ].filter(Boolean).join(" ");
  return <div className={classes}>
    <Handle type="target" position={Position.Top} className="dfa-handle" />
    {data.isStart && <span className="start-incoming" aria-label="start">start</span>}
    <strong>{data.label}</strong>
    {data.accessString && <small className="dfa-access">reads: {data.accessString}</small>}
    {data.isAccepting && <small>λ = {`{${data.lambda.join(", ")}}`}</small>}
    <Handle type="source" position={Position.Bottom} className="dfa-handle" />
  </div>;
}

function SelfLoopEdge({
  id,
  label,
  style,
  markerEnd,
  target,
}) {
  const targetNode = useInternalNode(target);
  if (!targetNode) return null;
  const nodePosition = targetNode.internals.positionAbsolute;
  const width = targetNode.measured?.width;
  const height = targetNode.measured?.height;
  if (!nodePosition || !Number.isFinite(width) || !Number.isFinite(height)) return null;
  const centerX = nodePosition.x + width / 2;
  const topY = nodePosition.y;
  const leftX = centerX - 20;
  const rightX = centerX + 20;
  const loopTopY = topY - 58;
  const path = `M ${leftX} ${topY}
    C ${leftX - 8} ${loopTopY},
      ${rightX + 8} ${loopTopY},
      ${rightX} ${topY}`;
  return <>
    <BaseEdge id={id} path={path} style={style} markerEnd={markerEnd} />
    <EdgeLabelRenderer>
      <div className="dfa-edge-label"
        style={{ left: centerX, top: loopTopY - 12 }}>
        {label}
      </div>
    </EdgeLabelRenderer>
  </>;
}

function CurvedPairEdge({
  id,
  label,
  style,
  markerEnd,
  data,
  source,
  target,
}) {
  const sourceNode = useInternalNode(source);
  const targetNode = useInternalNode(target);
  if (!sourceNode || !targetNode) return null;
  const sourcePosition = sourceNode.internals.positionAbsolute;
  const targetPosition = targetNode.internals.positionAbsolute;
  const sourceWidth = sourceNode.measured?.width;
  const sourceHeight = sourceNode.measured?.height;
  const targetWidth = targetNode.measured?.width;
  const targetHeight = targetNode.measured?.height;
  if (![sourcePosition, targetPosition].every(Boolean)
    || ![sourceWidth, sourceHeight, targetWidth, targetHeight].every(Number.isFinite)) return null;
  const sourceCenter = { x: sourcePosition.x + sourceWidth / 2, y: sourcePosition.y + sourceHeight / 2 };
  const targetCenter = { x: targetPosition.x + targetWidth / 2, y: targetPosition.y + targetHeight / 2 };
  const dx = targetCenter.x - sourceCenter.x;
  const dy = targetCenter.y - sourceCenter.y;
  const distance = Math.sqrt(dx * dx + dy * dy) || 1;
  if (!Number.isFinite(distance) || distance <= 0) return null;
  const sourceScale = 55 / Math.max(Math.abs(dx / distance), Math.abs(dy / distance));
  const targetScale = sourceScale;
  const sourceX = sourceCenter.x + (dx / distance) * sourceScale;
  const sourceY = sourceCenter.y + (dy / distance) * sourceScale;
  const targetX = targetCenter.x - (dx / distance) * targetScale;
  const targetY = targetCenter.y - (dy / distance) * targetScale;
  const curveDx = targetX - sourceX;
  const curveDy = targetY - sourceY;
  const length = Math.sqrt(curveDx * curveDx + curveDy * curveDy) || 1;
  const offset = data?.offset || 0;
  const px = (-curveDy / length) * offset;
  const py = (curveDx / length) * offset;
  const c1x = sourceX + curveDx * 0.25 + px;
  const c1y = sourceY + curveDy * 0.25 + py;
  const c2x = sourceX + curveDx * 0.75 + px;
  const c2y = sourceY + curveDy * 0.75 + py;
  const path = `M ${sourceX} ${sourceY} C ${c1x} ${c1y}, ${c2x} ${c2y}, ${targetX} ${targetY}`;
  const labelX = (sourceX + targetX) / 2 + px;
  const labelY = (sourceY + targetY) / 2 + py;
  return <>
    <BaseEdge id={id} path={path} style={style} markerEnd={markerEnd} />
    <EdgeLabelRenderer>
      <div className="dfa-edge-label" style={{ left: labelX, top: labelY }}>
        {label}
      </div>
    </EdgeLabelRenderer>
  </>;
}

const nodeTypes = { dfa: DfaNode };
const edgeTypes = { selfLoop: SelfLoopEdge, curvedPair: CurvedPairEdge };

export function paperViewEdges(edges, activeStep, startState=0) {
  const startTargets = {};
  edges.forEach(edge => {
    if (edge.source === startState) {
      (edge.bytes_numeric || edge.bytes || []).forEach(byte => {
        startTargets[byte] = edge.target;
      });
    }
  });
  return edges.filter(edge => {
    const active = activeStep &&
      active.prev_state === edge.source &&
      active.next_state === edge.target;
    if (active) return true;
    if (edge.source === startState) return true;
    if (String(edge.label).startsWith("Σ∖")) return false;
    return !(edge.bytes_numeric || edge.bytes || []).some(byte => startTargets[byte] === edge.target);
  });
}

function DiagramCanvas({ nodes, edges, activeStep, paperView, figure6Layout=false }) {
  const [flowNodes, setFlowNodes, onNodesChange] = useNodesState([]);
  const [flowEdges, setFlowEdges, onEdgesChange] = useEdgesState([]);
  const { fitView } = useReactFlow();
  const [layoutVersion, setLayoutVersion] = useState(0);

  useEffect(() => {
    const laidOut = layoutNodes(
      nodes.map(node => ({
        id: String(node.id),
        type: "dfa",
        data: {
          label: node.display_name || `q${node.id}`,
          accessString: node.access_string || "",
          isStart: node.is_start,
          isAccepting: node.is_accepting,
          isMultiMatch: (node.lambda || []).length > 1,
          lambda: node.lambda || [],
          isCurrent: false,
        },
      })),
      edges,
      figure6Layout,
    );
    setFlowNodes(laidOut);
    const reversePairs = new Set();
    edges.forEach(edge => {
      if (edges.some(other => other.source === edge.target && other.target === edge.source)) {
        reversePairs.add(`${Math.min(edge.source, edge.target)}-${Math.max(edge.source, edge.target)}`);
      }
    });
    const visibleEdges = paperView ? paperViewEdges(edges, null, 0) : edges;
    setFlowEdges(visibleEdges.map((edge, index) => {
      const pairKey = `${Math.min(edge.source, edge.target)}-${Math.max(edge.source, edge.target)}`;
      const forwardPair = edge.source < edge.target;
      const offset = reversePairs.has(pairKey) ? (forwardPair ? 28 : -28) : 0;
      const type = edge.source === edge.target
        ? "selfLoop"
        : reversePairs.has(pairKey)
          ? "curvedPair"
          : "curvedPair";
      return {
        id: `${edge.source}-${edge.target}-${index}-${edge.label}`,
        source: String(edge.source),
        target: String(edge.target),
        type,
        label: edge.label,
        data: { offset },
        animated: false,
        style: { stroke: "#86a595", strokeWidth: 2 },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          width: 22,
          height: 22,
          color: "#86a595",
        },
      };
    }));
    setLayoutVersion(version => version + 1);
  }, [nodes, edges, paperView, figure6Layout, setFlowNodes, setFlowEdges]);

  useEffect(() => {
    setFlowNodes(currentNodes => currentNodes.map(node => ({
      ...node,
      data: {
        ...node.data,
        isCurrent: activeStep
          ? Number(node.id) === activeStep.next_state || Number(node.id) === activeStep.prev_state
          : false,
      },
    })));
    setFlowEdges(currentEdges => currentEdges.map(edge => {
      const activeColor = activeStep &&
        Number(edge.source) === activeStep.prev_state &&
        Number(edge.target) === activeStep.next_state;
      const color = activeColor ? "#34d27b" : "#86a595";
      return {
        ...edge,
        style: { stroke: color, strokeWidth: activeColor ? 5 : 2 },
        markerEnd: {
          ...(edge.markerEnd || {}),
          color,
        },
      };
    }));
  }, [activeStep, setFlowNodes, setFlowEdges]);

  useEffect(() => {
    if (!flowNodes.length) return;
    const timer = window.setTimeout(() => fitView({ padding: 0.15, duration: 300 }), 30);
    return () => window.clearTimeout(timer);
  }, [layoutVersion, fitView]);

  return <div className="dfa-flow">
    <ReactFlow
      nodes={flowNodes}
      edges={flowEdges}
      colorMode="dark"
      nodeTypes={nodeTypes}
      edgeTypes={edgeTypes}
      onNodesChange={onNodesChange}
      onEdgesChange={onEdgesChange}
      fitView
      minZoom={0.35}
      nodesDraggable
    >
      <Background />
      <Controls />
    </ReactFlow>
  </div>;
}

export default function DFADiagram({ backend }) {
  const [mode, setMode] = useState("live");
  const [payload, setPayload] = useState("union%20select");
  const [protocol, setProtocol] = useState("HTTP");
  const [normalize, setNormalize] = useState(true);
  const [split, setSplit] = useState(false);
  const [part1, setPart1] = useState("<scr");
  const [part2, setPart2] = useState("ipt>");
  const [selectedIds, setSelectedIds] = useState(["r1", "r2", "r3"]);
  const [customId, setCustomId] = useState("r4");
  const [customPattern, setCustomPattern] = useState("ab");
  const [figurePreset, setFigurePreset] = useState(false);
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [playIndex, setPlayIndex] = useState(-1);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(700);
  const [paperView, setPaperView] = useState(false);

  const signatures = backend.data?.detection_and_prevention?.signatures || [];
  const steps = result?.steps || [];
  const activeStep = playIndex >= 0 ? steps[playIndex] : null;

  useEffect(() => {
    if (!playing) return undefined;
    if (!steps.length || playIndex >= steps.length - 1) {
      setPlaying(false);
      return undefined;
    }
    const timer = window.setTimeout(() => setPlayIndex(index => index + 1), speed);
    return () => window.clearTimeout(timer);
  }, [playing, playIndex, speed, steps.length]);

  const runGraph = async () => {
    setBusy(true);
    setMessage("");
    setPlayIndex(-1);
    setPlaying(false);
    try {
      if (mode === "mini") {
        const data = await backend.perform("/api/dfa/mini", {
          sig_ids: selectedIds,
          custom_patterns: customPattern.trim() ? [{ id: customId, pattern: customPattern }] : [],
          payload: payload || null,
          protocol,
          normalize,
          preset: figurePreset ? "figure6" : null,
        });
        setResult(data);
      } else if (split) {
        const first = await backend.perform("/api/dfa/trace-graph", {
          payload: part1, protocol, normalize, initial_state: 0,
        });
        const second = await backend.perform("/api/dfa/trace-graph", {
          payload: part2, protocol, normalize, initial_state: first.final_state,
        });
        const secondSteps = second.steps.map((step, index) => ({
          ...step,
          offset: first.steps.length + index,
        }));
        setResult({
          raw_input: `${part1}${part2}`,
          normalized_input: `${first.normalized_input}${second.normalized_input}`,
          initial_state: 0,
          final_state: second.final_state,
          steps: [...first.steps, ...secondSteps],
          nodes: [...new Map([...first.nodes, ...second.nodes].map(node => [node.id, node])).values()],
          edges: [...first.edges, ...second.edges.map(edge => ({
            ...edge,
            source: edge.source,
            target: edge.target,
          }))],
          packet_boundary: {
            offset: first.steps.length,
            saved_state: first.final_state,
          },
        });
      } else {
        setResult(await backend.perform("/api/dfa/trace-graph", {
          payload, protocol, normalize, initial_state: 0,
        }));
      }
    } catch (error) {
      setMessage(error.message);
    } finally {
      setBusy(false);
    }
  };

  const figureSix = () => {
    setSelectedIds([]);
    setFigurePreset(true);
    setPaperView(true);
    setCustomId("");
    setCustomPattern("");
    setPayload("dbc");
  };

  const currentNode = result?.nodes?.find(node =>
    node.id === (activeStep?.next_state ?? result.initial_state));

  const tapeCells = useMemo(() => {
    if (!result) return [];
    return result.normalized_input.split("");
  }, [result]);

  const jump = index => {
    setPlaying(false);
    setPlayIndex(index);
  };

  const nameFor = internalId => result?.nodes?.find(node => node.id === internalId)?.display_name
    || `q${internalId}`;

  return <>
    <Panel title="DFA diagram controls">
      <div className="row">
        <label className="compact-control">Mode
          <select value={mode} onChange={event => setMode(event.target.value)}>
            <option value="live">Trace on live engine</option>
            <option value="mini">Mini DFA</option>
          </select>
        </label>
        {mode === "live" && <label className="check-control">
          <input type="checkbox" checked={split} onChange={event => setSplit(event.target.checked)} />
          Split payload
        </label>}
        <label className="check-control">
          <input type="checkbox" checked={normalize} onChange={event => setNormalize(event.target.checked)} />
          Normalize
        </label>
        <label>Protocol
          <select value={protocol} onChange={event => setProtocol(event.target.value)}>
            {["HTTP", "FTP", "DNS", "TELNET", "RAW"].map(value => <option key={value}>{value}</option>)}
          </select>
        </label>
        <button className="primary" onClick={runGraph} disabled={busy}>
          {busy ? "Building…" : "Build diagram"}
        </button>
      </div>

      {mode === "live" && !split && <label>Payload
        <textarea value={payload} onChange={event => setPayload(event.target.value)} rows="3" />
      </label>}
      {mode === "live" && split && <div className="grid">
        <label>Packet 1
          <textarea value={part1} onChange={event => setPart1(event.target.value)} rows="3" />
        </label>
        <label>Packet 2
          <textarea value={part2} onChange={event => setPart2(event.target.value)} rows="3" />
        </label>
      </div>}

      {mode === "mini" && <>
        <div className="mini-controls">
          <strong>Existing signatures</strong>
          <div className="signature-pills">
            {signatures.map(signature => <label className="check-control" key={signature.sig_id}>
              <input type="checkbox" checked={selectedIds.includes(signature.sig_id)}
                onChange={event => {
                  setFigurePreset(false);
                  setPaperView(false);
                  setSelectedIds(ids => event.target.checked
                    ? [...ids, signature.sig_id]
                    : ids.filter(id => id !== signature.sig_id));
                }} />
              {signature.sig_id}
            </label>)}
          </div>
          <div className="row">
            <label>Custom ID<input value={customId} onChange={event => setCustomId(event.target.value)} /></label>
            <label>Custom pattern<input value={customPattern} onChange={event => {
              setCustomPattern(event.target.value);
              setFigurePreset(false);
              setPaperView(false);
            }} /></label>
            <button type="button" onClick={figureSix}>Paper Figure 6 preset</button>
          </div>
          <label>Payload
            <textarea value={payload} onChange={event => setPayload(event.target.value)} rows="3" />
          </label>
        </div>
      </>}
      {message && <small role="alert">{message}</small>}
    </Panel>

    {result && <>
      <Panel title="Combined DFA state diagram">
        <div className="playback-row">
          <button onClick={() => { setPlaying(false); setPlayIndex(-1); }}>⏮ Reset</button>
          <button onClick={() => setPlayIndex(index => Math.max(-1, index - 1))}>⏮ Back</button>
          <button onClick={() => setPlaying(value => !value)}>{playing ? "⏸ Pause" : "▶ Play"}</button>
          <button onClick={() => setPlayIndex(index => Math.min(steps.length - 1, index + 1))}>⏭ Step</button>
          <label className="compact-control">Speed
            <input type="range" min="150" max="1800" value={speed}
              onChange={event => setSpeed(Number(event.target.value))} />
          </label>
          <label className="check-control">
            <input type="checkbox" checked={paperView}
              onChange={event => setPaperView(event.target.checked)} />
            Paper view
          </label>
        </div>
        {paperView && <small className="edge-hidden-note">
          {figurePreset
            ? "Paper view: only transitions that advance a match are drawn. From any state, a→q1, b→q3, d→q5 and other bytes→s0 unless shown. See the transition table for the complete δ."
            : "Paper view: restart transitions (a byte that simply begins a new match) are hidden. See the transition table for the complete δ."}
        </small>}
        <ReactFlowProvider>
          <DiagramErrorBoundary>
            <DiagramCanvas nodes={result.nodes || []} edges={result.edges || []}
              activeStep={activeStep} paperView={paperView} figure6Layout={figurePreset} />
          </DiagramErrorBoundary>
        </ReactFlowProvider>
      </Panel>

      <div className="diagram-split">
        <Panel title="Input tape">
          {result.raw_input !== result.normalized_input && <p><strong>Raw:</strong> <code>{result.raw_input}</code></p>}
          {result.normalized_input && <p><strong>Normalized:</strong></p>}
          <div className="input-tape">
            {tapeCells.map((char, index) => <Fragment key={`${char}-${index}`}>
              {result.packet_boundary && index === result.packet_boundary.offset &&
                <span className="packet-boundary" title={`${nameFor(result.packet_boundary.saved_state)} saved to flow table`}>
                  Packet boundary — {nameFor(result.packet_boundary.saved_state)} saved
                </span>}
              <span
                key={`${char}-${index}`}
                className={[
                  index === (activeStep?.offset ?? -1) ? "tape-current" : "",
                  activeStep && activeStep.is_accepting && index <= activeStep.offset ? "tape-matched" : "",
                ].filter(Boolean).join(" ")}>
                {char === " " ? "␠" : char}
              </span>
            </Fragment>)}
          </div>
        </Panel>

        <Panel title="Current state">
          {activeStep ? <div className="current-state">
            <b>{activeStep.next_display_name || nameFor(activeStep.next_state)}</b>
            <span>NFA subset size: {currentNode?.nfa_subset_size ?? "—"}</span>
            {activeStep.is_accepting
              ? <strong>λ = {`{${activeStep.matched_signatures.join(", ")}}`}</strong>
              : <small>No match at this byte</small>}
            {(currentNode?.partial_matches || []).map(match =>
              <small key={match.sig_id}>
                {match.sig_id}: {match.position}/{match.pattern_length}
              </small>)}
          </div> : <p>Press Play or Step to enter a state.</p>}
        </Panel>
      </div>

      {mode === "mini" && result.transition_table && <Panel title="Textbook transition table">
        <div className="dfa-transition-table">
          <Table
            head={[
              "State / suffix",
              ...result.transition_table.columns.map(column =>
                column === "complement"
                  ? `Σ∖{${result.transition_table.columns.filter(c => c !== "complement").join(",")}}`
                  : column
              ),
              "λ",
            ]}
            rows={(figurePreset
              ? ["s0", "q1", "q2", "q3", "q4", "q5", "q6", "q7"]
              : result.transition_table.rows.map(row => row.state.display_name)
            ).map(displayName => {
              const row = result.transition_table.rows.find(candidate =>
                candidate.state.display_name === displayName
              );
              if (!row) return { cells: [] };
              const sourceActive = activeStep &&
                nameFor(activeStep.prev_state) === displayName;
              const lambdaText = row.lambda.length
                ? `{${row.lambda.join(",")}}`
                : "∅";
              const cells = [
                `${displayName} / ${row.state.access_string || "ε"}`,
                ...result.transition_table.columns.map(column => {
                  const targetId = row.targets[column];
                  const targetName = nameFor(targetId);
                  const char = column === "complement" ? null : column;
                  const taken = sourceActive && (
                    char ? activeStep?.char === char
                      : !result.transition_table.columns
                        .filter(column => column !== "complement")
                        .includes(activeStep?.char)
                  );
                  return <span className={taken ? "table-transition-active" : ""}>
                    {targetName}
                  </span>;
                }),
                lambdaText,
              ];
              return { key: displayName, cells };
            })}
          />
        </div>
      </Panel>}

      <Panel title="Step log">
        <Table
          head={["Offset", "Byte", "q → δ(q,a)", "Accepting", "λ"]}
          rows={steps.map((step, index) => ({
            key: `step-${index}`,
            index,
            cells: [
              step.offset,
              `${step.char} (${step.byte_hex})`,
              `${step.prev_display_name || nameFor(step.prev_state)} → ${step.next_display_name || nameFor(step.next_state)}`,
              step.is_accepting ? "Yes" : "No",
              step.matched_signatures.join(", ") || "—",
            ],
          }))}
          onRowClick={entry => jump(entry.index)}
        />
      </Panel>
    </>}
  </>;
}
