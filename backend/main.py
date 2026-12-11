"""
FastAPI Backend Server for the Automata-Based DPI-IPS Application.
Exposes REST APIs and real-time WebSocket streaming for all 4 frontend tabs:
1. Traffic & Summary (live KPIs, packet table, coverage summary, protocol chart, traffic over time, top talkers)
2. Detection & Prevention (alerts, severity escalation, signature rules, policy mode & drop threshold config)
3. Dashboard (DFA memory footprint |Q|, latency in us, detection metrics, category & severity charts)
4. DFA Trace Demo (interactive step-by-step DFA transition visualizer over custom or live payloads)
"""

import asyncio
from contextlib import asynccontextmanager
import os
from typing import Dict, List, Optional

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from capture_engine import list_host_interfaces
from engine import DPIEngine
from normalizer import NormalizerState, normalize_stream_chunk
from demo_traffic import SCENARIOS, evaluate_scenario_result, reset_engine, run_all, run_scenario
from dfa_engine import (
    FIGURE_6_RULES,
    MiniDFAStateLimitError,
    build_mini_dfa,
)


dpi_engine = DPIEngine()


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Automatically attach to live host PC network adapters on startup if privileges allow
    auto_iface = os.getenv("DPI_IFACE_PRIMARY")
    auto_iface_2 = os.getenv("DPI_IFACE_SECONDARY")
    try:
        dpi_engine.capture.start(iface_primary=auto_iface, iface_secondary=auto_iface_2)
    except Exception as exc:
        # Engine stays ready so the user can select an adapter or run elevated from the UI
        dpi_engine.capture.last_error = str(exc)
    yield
    dpi_engine.capture.stop()


app = FastAPI(
    title="Automata DPI-IPS Backend",
    description="Real-time Deterministic Finite Automaton (DFA) Deep Packet Inspection & Intrusion Prevention Backend",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class CaptureControlRequest(BaseModel):
    action: str = Field(..., description="'start' or 'stop'")
    iface_primary: Optional[str] = Field(None, description="Primary host network interface name (or 'all')")
    iface_secondary: Optional[str] = Field(None, description="Secondary interface for Linux AF_PACKET inline bridge")


class PolicyUpdateRequest(BaseModel):
    mode: Optional[str] = Field(None, description="'Prevention' or 'Detection'")
    drop_threshold: Optional[str] = Field(None, description="'Low', 'Medium', 'High', or 'Critical'")
    halt_on_drop: Optional[bool] = None
    validate_checksums: Optional[bool] = None
    drop_ipv4_fragments: Optional[bool] = None
    idle_timeout_sec: Optional[float] = None
    reorder_timeout_sec: Optional[float] = None
    fail_closed: Optional[bool] = None


class SignatureCreateRequest(BaseModel):
    sig_id: str
    name: str
    category: str
    base_severity: str
    cvss_score: float
    pattern: str
    protocol: str = "ANY"


class DFATraceRequest(BaseModel):
    payload: str = Field(..., description="Input payload string to trace through the compiled DFA")
    protocol: str = Field("HTTP", description="Protocol for normalization: HTTP, FTP, DNS, TELNET, RAW")
    normalize: bool = Field(True, description="Apply Section V.2.e protocol normalization before DFA scan")
    initial_state: int = Field(0, description="Starting DFA state q (default start state s=0)")


class DemoRunRequest(BaseModel):
    scenario_id: str
    mode: Optional[str] = Field("Prevention", description="'Prevention' or 'Detection'")


class DFAGraphRequest(BaseModel):
    payload: str = Field(..., description="Payload to trace")
    protocol: str = Field("HTTP")
    normalize: bool = Field(True)
    initial_state: int = Field(0)


class CustomPattern(BaseModel):
    id: str
    pattern: str


class DFAMiniRequest(BaseModel):
    sig_ids: Optional[List[str]] = None
    custom_patterns: Optional[List[CustomPattern]] = None
    payload: Optional[str] = None
    protocol: str = Field("HTTP")
    normalize: bool = Field(True)
    preset: Optional[str] = None


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "engine_running": dpi_engine.capture.is_running,
        "capture_mode": dpi_engine.capture.active_mode,
        "dfa_states": dpi_engine.dfa.num_states,
        "signatures_loaded": len(dpi_engine.rules),
    }


@app.get("/api/interfaces")
def get_interfaces():
    return {
        "interfaces": list_host_interfaces(),
        "active_interfaces": dpi_engine.capture.active_interfaces,
        "capture_mode": dpi_engine.capture.active_mode,
        "running": dpi_engine.capture.is_running,
        "last_error": dpi_engine.capture.last_error,
    }


@app.post("/api/capture")
def control_capture(req: CaptureControlRequest):
    act = req.action.strip().lower()
    if act == "stop":
        dpi_engine.capture.stop()
        return {"status": "Stopped"}
    if act == "start":
        try:
            res = dpi_engine.capture.start(
                iface_primary=req.iface_primary,
                iface_secondary=req.iface_secondary,
            )
            return res
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    raise HTTPException(status_code=400, detail="action must be 'start' or 'stop'")


@app.get("/api/state")
def get_full_state(
    protocol: str = Query("All"),
    status: str = Query("All"),
    search: str = Query(""),
    limit: int = Query(100, ge=1, le=500),
):
    """Returns full telemetry for Tabs 1, 2, 3, and 4."""
    return dpi_engine.get_state_snapshot(
        proto_filter=protocol,
        status_filter=status,
        search_query=search,
        limit=limit,
    )


@app.get("/api/flows/{conn_id}")
def get_flow_detail(conn_id: str):
    """Row-click inspection endpoint: returns 5-tuple, directional DFA states, and reorder buffer."""
    flows = dpi_engine.flow_table.snapshot_flows(limit=500)
    matched = [f for f in flows if f["conn_id"] == conn_id]
    if not matched:
        raise HTTPException(status_code=404, detail=f"Flow {conn_id} not found or expired.")
    return {"conn_id": conn_id, "directions": matched}


@app.post("/api/policy")
def update_policy(req: PolicyUpdateRequest):
    updates = req.model_dump(exclude_none=True)
    return {"policy": dpi_engine.update_policy(updates)}


@app.get("/api/signatures")
def list_signatures():
    return {
        "dfa_memory": dpi_engine.dfa.memory_stats(),
        "signatures": [
            {
                "sig_id": r.sig_id,
                "name": r.name,
                "category": r.category,
                "base_severity": r.base_severity,
                "cvss_score": r.cvss_score,
                "pattern": r.pattern,
                "protocol": r.protocol,
            }
            for r in dpi_engine.rules
        ],
    }


@app.post("/api/signatures")
def add_signature(req: SignatureCreateRequest):
    try:
        stats = dpi_engine.add_signature(
            sig_id=req.sig_id,
            name=req.name,
            category=req.category,
            base_severity=req.base_severity,
            cvss_score=req.cvss_score,
            pattern=req.pattern,
            protocol=req.protocol,
        )
        return {"status": "compiled", "dfa_memory": stats}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/dfa/trace")
def run_dfa_trace(req: DFATraceRequest):
    """
    Tab 4 ('4. DFA Trace Demo') endpoint:
    Normalizes the input payload (optional) and traces every single byte transition
    q_next = delta(q, a) through the single combined DFA M = (Q, Sigma, delta, s, F).
    """
    raw_bytes = req.payload.encode("latin-1", errors="replace")
    if req.normalize:
        norm_state = NormalizerState()
        processed_bytes = normalize_stream_chunk(raw_bytes, req.protocol.upper(), norm_state)
    else:
        processed_bytes = raw_bytes

    final_state, steps = dpi_engine.dfa.trace_bytes(processed_bytes, initial_state=req.initial_state)

    matched_rules = []
    seen_ids = set()
    for step in steps:
        for sid in step.matched_signatures:
            if sid not in seen_ids and sid in dpi_engine.dfa.rule_map:
                seen_ids.add(sid)
                r = dpi_engine.dfa.rule_map[sid]
                matched_rules.append({
                    "sig_id": r.sig_id,
                    "name": r.name,
                    "category": r.category,
                    "base_severity": r.base_severity,
                    "cvss_score": r.cvss_score,
                    "offset": step.offset,
                })

    return {
        "raw_input": req.payload,
        "normalized_input": processed_bytes.decode("latin-1", errors="replace"),
        "initial_state": req.initial_state,
        "final_state": final_state,
        "dfa_stats": dpi_engine.dfa.memory_stats(),
        "matched_rules": matched_rules,
        "steps": [
            {
                "offset": s.offset,
                "byte_hex": s.byte_hex,
                "char": s.char_repr,
                "prev_state": s.prev_state,
                "next_state": s.next_state,
                "is_accepting": s.is_accepting,
                "matched_signatures": s.matched_signatures,
            }
            for s in steps
        ],
    }


@app.get("/api/demo/scenarios")
def list_demo_scenarios():
    return {
        "scenarios": [
            {
                "id": s.id,
                "title": s.title,
                "what_demonstrates": s.description,
                "expected_sig_ids": s.expected_sig_ids,
                "expected_verdict": s.expected_verdict,
                "trace_payload": s.trace_payload,
            }
            for s in SCENARIOS
        ]
    }


def _byte_label(byte_val: int) -> str:
    if byte_val == 32:
        return "' '"
    if 32 <= byte_val <= 126:
        return chr(byte_val)
    return f"0x{byte_val:02X}"


def _normalize_payload(payload: str, protocol: str, normalize: bool):
    raw_bytes = payload.encode("latin-1", errors="replace")
    if normalize:
        norm_state = NormalizerState()
        processed_bytes = normalize_stream_chunk(
            raw_bytes, protocol.upper(), norm_state
        )
    else:
        processed_bytes = raw_bytes
    return payload, processed_bytes.decode("latin-1", errors="replace"), processed_bytes


def _trace_graph(
    dfa,
    payload: str,
    protocol: str,
    normalize: bool,
    initial_state: int,
    figure6: bool = False,
):
    raw_input, normalized_input, processed_bytes = _normalize_payload(
        payload, protocol, normalize
    )
    try:
        final_state, steps = dfa.trace_bytes(
            processed_bytes, initial_state=initial_state
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    visited = {initial_state, final_state}
    edge_counts = {}
    step_rows = []
    for step in steps:
        visited.add(step.prev_state)
        visited.add(step.next_state)
    nodes = [
        dfa.state_info(state, figure6=figure6)
        for state in sorted(visited)
    ]
    node_by_id = {node["id"]: node for node in nodes}
    for step in steps:
        key = (step.prev_state, step.next_state)
        edge_counts.setdefault(key, []).append(_byte_label(int(step.byte_hex, 16)))
        step_rows.append({
            "offset": step.offset,
            "char": step.char_repr,
            "byte_hex": step.byte_hex,
            "prev_state": step.prev_state,
            "next_state": step.next_state,
            "prev_display_name": node_by_id.get(step.prev_state, {}).get(
                "display_name", f"q{step.prev_state}"
            ),
            "next_display_name": node_by_id.get(step.next_state, {}).get(
                "display_name", f"q{step.next_state}"
            ),
            "is_accepting": step.is_accepting,
            "matched_signatures": step.matched_signatures,
        })

    edges = []
    for (source, target), labels in edge_counts.items():
        unique_labels = list(dict.fromkeys(labels))
        edges.append({
            "source": source,
            "target": target,
            "label": ", ".join(unique_labels),
            "bytes": unique_labels,
            "count": len(labels),
        })

    return {
        "raw_input": raw_input,
        "normalized_input": normalized_input,
        "initial_state": initial_state,
        "final_state": final_state,
        "steps": step_rows,
        "nodes": nodes,
        "edges": edges,
    }


@app.post("/api/dfa/trace-graph")
def run_dfa_trace_graph(req: DFAGraphRequest):
    return _trace_graph(
        dpi_engine.dfa,
        req.payload,
        req.protocol,
        req.normalize,
        req.initial_state,
    )


def _pattern_columns(dfa, figure6=False):
    if figure6:
        return "abcd"
    chars = []
    for rule in dfa.rules:
        pattern = rule.pattern
        i = 0
        while i < len(pattern):
            char = pattern[i]
            if char == "\\" and i + 1 < len(pattern):
                escaped = pattern[i + 1]
                if escaped in ("s", "d", "w", "x"):
                    i += 2
                    continue
                if escaped not in chars:
                    chars.append(escaped)
                i += 2
                continue
            if char not in ("[", "]", "^", "|", "(", ")", "{", "}", "*", "+", "?", "-"):
                if char not in chars:
                    chars.append(char)
            elif char == ".":
                if char not in chars:
                    chars.append(char)
            i += 1
    return "".join(chars)


def _mini_edges(dfa):
    def readable_byte(byte_val):
        if byte_val == ord(" "):
            return "␣"
        if 33 <= byte_val <= 126:
            return chr(byte_val)
        return f"0x{byte_val:02X}"

    edges = []
    for source in range(dfa.num_states):
        by_target = {}
        for byte_val in range(256):
            target = dfa._transition(source, byte_val)
            by_target.setdefault(target, set()).add(byte_val)

        default_target = max(by_target, key=lambda target: (len(by_target[target]), -target))
        explicit_targets = []
        default_bytes = set(by_target[default_target])

        for target, byte_values in by_target.items():
            if target == default_target:
                continue
            explicit_targets.append((target, byte_values))

        # The default edge represents bytes not listed on explicit target edges.
        explicit_values = set()
        for _, byte_values in explicit_targets:
            explicit_values.update(byte_values)

        elsewhere_labels = [readable_byte(v) for v in sorted(explicit_values)]
        default_labels = [readable_byte(v) for v in sorted(default_bytes)]
        # Bytes that share the default target are merged into this edge.
        edges.append({
            "source": source,
            "target": default_target,
            "label": "Σ∖{" + ",".join(sorted(set(elsewhere_labels), key=str)) + "}",
            "bytes": default_labels,
            "bytes_numeric": sorted(default_bytes),
            "count": len(default_bytes),
        })

        for target, byte_values in explicit_targets:
            edges.append({
                "source": source,
                "target": target,
                "label": ", ".join(readable_byte(v) for v in sorted(byte_values)),
                "bytes": [readable_byte(v) for v in sorted(byte_values)],
                "bytes_numeric": sorted(byte_values),
                "count": len(byte_values),
            })
    return edges


@app.post("/api/dfa/mini")
def run_mini_dfa(req: DFAMiniRequest):
    custom_patterns = (
        [{"id": item.id, "pattern": item.pattern} for item in req.custom_patterns]
        if req.custom_patterns
        else []
    )
    figure6 = req.preset == "figure6" and not (req.sig_ids or custom_patterns)
    if figure6:
        custom_patterns = [
            {"id": rule.sig_id, "pattern": rule.pattern}
            for rule in FIGURE_6_RULES
        ]

    try:
        dfa = build_mini_dfa(
            sig_ids=req.sig_ids,
            custom_patterns=custom_patterns,
            rule_map=dpi_engine.dfa.rule_map,
            max_states=40,
        )
    except (MiniDFAStateLimitError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    nodes = [
        dfa.state_info(state, figure6=figure6)
        for state in range(dfa.num_states)
    ]
    edges = _mini_edges(dfa)
    result = {
        "raw_input": req.payload or "",
        "normalized_input": req.payload or "",
        "initial_state": dfa.start_state,
        "final_state": dfa.start_state,
        "steps": [],
        "nodes": nodes,
        "edges": edges,
        "dfa_stats": dfa.memory_stats(),
        "transition_table": dfa.transition_table(
            explicit_chars=_pattern_columns(dfa, figure6),
            figure6=figure6,
        ),
    }
    if req.payload is not None:
        traced = _trace_graph(
            dfa,
            req.payload,
            req.protocol,
            req.normalize,
            dfa.start_state,
            figure6=figure6,
        )
        result["raw_input"] = traced["raw_input"]
        result["normalized_input"] = traced["normalized_input"]
        result["initial_state"] = traced["initial_state"]
        result["final_state"] = traced["final_state"]
        result["steps"] = traced["steps"]
        result["dfa_stats"] = dfa.memory_stats()
    return result


@app.post("/api/demo/run")
def run_demo(req: DemoRunRequest):
    mode = req.mode if req.mode in ("Prevention", "Detection") else "Prevention"
    if req.scenario_id == "all":
        return run_all(dpi_engine, mode=mode, reset=True)

    if req.scenario_id not in {s.id for s in SCENARIOS}:
        raise HTTPException(status_code=404, detail="Unknown demo scenario")

    reset_engine(dpi_engine)
    index = next(i for i, s in enumerate(SCENARIOS) if s.id == req.scenario_id)
    result = run_scenario(
        dpi_engine,
        req.scenario_id,
        mode=mode,
        source_port_base=41000 + index * 100,
    )
    result["status"] = "PASS" if evaluate_scenario_result(result) else "FAIL"
    return {
        "results": [result],
        "summary": {
            "passed": 1 if result["status"] == "PASS" else 0,
            "failed": 0 if result["status"] == "PASS" else 1,
            "total": 1,
            "passed_ids": [result["id"]] if result["status"] == "PASS" else [],
            "failed_ids": [] if result["status"] == "PASS" else [result["id"]],
        },
    }


@app.post("/api/demo/reset")
def reset_demo():
    reset_engine(dpi_engine)
    return {"status": "reset", "flows": 0, "packets": 0, "alerts": 0}


@app.websocket("/ws/live")
async def websocket_live_stream(websocket: WebSocket):
    """Pushes real-time PC traffic, KPIs, alerts, and flow snapshots to the frontend every 500ms."""
    await websocket.accept()
    try:
        while True:
            snapshot = dpi_engine.get_state_snapshot(limit=100)
            await websocket.send_json(snapshot)
            await asyncio.sleep(0.5)
    except WebSocketDisconnect:
        pass
    except Exception:
        pass


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=False)
