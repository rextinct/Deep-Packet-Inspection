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
from typing import Optional

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from capture_engine import list_host_interfaces
from engine import DPIEngine
from normalizer import NormalizerState, normalize_stream_chunk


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
