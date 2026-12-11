# Automata DPI-IPS Backend (Real-Time PC Capture)

Python backend implementing the **Application of Finite Automata in Deep Packet Inspection for Network Intrusion Detection** architecture (`AutoMata (3).pdf`) and powering all four tabs of your frontend UI:
1. **1. Traffic & Summary** — Live KPIs (`Packets/sec`, `Throughput Mbps`, `Active flows`, `Uninspected`, `Dropped`), filterable live packet table, inspection coverage summary, L4/L7 protocol breakdown, 15-minute traffic time series, and top talkers.
2. **2. Detection & Prevention** — Deduplicated signature alerts, multi-category severity escalation, policy switching (`Prevention` vs `Detection`), configurable `drop_threshold`, and live signature compilation.
3. **3. Dashboard** — Combined DFA memory footprint (`|Q|`, transition table size, accepting states `|F|`), per-packet processing latency (`µs`), and attack category/severity telemetry.
4. **4. DFA Trace Demo** — Byte-by-byte transition trace (`q -> delta(q, a)`) through the compiled DFA $M = (Q, \Sigma, \delta, s, F)$ with protocol normalization.

## Prerequisites (Connecting to Your PC's Live Network)
- **Python 3.10+**
- **Windows:** Install [Npcap](https://npcap.com/) (check *"Install Npcap in WinPcap API-compatible Mode"*) and run your terminal as **Administrator**.
- **Linux:** Run with `sudo` or grant raw capture capability (`sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)`). For inline two-interface bridging (`AF_PACKET`), pass `DPI_IFACE_PRIMARY` and `DPI_IFACE_SECONDARY` (with offloads disabled via `ethtool -K <if> gro off lro off tso off gso off`).

## Installation & Running

```bash
py -m venv .venv

# Windows
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m uvicorn main:app --host 127.0.0.1 --port 8000

# Linux/macOS
pip install -r requirements.txt
uvicorn main:app --host 127.0.0.1 --port 8000
```

The API starts at `http://127.0.0.1:8000`. Live packet capture may require Npcap and
an elevated terminal on Windows; the API remains available if automatic capture
cannot start. The combined DFA lazily materializes reachable states and byte
transitions, and its reported table metrics describe the materialized portion.

- **Live WebSocket Stream:** `ws://127.0.0.1:8000/ws/live`
- **REST Snapshot (for polling):** `GET http://127.0.0.1:8000/api/state`
- **Interactive API Docs:** `http://127.0.0.1:8000/docs`

## Demo mode

Run the synthetic presentation demo entirely inside the real DPI engine. It uses
hand-crafted Scapy Ethernet/IPv4/TCP frames and never sends packets to a network
interface.

Start the backend and frontend:

```bash
cd backend
py -m uvicorn main:app --host 127.0.0.1 --port 8000

cd ..
npm install
npm run dev
```

Open the **5. Attack Demo** tab. Choose Prevention or Detection, run one scenario,
or run all scenarios. Use Reset to clear demo alerts, flows, counters, and packets.

Fallback command-line runner:

```bash
cd backend
py run_demo.py
```

The demo restores the engine policy and checksum setting after each scenario.
