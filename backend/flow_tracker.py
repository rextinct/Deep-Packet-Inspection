"""
Flow Tracking, TCP Stream Reassembly & Bidirectional Connection State (Sections V.2 and V.4).
- 5-tuple directional stream tracking with TCP sequence modulo 2^32 arithmetic
- Bounded out-of-order segment reorder buffer with first-wins overlap trimming
- Per-flow DFA state preservation across TCP segments
- Multi-category severity escalation (Section V.4.a) & alert deduplication (Section V.5.b)
"""

from dataclasses import dataclass, field
import time
from typing import Dict, List, Optional, Set, Tuple
from normalizer import NormalizerState
from packet_parser import ParsedPacket, TCP_FIN, TCP_RST, TCP_SYN
from signatures import ORDER_TO_SEVERITY, SEVERITY_ORDER


FlowTuple = Tuple[str, str, int, str, int]  # (Protocol, SrcIP, SrcPort, DstIP, DstPort)


def canonical_connection_key(pkt: ParsedPacket) -> Tuple[str, Tuple[str, int], Tuple[str, int]]:
    ep1 = (pkt.src_ip, pkt.src_port)
    ep2 = (pkt.dst_ip, pkt.dst_port)
    return (pkt.protocol, min(ep1, ep2), max(ep1, ep2))


@dataclass
class ConnectionRecord:
    conn_id: str
    protocol: str
    client_ip: str
    client_port: int
    server_ip: str
    server_port: int
    l7_protocol: str
    created_at: float
    last_seen: float
    blocked: bool = False
    uninspected: bool = False
    uninspected_reason: str = ""
    categories_seen: Set[str] = field(default_factory=set)
    max_base_severity: str = "None"
    running_severity: str = "None"
    alerted_signatures: Dict[str, int] = field(default_factory=dict)  # sig_id -> repeat count
    total_packets: int = 0
    total_bytes: int = 0
    syn_seen: bool = False
    fin_directions: Set[FlowTuple] = field(default_factory=set)

    def record_matches(self, matched_rules: list) -> List[str]:
        """
        Updates running event severity (with multi-category escalation per Section V.4.a)
        and returns newly triggered signature IDs for deduplicated alert generation (Section V.5.b).
        """
        newly_alerted: List[str] = []
        for rule in matched_rules:
            self.categories_seen.add(rule.category)
            if SEVERITY_ORDER[rule.base_severity] > SEVERITY_ORDER[self.max_base_severity]:
                self.max_base_severity = rule.base_severity

            if rule.sig_id not in self.alerted_signatures:
                self.alerted_signatures[rule.sig_id] = 1
                newly_alerted.append(rule.sig_id)
            else:
                self.alerted_signatures[rule.sig_id] += 1

        # Escalate by one tier (up to Critical) if >= 2 distinct categories matched
        base_rank = SEVERITY_ORDER[self.max_base_severity]
        if len(self.categories_seen) >= 2 and base_rank > 0:
            escalated_rank = min(4, base_rank + 1)
        else:
            escalated_rank = base_rank

        self.running_severity = ORDER_TO_SEVERITY[escalated_rank]
        return newly_alerted


@dataclass
class StreamEntry:
    flow_tuple: FlowTuple
    conn: ConnectionRecord
    next_expected_seq: Optional[int] = None
    reorder_buffer: Dict[int, bytes] = field(default_factory=dict)  # seq -> payload bytes
    reorder_timestamps: Dict[int, float] = field(default_factory=dict)
    dfa_state: int = 0
    normalizer_state: NormalizerState = field(default_factory=NormalizerState)
    normalized_offset: int = 0
    last_seen: float = field(default_factory=time.time)
    last_payload_preview: str = ""

    def buffered_bytes_count(self) -> int:
        return sum(len(chunk) for chunk in self.reorder_buffer.values())


def _seq_diff(a: int, b: int) -> int:
    """Signed 32-bit TCP sequence difference (a - b) modulo 2^32."""
    diff = (a - b) & 0xFFFFFFFF
    if diff >= 0x80000000:
        diff -= 0x100000000
    return diff


class FlowTable:
    def __init__(
        self,
        max_flows: int = 10000,
        idle_timeout_sec: float = 60.0,
        reorder_timeout_sec: float = 5.0,
        max_reorder_bytes: int = 65536,
        fail_closed: bool = False,
        require_tcp_handshake: bool = False,  # False allows immediate inspection on live host interfaces
    ):
        self.max_flows = max_flows
        self.idle_timeout_sec = idle_timeout_sec
        self.reorder_timeout_sec = reorder_timeout_sec
        self.max_reorder_bytes = max_reorder_bytes
        self.fail_closed = fail_closed
        self.require_tcp_handshake = require_tcp_handshake

        self.streams: Dict[FlowTuple, StreamEntry] = {}
        self.connections: Dict[Tuple, ConnectionRecord] = {}
        self._conn_counter: int = 0

    def active_flow_count(self) -> int:
        return len(self.streams)

    def cleanup_expired(self, now: float) -> int:
        expired_keys = [
            ft for ft, st in self.streams.items()
            if (now - st.last_seen) > self.idle_timeout_sec
        ]
        for ft in expired_keys:
            st = self.streams.pop(ft, None)
            if st:
                ckey = (st.conn.protocol, (st.conn.client_ip, st.conn.client_port), (st.conn.server_ip, st.conn.server_port))
                self.connections.pop(ckey, None)
        return len(expired_keys)

    def _evict_oldest_if_full(self, now: float) -> bool:
        if len(self.streams) < self.max_flows:
            return True
        self.cleanup_expired(now)
        if len(self.streams) < self.max_flows:
            return True
        # Evict oldest stream entry (Section V.2.c)
        oldest_ft = min(self.streams.keys(), key=lambda k: self.streams[k].last_seen)
        st = self.streams.pop(oldest_ft)
        ckey = (st.conn.protocol, (st.conn.client_ip, st.conn.client_port), (st.conn.server_ip, st.conn.server_port))
        self.connections.pop(ckey, None)
        return True

    def get_or_create_stream(self, pkt: ParsedPacket) -> Tuple[Optional[StreamEntry], str]:
        """
        Retrieves or creates the directional StreamEntry for `pkt`.
        Returns (StreamEntry | None, status_note).
        """
        now = pkt.timestamp
        ft: FlowTuple = (pkt.protocol, pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port)
        ckey = canonical_connection_key(pkt)

        if ft in self.streams:
            st = self.streams[ft]
            st.last_seen = now
            st.conn.last_seen = now
            st.conn.total_packets += 1
            st.conn.total_bytes += pkt.byte_length
            if st.conn.l7_protocol == "OTHER" and pkt.l7_protocol != "OTHER":
                st.conn.l7_protocol = pkt.l7_protocol
            return st, "OK"

        # New stream
        if not self._evict_oldest_if_full(now):
            return None, "TABLE_FULL_DROP" if self.fail_closed else "TABLE_FULL_UNINSPECTED"

        conn = self.connections.get(ckey)
        if conn is None:
            self._conn_counter += 1
            is_syn = pkt.protocol == "TCP" and (pkt.tcp_flags & TCP_SYN) != 0
            uninspected = False
            reason = ""
            if pkt.protocol == "TCP" and self.require_tcp_handshake and not is_syn:
                uninspected = True
                reason = "Mid-stream TCP (no SYN observed)"

            conn = ConnectionRecord(
                conn_id=f"FLOW-{self._conn_counter:06d}",
                protocol=pkt.protocol,
                client_ip=pkt.src_ip,
                client_port=pkt.src_port,
                server_ip=pkt.dst_ip,
                server_port=pkt.dst_port,
                l7_protocol=pkt.l7_protocol,
                created_at=now,
                last_seen=now,
                uninspected=uninspected,
                uninspected_reason=reason,
                syn_seen=is_syn,
            )
            self.connections[ckey] = conn

        conn.total_packets += 1
        conn.total_bytes += pkt.byte_length

        init_seq: Optional[int] = None
        if pkt.protocol == "TCP":
            if (pkt.tcp_flags & TCP_SYN) != 0:
                init_seq = (pkt.tcp_seq + 1) & 0xFFFFFFFF
            else:
                init_seq = pkt.tcp_seq

        st = StreamEntry(
            flow_tuple=ft,
            conn=conn,
            next_expected_seq=init_seq,
            last_seen=now,
        )
        self.streams[ft] = st
        return st, "OK"

    def reassemble_tcp(
        self,
        st: StreamEntry,
        pkt: ParsedPacket,
        prevention_mode: bool,
    ) -> Tuple[bytes, str]:
        """
        Performs TCP stream reassembly (Section V.2.b):
        - Releases in-order segments immediately
        - Buffers out-of-order segments up to `max_reorder_bytes`
        - Trims retransmitted/overlapping bytes first-wins
        - Handles gap timeouts / buffer overflow per policy
        Returns (in_order_bytes_to_scan, reassembly_status).
        """
        seq = pkt.tcp_seq
        payload = pkt.payload
        now = pkt.timestamp

        # Handle FIN / RST control flags
        if (pkt.tcp_flags & TCP_RST) != 0:
            if st.next_expected_seq is None or abs(_seq_diff(seq, st.next_expected_seq)) <= 65535:
                self.streams.pop(st.flow_tuple, None)
                return b"", "RST_CLOSED"

        if (pkt.tcp_flags & TCP_FIN) != 0:
            st.conn.fin_directions.add(st.flow_tuple)

        if not payload:
            return b"", "NO_PAYLOAD"

        if st.next_expected_seq is None:
            st.next_expected_seq = seq

        expected = st.next_expected_seq
        diff = _seq_diff(seq, expected)

        # Case 1: Retransmission or overlapping segment (seq < expected)
        if diff < 0:
            overlap = -diff
            if overlap >= len(payload):
                # Fully duplicate segment -> forward without rescanning
                return b"", "DUPLICATE_SEGMENT"
            # Trim already-seen prefix (first-wins policy)
            payload = payload[overlap:]
            seq = expected
            diff = 0

        # Case 2: Out-of-order segment (seq > expected)
        if diff > 0:
            # Check gap timeout on existing buffered segments
            oldest_ts = min(st.reorder_timestamps.values(), default=now)
            if (now - oldest_ts) > self.reorder_timeout_sec or (st.buffered_bytes_count() + len(payload)) > self.max_reorder_bytes:
                if prevention_mode:
                    st.conn.blocked = True
                    return b"", "REORDER_OVERFLOW_DROP"
                else:
                    # Detection mode default: skip gap, reset DFA to s=0, and advance expected seq
                    st.dfa_state = 0
                    st.next_expected_seq = seq
                    st.reorder_buffer.clear()
                    st.reorder_timestamps.clear()
            else:
                if seq not in st.reorder_buffer:
                    st.reorder_buffer[seq] = payload
                    st.reorder_timestamps[seq] = now
                return b"", "BUFFERED_OUT_OF_ORDER"

        # Case 3: In-order segment (seq == expected) -> release this + any contiguous buffered chunks
        released = bytearray(payload)
        expected = (seq + len(payload)) & 0xFFFFFFFF

        while st.reorder_buffer:
            # Find any buffered segment starting at or before `expected`
            ready_seqs = [s for s in st.reorder_buffer if _seq_diff(s, expected) <= 0]
            if not ready_seqs:
                break
            nxt_s = min(ready_seqs, key=lambda s: _seq_diff(s, expected))
            chunk = st.reorder_buffer.pop(nxt_s)
            st.reorder_timestamps.pop(nxt_s, None)
            trim = _seq_diff(expected, nxt_s)
            if trim < len(chunk):
                new_part = chunk[trim:]
                released.extend(new_part)
                expected = (expected + len(new_part)) & 0xFFFFFFFF

        st.next_expected_seq = expected
        return bytes(released), "RELEASED"

    def snapshot_flows(self, limit: int = 100) -> List[dict]:
        """Returns live flow details for row click inspection in the UI."""
        items = sorted(self.streams.values(), key=lambda s: s.last_seen, reverse=True)[:limit]
        out = []
        for st in items:
            out.append({
                "conn_id": st.conn.conn_id,
                "five_tuple": f"{st.flow_tuple[0]} {st.flow_tuple[1]}:{st.flow_tuple[2]} -> {st.flow_tuple[3]}:{st.flow_tuple[4]}",
                "protocol": st.flow_tuple[0],
                "src": f"{st.flow_tuple[1]}:{st.flow_tuple[2]}",
                "dst": f"{st.flow_tuple[3]}:{st.flow_tuple[4]}",
                "l7": st.conn.l7_protocol,
                "dfa_state": st.dfa_state,
                "next_expected_seq": st.next_expected_seq,
                "reorder_buffer_segments": len(st.reorder_buffer),
                "reorder_buffer_bytes": st.buffered_bytes_count(),
                "normalizer_region": st.normalizer_state.http_region,
                "blocked": st.conn.blocked,
                "uninspected": st.conn.uninspected,
                "running_severity": st.conn.running_severity,
                "categories_seen": sorted(st.conn.categories_seen),
                "total_packets": st.conn.total_packets,
                "total_bytes": st.conn.total_bytes,
                "payload_preview": st.last_payload_preview,
            })
        return out
