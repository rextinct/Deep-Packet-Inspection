"""
Core DPI-IPS Inspection Pipeline Orchestrator (Section V).
Connects:
1. Packet Capture & Preprocessing (integrity check)
2. Flow Tracking & TCP Stream Reassembly
3. Encryption Check & Streaming Protocol Normalization
4. Single Combined DFA Engine
5. Verdict Classification, Multi-Category Severity Escalation & Policy Enforcement (Detection vs Prevention)
6. Live Metrics Aggregation for all 4 UI Tabs
"""

from collections import Counter, deque
from dataclasses import dataclass
import threading
import time
from typing import Deque, Dict, List, Optional

from capture_engine import LivePacketCapture, list_host_interfaces
from dfa_engine import CompiledDFA
from flow_tracker import FlowTable
from normalizer import detect_encryption, normalize_stream_chunk
from packet_parser import parse_frame
from signatures import DEFAULT_SIGNATURES, SEVERITY_ORDER, SignatureRule


@dataclass
class EnginePolicy:
    mode: str = "Prevention"          # "Prevention" (alert & drop) | "Detection" (alert & forward)
    drop_threshold: str = "High"      # "Low" | "Medium" | "High" | "Critical"
    halt_on_drop: bool = True         # Section V.3.d: halt-on-drop vs all-match mode
    validate_checksums: bool = False  # Disabled by default when NIC checksum offload is active
    drop_ipv4_fragments: bool = False
    idle_timeout_sec: float = 60.0
    reorder_timeout_sec: float = 5.0
    max_flows: int = 10000
    fail_closed: bool = False


class DPIEngine:
    def __init__(self):
        self._lock = threading.RLock()
        self.policy = EnginePolicy()
        self.rules: List[SignatureRule] = list(DEFAULT_SIGNATURES)
        self.dfa = CompiledDFA(self.rules)
        self.flow_table = FlowTable(
            max_flows=self.policy.max_flows,
            idle_timeout_sec=self.policy.idle_timeout_sec,
            reorder_timeout_sec=self.policy.reorder_timeout_sec,
            fail_closed=self.policy.fail_closed,
        )

        # Live Counters & Telemetry (strictly populated from real captured packets)
        self.start_time: float = time.time()
        self.total_packets: int = 0
        self.total_bytes: int = 0
        self.inspected_plaintext_count: int = 0
        self.uninspected_encrypted_count: int = 0
        self.forwarded_not_inspected_count: int = 0  # IPv6, ICMP, ARP, fragments
        self.integrity_check_drops_count: int = 0
        self.dropped_packets_count: int = 0
        self.matched_packets_count: int = 0

        # Protocol breakdown & top talkers
        self.l4_protocol_counts: Counter = Counter()
        self.l7_protocol_counts: Counter = Counter()
        self.source_ip_counts: Counter = Counter()
        self.dest_port_counts: Counter = Counter()
        self.category_counts: Counter = Counter()
        self.severity_counts: Counter = Counter()

        # Rolling ring buffers for UI tables and charts
        self.recent_packets: Deque[dict] = deque(maxlen=500)
        self.alerts: Deque[dict] = deque(maxlen=500)
        self.event_logs: Deque[dict] = deque(maxlen=1000)

        # Time-series history (1-second buckets for last 15 minutes = 900 seconds)
        self.timeseries: Deque[dict] = deque(maxlen=900)
        self._cur_bucket_sec: int = int(time.time())
        self._cur_bucket_pkts: int = 0
        self._cur_bucket_bytes: int = 0
        self._cur_bucket_drops: int = 0
        self._latency_samples_us: Deque[float] = deque(maxlen=1000)

        self.capture = LivePacketCapture(packet_callback=self.process_raw_packet)

    def _flush_time_bucket(self, now: float):
        sec = int(now)
        if sec > self._cur_bucket_sec:
            pps = self._cur_bucket_pkts
            mbps = round((self._cur_bucket_bytes * 8) / 1_000_000, 3)
            self.timeseries.append({
                "timestamp": self._cur_bucket_sec,
                "time": time.strftime("%H:%M:%S", time.localtime(self._cur_bucket_sec)),
                "pps": pps,
                "mbps": mbps,
                "drops": self._cur_bucket_drops,
            })
            # Fill quiet intermediate seconds up to 15 minutes
            gap = min(sec - self._cur_bucket_sec - 1, 60)
            for offset in range(1, gap + 1):
                t = self._cur_bucket_sec + offset
                self.timeseries.append({
                    "timestamp": t,
                    "time": time.strftime("%H:%M:%S", time.localtime(t)),
                    "pps": 0,
                    "mbps": 0.0,
                    "drops": 0,
                })
            self._cur_bucket_sec = sec
            self._cur_bucket_pkts = 0
            self._cur_bucket_bytes = 0
            self._cur_bucket_drops = 0

    def process_raw_packet(
        self,
        raw_frame: bytes,
        timestamp: Optional[float] = None,
        has_ethernet_header: bool = True,
        ingress_iface: Optional[str] = None,
    ) -> bool:
        """
        Full inline inspection pipeline for a single captured packet.
        Returns True if the verdict is Forwarded, False if Dropped.
        """
        t0 = time.perf_counter()
        now = timestamp if timestamp is not None else time.time()

        pkt = parse_frame(
            raw_frame,
            timestamp=now,
            validate_checksums=self.policy.validate_checksums,
            has_ethernet_header=has_ethernet_header,
        )
        pkt.ingress_iface = ingress_iface

        with self._lock:
            self._flush_time_bucket(now)
            self.total_packets += 1
            self.total_bytes += pkt.byte_length
            self._cur_bucket_pkts += 1
            self._cur_bucket_bytes += pkt.byte_length

            time_str = time.strftime("%H:%M:%S", time.localtime(now))
            prevention_mode = self.policy.mode.lower() == "prevention"

            # 1. Integrity Check Drop (Section V.1.c)
            if not pkt.is_valid_integrity:
                self.integrity_check_drops_count += 1
                self.dropped_packets_count += 1
                self._cur_bucket_drops += 1
                self._record_packet_row(
                    time_str, pkt, status="Malformed", action="Dropped",
                    detail=pkt.integrity_error
                )
                self._record_latency(t0)
                return False

            # 2. Non-IPv4 / Non-TCP-UDP / IPv4 Fragments (Section V.1.b & V.1.c)
            if not pkt.is_ipv4 or pkt.protocol not in ("TCP", "UDP") or pkt.is_fragment:
                self.l4_protocol_counts[pkt.protocol] += 1
                if pkt.is_fragment and prevention_mode and self.policy.drop_ipv4_fragments:
                    self.dropped_packets_count += 1
                    self._cur_bucket_drops += 1
                    self._record_packet_row(time_str, pkt, status="Fragment", action="Dropped")
                    self._record_latency(t0)
                    return False

                self.forwarded_not_inspected_count += 1
                self._record_packet_row(time_str, pkt, status="Uninspected", action="Forwarded")
                self._record_latency(t0)
                return True

            # Update protocol & top talker telemetry
            self.l4_protocol_counts[pkt.protocol] += 1
            self.l7_protocol_counts[pkt.l7_protocol] += 1
            self.source_ip_counts[pkt.src_ip] += 1
            if pkt.dst_port > 0:
                self.dest_port_counts[pkt.dst_port] += 1

            # 3. Flow Tracking (Section V.2.a)
            stream, flow_status = self.flow_table.get_or_create_stream(pkt)
            if stream is None:
                if flow_status == "TABLE_FULL_DROP":
                    self.dropped_packets_count += 1
                    self._cur_bucket_drops += 1
                    self._record_packet_row(time_str, pkt, status="TableFull", action="Dropped")
                    self._record_latency(t0)
                    return False
                self.forwarded_not_inspected_count += 1
                self._record_packet_row(time_str, pkt, status="Uninspected", action="Forwarded")
                self._record_latency(t0)
                return True

            # If connection is already marked blocked, drop all subsequent packets in both directions (Section V.3.d)
            if stream.conn.blocked and prevention_mode:
                self.dropped_packets_count += 1
                self._cur_bucket_drops += 1
                self._record_packet_row(
                    time_str, pkt, status="Matched", action="Dropped",
                    conn_id=stream.conn.conn_id, detail="Blocked connection"
                )
                self._record_latency(t0)
                return False

            # 4. TCP Stream Reassembly vs Per-Datagram UDP (Section V.2.b)
            if pkt.protocol == "TCP":
                bytes_to_scan, reasm_status = self.flow_table.reassemble_tcp(
                    stream, pkt, prevention_mode=prevention_mode
                )
                if reasm_status == "REORDER_OVERFLOW_DROP":
                    self.dropped_packets_count += 1
                    self._cur_bucket_drops += 1
                    self._record_packet_row(
                        time_str, pkt, status="Matched", action="Dropped",
                        conn_id=stream.conn.conn_id, detail="Reorder buffer overflow"
                    )
                    self._record_latency(t0)
                    return False
            else:
                # UDP datagrams are inspected individually with DFA reset to s=0
                bytes_to_scan = pkt.payload
                stream.dfa_state = 0
                reasm_status = "UDP_DATAGRAM"

            if not bytes_to_scan:
                # Control segment (SYN/ACK/FIN/RST) or buffered out-of-order segment
                status_label = "Uninspected" if stream.conn.uninspected else "Unflagged"
                self._record_packet_row(
                    time_str, pkt, status=status_label, action="Forwarded",
                    conn_id=stream.conn.conn_id, detail=reasm_status
                )
                self._record_latency(t0)
                return True

            # 5. Encryption Check (Section V.2.d)
            if not stream.conn.uninspected:
                is_enc, enc_proto = detect_encryption(bytes_to_scan, pkt.src_port, pkt.dst_port)
                if is_enc:
                    stream.conn.uninspected = True
                    stream.conn.uninspected_reason = enc_proto
                    if enc_proto in ("TLS", "TLS/HTTPS"):
                        stream.conn.l7_protocol = "HTTPS"
                    elif enc_proto == "SSH":
                        stream.conn.l7_protocol = "SSH"

            if stream.conn.uninspected:
                self.uninspected_encrypted_count += 1
                self._record_packet_row(
                    time_str, pkt, status="Uninspected", action="Forwarded",
                    conn_id=stream.conn.conn_id, detail=stream.conn.uninspected_reason
                )
                self._record_latency(t0)
                return True

            # 6. Streaming Normalization (Section V.2.e)
            normalized_bytes = normalize_stream_chunk(
                bytes_to_scan, stream.conn.l7_protocol, stream.normalizer_state
            )
            if normalized_bytes:
                preview_text = normalized_bytes[:160].decode("latin-1", errors="replace")
                stream.last_payload_preview = preview_text

            # 7. Combined DFA Byte-by-Byte Scan (Section V.3.c & V.3.d)
            self.inspected_plaintext_count += 1
            start_offset = stream.normalized_offset
            new_state, raw_matches = self.dfa.scan_bytes(stream.dfa_state, normalized_bytes)
            stream.dfa_state = new_state
            stream.normalized_offset += len(normalized_bytes)

            if not raw_matches:
                self._record_packet_row(
                    time_str, pkt, status="Unflagged", action="Forwarded",
                    conn_id=stream.conn.conn_id
                )
                self._record_latency(t0)
                return True

            # 8. Verdict Classification, Escalation & Alert Generation (Section V.4 & V.5)
            self.matched_packets_count += 1
            matched_rules: List[SignatureRule] = []
            match_offsets: Dict[str, int] = {}
            seen_ids_in_pkt = set()
            for rel_off, sig_ids in raw_matches:
                for sid in sig_ids:
                    if sid not in seen_ids_in_pkt and sid in self.dfa.rule_map:
                        seen_ids_in_pkt.add(sid)
                        matched_rules.append(self.dfa.rule_map[sid])
                    if sid in self.dfa.rule_map:
                        match_offsets.setdefault(sid, start_offset + rel_off)

            newly_alerted_ids = stream.conn.record_matches(matched_rules)
            running_sev = stream.conn.running_severity
            threshold_rank = SEVERITY_ORDER.get(self.policy.drop_threshold, 3)
            should_drop = prevention_mode and (SEVERITY_ORDER[running_sev] >= threshold_rank)

            if should_drop:
                stream.conn.blocked = True
                self.dropped_packets_count += 1
                self._cur_bucket_drops += 1
                action_str = "Dropped"
            else:
                action_str = "Forwarded"

            for rule in matched_rules:
                self.category_counts[rule.category] += 1
                self.severity_counts[running_sev] += 1
                if rule.sig_id in newly_alerted_ids:
                    alert_entry = {
                        "id": f"ALT-{len(self.alerts) + 1:05d}",
                        "timestamp": now,
                        "time": time_str,
                        "conn_id": stream.conn.conn_id,
                        "ingress_iface": ingress_iface,
                        "src": f"{pkt.src_ip}:{pkt.src_port}",
                        "dst": f"{pkt.dst_ip}:{pkt.dst_port}",
                        "protocol": pkt.protocol,
                        "l7": stream.conn.l7_protocol,
                        "sig_id": rule.sig_id,
                        "signature_name": rule.name,
                        "category": rule.category,
                        "base_severity": rule.base_severity,
                        "running_severity": running_sev,
                        "cvss": rule.cvss_score,
                        "offset": match_offsets.get(rule.sig_id, start_offset),
                        "tcp_seq": pkt.tcp_seq,
                        "action": action_str,
                        "repeat_count": stream.conn.alerted_signatures[rule.sig_id],
                    }
                    self.alerts.appendleft(alert_entry)
                    self.event_logs.appendleft(alert_entry)

            matched_summary = ", ".join(r.sig_id for r in matched_rules)
            self._record_packet_row(
                time_str, pkt, status="Matched", action=action_str,
                conn_id=stream.conn.conn_id, detail=matched_summary
            )
            self._record_latency(t0)
            return not should_drop

    def _record_packet_row(
        self,
        time_str: str,
        pkt,
        status: str,
        action: str,
        conn_id: str = "",
        detail: str = "",
    ):
        self.recent_packets.appendleft({
            "time": time_str,
            "timestamp": pkt.timestamp,
            "conn_id": conn_id,
            "src": f"{pkt.src_ip}:{pkt.src_port}" if pkt.src_port else pkt.src_ip,
            "dst": f"{pkt.dst_ip}:{pkt.dst_port}" if pkt.dst_port else pkt.dst_ip,
            "proto": pkt.protocol,
            "l7": pkt.l7_protocol,
            "ingress_iface": getattr(pkt, "ingress_iface", None),
            "status": status,      # Unflagged | Uninspected | Matched | Malformed | Fragment
            "action": action,      # Forwarded | Dropped
            "bytes": pkt.byte_length,
            "detail": detail,
        })

    def _record_latency(self, t0: float):
        elapsed_us = (time.perf_counter() - t0) * 1_000_000.0
        self._latency_samples_us.append(elapsed_us)

    def update_policy(self, updates: dict) -> dict:
        with self._lock:
            if "mode" in updates and updates["mode"] in ("Prevention", "Detection"):
                self.policy.mode = updates["mode"]
            if "drop_threshold" in updates and updates["drop_threshold"] in SEVERITY_ORDER:
                self.policy.drop_threshold = updates["drop_threshold"]
            if "halt_on_drop" in updates:
                self.policy.halt_on_drop = bool(updates["halt_on_drop"])
            if "validate_checksums" in updates:
                self.policy.validate_checksums = bool(updates["validate_checksums"])
            if "drop_ipv4_fragments" in updates:
                self.policy.drop_ipv4_fragments = bool(updates["drop_ipv4_fragments"])
            if "idle_timeout_sec" in updates:
                self.policy.idle_timeout_sec = float(updates["idle_timeout_sec"])
                self.flow_table.idle_timeout_sec = self.policy.idle_timeout_sec
            if "reorder_timeout_sec" in updates:
                self.policy.reorder_timeout_sec = float(updates["reorder_timeout_sec"])
                self.flow_table.reorder_timeout_sec = self.policy.reorder_timeout_sec
            if "fail_closed" in updates:
                self.policy.fail_closed = bool(updates["fail_closed"])
                self.flow_table.fail_closed = self.policy.fail_closed
            return self.get_policy_dict()

    def get_policy_dict(self) -> dict:
        return {
            "mode": self.policy.mode,
            "drop_threshold": self.policy.drop_threshold,
            "halt_on_drop": self.policy.halt_on_drop,
            "validate_checksums": self.policy.validate_checksums,
            "drop_ipv4_fragments": self.policy.drop_ipv4_fragments,
            "idle_timeout_sec": self.policy.idle_timeout_sec,
            "reorder_timeout_sec": self.policy.reorder_timeout_sec,
            "max_flows": self.policy.max_flows,
            "fail_closed": self.policy.fail_closed,
        }

    def add_signature(self, sig_id: str, name: str, category: str, base_severity: str, cvss_score: float, pattern: str, protocol: str = "ANY") -> dict:
        with self._lock:
            if any(r.sig_id == sig_id for r in self.rules):
                raise ValueError(f"Signature ID '{sig_id}' already exists.")
            new_rule = SignatureRule(
                sig_id=sig_id,
                name=name,
                category=category,
                base_severity=base_severity,
                cvss_score=cvss_score,
                pattern=pattern,
                protocol=protocol.upper(),
            )
            updated_rules = self.rules + [new_rule]
            # Recompile single combined DFA M=(Q, Sigma, delta, s, F)
            new_dfa = CompiledDFA(updated_rules)
            self.rules = updated_rules
            self.dfa = new_dfa
            return self.dfa.memory_stats()

    def get_state_snapshot(
        self,
        proto_filter: str = "All",
        status_filter: str = "All",
        search_query: str = "",
        limit: int = 100,
    ) -> dict:
        with self._lock:
            now = time.time()
            self._flush_time_bucket(now)
            self.flow_table.cleanup_expired(now)

            latest_bucket = self.timeseries[-1] if self.timeseries else {"pps": 0, "mbps": 0.0}
            avg_latency_us = (
                round(sum(self._latency_samples_us) / len(self._latency_samples_us), 2)
                if self._latency_samples_us
                else 0.0
            )

            # Filter live traffic table for Tab 1
            filtered_packets = []
            q_lower = search_query.strip().lower()
            for row in self.recent_packets:
                if proto_filter != "All" and row["proto"].upper() != proto_filter.upper() and row["l7"].upper() != proto_filter.upper():
                    continue
                if status_filter != "All" and row["status"].lower() != status_filter.lower():
                    continue
                if q_lower and (q_lower not in row["src"].lower() and q_lower not in row["dst"].lower()):
                    continue
                filtered_packets.append(row)
                if len(filtered_packets) >= limit:
                    break

            top_src_ips = [{"ip": ip, "packets": cnt} for ip, cnt in self.source_ip_counts.most_common(10)]
            top_dst_ports = [{"port": port, "packets": cnt} for port, cnt in self.dest_port_counts.most_common(10)]

            return {
                "engine": {
                    "status": "Running" if self.capture.is_running else "Stopped",
                    "capture_mode": self.capture.active_mode,
                    "interfaces": self.capture.active_interfaces,
                    "last_error": self.capture.last_error,
                    "uptime_sec": round(now - self.start_time, 1),
                    "avg_latency_us": avg_latency_us,
                },
                "policy": self.get_policy_dict(),
                "kpis": {
                    "packets_per_sec": latest_bucket["pps"],
                    "throughput_mbps": latest_bucket["mbps"],
                    "active_flows": self.flow_table.active_flow_count(),
                    "uninspected_encrypted": self.uninspected_encrypted_count,
                    "dropped": self.dropped_packets_count,
                    "total_packets": self.total_packets,
                    "matched_packets": self.matched_packets_count,
                },
                "summary": {
                    "inspected_plaintext": self.inspected_plaintext_count,
                    "uninspected_tls_ssh": self.uninspected_encrypted_count,
                    "forwarded_not_inspected": self.forwarded_not_inspected_count,
                    "integrity_check_drops": self.integrity_check_drops_count,
                    "l4_breakdown": dict(self.l4_protocol_counts),
                    "l7_breakdown": dict(self.l7_protocol_counts),
                },
                "live_traffic": filtered_packets,
                "traffic_over_time": list(self.timeseries),
                "top_talkers": {
                    "source_ips": top_src_ips,
                    "destination_ports": top_dst_ports,
                },
                "detection_and_prevention": {
                    "alerts": list(self.alerts)[:limit],
                    "category_breakdown": dict(self.category_counts),
                    "severity_breakdown": dict(self.severity_counts),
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
                        for r in self.rules
                    ],
                },
                "dfa_stats": self.dfa.memory_stats(),
                "flows": self.flow_table.snapshot_flows(limit=50),
                "available_interfaces": list_host_interfaces(),
            }
