"""
Real-Time PC Network Capture & Inline Bridge Interface (Section V.1.a).
Connects directly to the host PC's live network interfaces:
- Linux: supports dual-interface inline bridge via raw AF_PACKET sockets (or single-interface live monitor)
- Windows / macOS: connects to real host network interfaces via Scapy / Npcap live capture
No hardcoded traffic or mock generators—captures genuine packets from the host machine.
"""

import os
import platform
import socket
import threading
import time
from typing import Callable, Dict, List, Optional

try:
    from scapy.all import AsyncSniffer, conf, get_if_list
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


def list_host_interfaces() -> List[Dict[str, str]]:
    """Enumerates real network interfaces on the host PC."""
    interfaces: List[Dict[str, str]] = []
    sys_os = platform.system()

    if sys_os == "Linux" and os.path.exists("/sys/class/net"):
        for name in sorted(os.listdir("/sys/class/net")):
            operstate = "unknown"
            state_path = f"/sys/class/net/{name}/operstate"
            if os.path.exists(state_path):
                with open(state_path, "r", encoding="utf-8") as f:
                    operstate = f.read().strip()
            interfaces.append({"name": name, "description": name, "status": operstate})
        return interfaces

    if SCAPY_AVAILABLE:
        try:
            for iface_name, iface_obj in conf.ifaces.items():
                desc = getattr(iface_obj, "description", str(iface_name))
                ip = getattr(iface_obj, "ip", "")
                mac = getattr(iface_obj, "mac", "")
                label = f"{desc} ({ip})" if ip else desc
                interfaces.append({
                    "name": str(iface_name),
                    "description": label,
                    "ip": str(ip),
                    "mac": str(mac),
                    "status": "up" if ip else "available",
                })
            if interfaces:
                return interfaces
        except Exception:
            pass

        for name in get_if_list():
            interfaces.append({"name": str(name), "description": str(name), "status": "available"})

    return interfaces


class LivePacketCapture:
    """
    Captures live frames from the host PC's network adapter(s).
    Supports:
    1. Linux AF_PACKET raw inline bridge between `iface_in` and `iface_out`
    2. Cross-platform live capture on host interface(s) via Scapy/Npcap
    """

    def __init__(
        self,
        packet_callback: Callable[[bytes, float, bool, Optional[str]], None],
    ):
        """
        packet_callback(raw_bytes, timestamp, has_ethernet_header, ingress_iface)
        """
        self.packet_callback = packet_callback
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._sniffer = None
        self._sock_a: Optional[socket.socket] = None
        self._sock_b: Optional[socket.socket] = None
        self.active_mode: str = "stopped"
        self.active_interfaces: List[str] = []
        self.last_error: str = ""

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self, iface_primary: Optional[str] = None, iface_secondary: Optional[str] = None) -> Dict[str, str]:
        if self._running:
            self.stop()

        self.last_error = ""
        sys_os = platform.system()

        # Mode A: Linux AF_PACKET inline bridge between two interfaces (Section V.1.a)
        if sys_os == "Linux" and iface_primary and iface_secondary and hasattr(socket, "AF_PACKET"):
            try:
                self._start_linux_af_packet_bridge(iface_primary, iface_secondary)
                return {"status": "running", "mode": self.active_mode, "interfaces": ", ".join(self.active_interfaces)}
            except PermissionError:
                self.last_error = "Root/CAP_NET_RAW privileges required for AF_PACKET bridge."
                raise
            except Exception as exc:
                self.last_error = str(exc)
                raise

        # Mode B: Live capture on host interface(s) via Scapy (Npcap on Windows, libpcap on Linux/macOS)
        if not SCAPY_AVAILABLE:
            self.last_error = "Scapy is not installed. Run: pip install scapy"
            raise RuntimeError(self.last_error)

        ifaces_to_sniff: Optional[List[str]] = None
        if iface_primary and iface_primary.lower() != "all":
            ifaces_to_sniff = [iface_primary]
            if iface_secondary and iface_secondary.lower() != "all":
                ifaces_to_sniff.append(iface_secondary)

        try:
            self._running = True
            self.active_mode = "host_live_capture"
            self.active_interfaces = ifaces_to_sniff if ifaces_to_sniff else ["all_active_adapters"]

            def _on_scapy_pkt(pkt):
                if not self._running:
                    return
                raw = bytes(pkt)
                ts = float(getattr(pkt, "time", time.time()))
                sniffed_if = getattr(pkt, "sniffed_on", None)
                # Scapy Layer 2 packets start with Ethernet header (14 bytes); L3 raw IP packets start with 0x45
                has_eth = True
                if len(raw) >= 20 and (raw[0] >> 4) == 4 and (raw[0] & 0x0F) >= 5:
                    # Check if byte 12..14 is NOT a valid EtherType (e.g. Windows L3 loopback/Npcap raw IP)
                    maybe_eth = int.from_bytes(raw[12:14], "big")
                    if maybe_eth not in (0x0800, 0x0806, 0x86DD, 0x8100):
                        has_eth = False
                self.packet_callback(raw, ts, has_eth, str(sniffed_if) if sniffed_if else None)

            self._sniffer = AsyncSniffer(
                iface=ifaces_to_sniff,
                prn=_on_scapy_pkt,
                store=False,
            )
            self._sniffer.start()
            return {
                "status": "running",
                "mode": self.active_mode,
                "interfaces": ", ".join(self.active_interfaces),
            }
        except Exception as exc:
            self._running = False
            self.last_error = str(exc)
            raise

    def _start_linux_af_packet_bridge(self, iface_a: str, iface_b: str):
        """
        True inline Ethernet bridge using two AF_PACKET raw sockets (Section V.1.a).
        Frames arriving on iface_a are inspected and written to iface_b only if verdict == Forwarded.
        """
        ETH_P_ALL = 0x0003
        sock_a = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        sock_b = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        sock_a.bind((iface_a, 0))
        sock_b.bind((iface_b, 0))
        sock_a.setblocking(False)
        sock_b.setblocking(False)

        self._sock_a = sock_a
        self._sock_b = sock_b
        self._running = True
        self.active_mode = "af_packet_inline_bridge"
        self.active_interfaces = [iface_a, iface_b]

        import select

        def _bridge_loop():
            while self._running:
                try:
                    readable, _, _ = select.select([sock_a, sock_b], [], [], 0.1)
                except Exception:
                    break
                for s in readable:
                    try:
                        frame, addr = s.recvfrom(65535)
                        # Ignore outgoing packets looped back by AF_PACKET (pkttype == PACKET_OUTGOING = 4)
                        if len(addr) >= 3 and addr[2] == 4:
                            continue
                        ingress = iface_a if s is sock_a else iface_b
                        egress_sock = sock_b if s is sock_a else sock_a
                        verdict_forward = self.packet_callback(frame, time.time(), True, ingress)
                        if verdict_forward:
                            egress_sock.send(frame)
                    except BlockingIOError:
                        continue
                    except Exception:
                        continue

        self._thread = threading.Thread(target=_bridge_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception:
                pass
            self._sniffer = None
        for sock in (self._sock_a, self._sock_b):
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
        self._sock_a = None
        self._sock_b = None
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None
        self.active_mode = "stopped"
