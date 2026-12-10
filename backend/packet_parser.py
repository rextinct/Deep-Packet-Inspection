"""
Layer 2/3/4/7 Frame Parsing & Packet Integrity Verification (Sections V.1.b and V.1.c).
Supports both raw Ethernet II frames (AF_PACKET) and L3 IPv4 packets (Windows Npcap / L3 capture).
"""

from dataclasses import dataclass
import struct


@dataclass
class ParsedPacket:
    timestamp: float
    raw_frame: bytes
    is_ipv4: bool
    is_fragment: bool
    is_valid_integrity: bool
    integrity_error: str
    protocol: str          # TCP, UDP, ICMP, ARP, IPV6, OTHER
    l7_protocol: str       # HTTP, HTTPS, DNS, FTP, TELNET, SSH, OTHER
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    tcp_seq: int
    tcp_ack: int
    tcp_flags: int
    payload: bytes
    byte_length: int


TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20


def _ones_complement_checksum(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _verify_ipv4_checksum(header: bytes) -> bool:
    return _ones_complement_checksum(header) == 0


def _verify_l4_checksum(src_ip_bytes: bytes, dst_ip_bytes: bytes, proto: int, l4_segment: bytes) -> bool:
    pseudo_header = src_ip_bytes + dst_ip_bytes + struct.pack("!BBH", 0, proto, len(l4_segment))
    return _ones_complement_checksum(pseudo_header + l4_segment) == 0


def _format_ipv4(raw: bytes) -> str:
    return f"{raw[0]}.{raw[1]}.{raw[2]}.{raw[3]}"


def _infer_l7_protocol(proto: str, src_port: int, dst_port: int, payload: bytes) -> str:
    ports = {src_port, dst_port}
    if 443 in ports or 8443 in ports:
        return "HTTPS"
    if 22 in ports:
        return "SSH"
    if 53 in ports or (proto == "UDP" and (src_port == 53 or dst_port == 53)):
        return "DNS"
    if 21 in ports:
        return "FTP"
    if 23 in ports:
        return "TELNET"
    if 80 in ports or 8080 in ports or 8000 in ports:
        return "HTTP"

    if payload:
        head = payload[:16]
        if head.startswith((b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"HTTP/1.")):
            return "HTTP"
        if head.startswith((b"USER ", b"PASS ", b"220 ", b"530 ", b"RETR ", b"STOR ", b"AUTH ")):
            return "FTP"
        if len(head) >= 3 and head[0] in (0x14, 0x15, 0x16, 0x17) and head[1] == 0x03:
            return "HTTPS"
        if head.startswith(b"SSH-"):
            return "SSH"

    return "OTHER"


def parse_frame(
    raw_frame: bytes,
    timestamp: float,
    validate_checksums: bool = False,
    has_ethernet_header: bool = True,
) -> ParsedPacket:
    total_len = len(raw_frame)
    offset = 0

    if has_ethernet_header:
        if total_len < 14:
            return ParsedPacket(
                timestamp, raw_frame, False, False, False, "Truncated Ethernet header",
                "OTHER", "OTHER", "0.0.0.0", "0.0.0.0", 0, 0, 0, 0, 0, b"", total_len
            )
        ethertype = struct.unpack("!H", raw_frame[12:14])[0]
        if ethertype == 0x0806:
            return ParsedPacket(
                timestamp, raw_frame, False, False, True, "",
                "ARP", "OTHER", "0.0.0.0", "0.0.0.0", 0, 0, 0, 0, 0, b"", total_len
            )
        if ethertype == 0x86DD:
            return ParsedPacket(
                timestamp, raw_frame, False, False, True, "",
                "IPV6", "OTHER", "::", "::", 0, 0, 0, 0, 0, b"", total_len
            )
        if ethertype != 0x0800:
            return ParsedPacket(
                timestamp, raw_frame, False, False, True, "",
                "OTHER", "OTHER", "0.0.0.0", "0.0.0.0", 0, 0, 0, 0, 0, b"", total_len
            )
        offset = 14

    if total_len < offset + 20:
        return ParsedPacket(
            timestamp, raw_frame, True, False, False, "Truncated IPv4 header",
            "OTHER", "OTHER", "0.0.0.0", "0.0.0.0", 0, 0, 0, 0, 0, b"", total_len
        )

    ver_ihl = raw_frame[offset]
    version = ver_ihl >> 4
    ihl = (ver_ihl & 0x0F) * 4
    if version != 4 or ihl < 20 or total_len < offset + ihl:
        return ParsedPacket(
            timestamp, raw_frame, True, False, False, "Invalid IPv4 version or IHL",
            "OTHER", "OTHER", "0.0.0.0", "0.0.0.0", 0, 0, 0, 0, 0, b"", total_len
        )

    ip_total_len, _, flags_frag, _, proto_num, _ = struct.unpack(
        "!HHHBBH", raw_frame[offset + 2 : offset + 12]
    )
    src_ip_bytes = raw_frame[offset + 12 : offset + 16]
    dst_ip_bytes = raw_frame[offset + 16 : offset + 20]
    src_ip = _format_ipv4(src_ip_bytes)
    dst_ip = _format_ipv4(dst_ip_bytes)

    if ip_total_len < ihl or offset + ip_total_len > total_len:
        return ParsedPacket(
            timestamp, raw_frame, True, False, False, "IPv4 length mismatch",
            "OTHER", "OTHER", src_ip, dst_ip, 0, 0, 0, 0, 0, b"", total_len
        )

    if validate_checksums and not _verify_ipv4_checksum(raw_frame[offset : offset + ihl]):
        return ParsedPacket(
            timestamp, raw_frame, True, False, False, "Invalid IPv4 header checksum",
            "OTHER", "OTHER", src_ip, dst_ip, 0, 0, 0, 0, 0, b"", total_len
        )

    mf_flag = (flags_frag & 0x2000) != 0
    frag_offset = flags_frag & 0x1FFF
    if mf_flag or frag_offset > 0:
        return ParsedPacket(
            timestamp, raw_frame, True, True, True, "",
            "FRAG", "OTHER", src_ip, dst_ip, 0, 0, 0, 0, 0, b"", total_len
        )

    ip_payload = raw_frame[offset + ihl : offset + ip_total_len]

    if proto_num == 1:
        return ParsedPacket(
            timestamp, raw_frame, True, False, True, "",
            "ICMP", "OTHER", src_ip, dst_ip, 0, 0, 0, 0, 0, ip_payload, total_len
        )

    if proto_num == 6:
        if len(ip_payload) < 20:
            return ParsedPacket(
                timestamp, raw_frame, True, False, False, "Truncated TCP header",
                "TCP", "OTHER", src_ip, dst_ip, 0, 0, 0, 0, 0, b"", total_len
            )
        src_port, dst_port, seq_num, ack_num, data_off_flags = struct.unpack("!HHIIH", ip_payload[:14])
        tcp_hdr_len = ((data_off_flags >> 12) & 0x0F) * 4
        tcp_flags = data_off_flags & 0x01FF
        if tcp_hdr_len < 20 or len(ip_payload) < tcp_hdr_len:
            return ParsedPacket(
                timestamp, raw_frame, True, False, False, "Invalid TCP data offset",
                "TCP", "OTHER", src_ip, dst_ip, src_port, dst_port, seq_num, ack_num, tcp_flags, b"", total_len
            )
        if validate_checksums and not _verify_l4_checksum(src_ip_bytes, dst_ip_bytes, 6, ip_payload):
            return ParsedPacket(
                timestamp, raw_frame, True, False, False, "Invalid TCP checksum",
                "TCP", "OTHER", src_ip, dst_ip, src_port, dst_port, seq_num, ack_num, tcp_flags, b"", total_len
            )
        app_payload = ip_payload[tcp_hdr_len:]
        l7 = _infer_l7_protocol("TCP", src_port, dst_port, app_payload)
        return ParsedPacket(
            timestamp, raw_frame, True, False, True, "",
            "TCP", l7, src_ip, dst_ip, src_port, dst_port, seq_num, ack_num, tcp_flags, app_payload, total_len
        )

    if proto_num == 17:
        if len(ip_payload) < 8:
            return ParsedPacket(
                timestamp, raw_frame, True, False, False, "Truncated UDP header",
                "UDP", "OTHER", src_ip, dst_ip, 0, 0, 0, 0, 0, b"", total_len
            )
        src_port, dst_port, udp_len, udp_csum = struct.unpack("!HHHH", ip_payload[:8])
        if udp_len < 8 or len(ip_payload) < udp_len:
            return ParsedPacket(
                timestamp, raw_frame, True, False, False, "Invalid UDP length",
                "UDP", "OTHER", src_ip, dst_ip, src_port, dst_port, 0, 0, 0, b"", total_len
            )
        if validate_checksums and udp_csum != 0 and not _verify_l4_checksum(src_ip_bytes, dst_ip_bytes, 17, ip_payload[:udp_len]):
            return ParsedPacket(
                timestamp, raw_frame, True, False, False, "Invalid UDP checksum",
                "UDP", "OTHER", src_ip, dst_ip, src_port, dst_port, 0, 0, 0, b"", total_len
            )
        app_payload = ip_payload[8:udp_len]
        l7 = _infer_l7_protocol("UDP", src_port, dst_port, app_payload)
        return ParsedPacket(
            timestamp, raw_frame, True, False, True, "",
            "UDP", l7, src_ip, dst_ip, src_port, dst_port, 0, 0, 0, app_payload, total_len
        )

    return ParsedPacket(
        timestamp, raw_frame, True, False, True, "",
        "OTHER", "OTHER", src_ip, dst_ip, 0, 0, 0, 0, 0, ip_payload, total_len
    )
