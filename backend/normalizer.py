"""
Stream Preprocessing: Encryption Detection (Section V.2.d) & Streaming Normalization (Section V.2.e).
Preserves carry-over state across TCP segment boundaries (e.g., '%2' followed by '7').
"""

from dataclasses import dataclass
from typing import Tuple


ENCRYPTED_PORTS = {443, 22, 8443, 993, 995, 465, 636}


def detect_encryption(payload: bytes, src_port: int, dst_port: int) -> Tuple[bool, str]:
    """
    Detects encrypted traffic via TLS record headers, SSH banners, or well-known encrypted ports.
    Returns (is_encrypted, reason).
    """
    if src_port in ENCRYPTED_PORTS or dst_port in ENCRYPTED_PORTS:
        proto = "TLS/HTTPS" if (443 in (src_port, dst_port) or 8443 in (src_port, dst_port)) else "SSH/Encrypted"
        return True, proto

    if len(payload) >= 3:
        if payload[0] in (0x14, 0x15, 0x16, 0x17) and payload[1] == 0x03 and payload[2] in (0x00, 0x01, 0x02, 0x03, 0x04):
            return True, "TLS"

    if payload.startswith(b"SSH-"):
        return True, "SSH"

    upper_head = payload[:32].upper()
    if b"AUTH TLS" in upper_head or b"STARTTLS" in upper_head:
        return True, "STARTTLS"

    return False, ""


@dataclass
class NormalizerState:
    """Carry-over state stored per directional flow entry (Section V.2.a & V.2.e)."""
    pending_hex: str = ""
    last_was_space: bool = False
    http_region: str = "REQUEST_LINE"  # REQUEST_LINE | HEADERS | BODY | RAW
    in_query_string: bool = False
    is_form_urlencoded: bool = False
    header_buffer: str = ""


def _decode_percent_stream(chunk: str, state: NormalizerState, plus_as_space: bool) -> str:
    """Single-pass percent decoding with carry-over buffer across TCP segments."""
    text = state.pending_hex + chunk
    state.pending_hex = ""
    out: list[str] = []
    i = 0
    n = len(text)

    while i < n:
        ch = text[i]
        if ch == "%":
            if i + 2 < n:
                hex_pair = text[i + 1 : i + 3]
                try:
                    val = int(hex_pair, 16)
                    out.append(chr(val))
                    i += 3
                    continue
                except ValueError:
                    out.append("%")
                    i += 1
                    continue
            else:
                state.pending_hex = text[i:]
                break
        elif ch == "+" and plus_as_space:
            out.append(" ")
            i += 1
        else:
            out.append(ch)
            i += 1

    return "".join(out)


def _fold_and_collapse(text: str, state: NormalizerState) -> str:
    """Case-folds ASCII letters to lowercase and collapses consecutive whitespace into a single space."""
    out: list[str] = []
    for ch in text:
        if ch in (" ", "\t"):
            if not state.last_was_space:
                out.append(" ")
                state.last_was_space = True
        else:
            state.last_was_space = False
            out.append(ch.lower())
    return "".join(out)


def normalize_stream_chunk(payload: bytes, l7_proto: str, state: NormalizerState) -> bytes:
    """
    Protocol-aware streaming normalization (Section V.2.e).
    """
    if not payload:
        return b""

    if l7_proto not in ("HTTP", "FTP"):
        return payload

    try:
        raw_str = payload.decode("latin-1")
    except Exception:
        return payload

    if l7_proto == "FTP":
        return _fold_and_collapse(raw_str, state).encode("latin-1")

    if state.http_region == "RAW":
        return payload

    result_parts: list[str] = []
    remaining = raw_str

    while remaining:
        if state.http_region == "REQUEST_LINE":
            nl_idx = remaining.find("\n")
            if nl_idx == -1:
                line_part = remaining
                remaining = ""
            else:
                line_part = remaining[: nl_idx + 1]
                remaining = remaining[nl_idx + 1 :]
                state.http_region = "HEADERS"

            if "?" in line_part and not state.in_query_string:
                path_part, query_part = line_part.split("?", 1)
                dec_path = _decode_percent_stream(path_part, state, plus_as_space=False)
                state.in_query_string = True
                dec_query = _decode_percent_stream(query_part, state, plus_as_space=True)
                decoded = dec_path + "?" + dec_query
            else:
                decoded = _decode_percent_stream(line_part, state, plus_as_space=state.in_query_string)

            result_parts.append(_fold_and_collapse(decoded, state))

        elif state.http_region == "HEADERS":
            nl_idx = remaining.find("\n")
            if nl_idx == -1:
                line_part = remaining
                remaining = ""
                state.header_buffer += line_part
                decoded = _decode_percent_stream(line_part, state, plus_as_space=False)
                result_parts.append(_fold_and_collapse(decoded, state))
            else:
                line_part = remaining[: nl_idx + 1]
                remaining = remaining[nl_idx + 1 :]
                full_line = (state.header_buffer + line_part).strip().lower()
                state.header_buffer = ""

                if "content-type:" in full_line and "application/x-www-form-urlencoded" in full_line:
                    state.is_form_urlencoded = True

                decoded = _decode_percent_stream(line_part, state, plus_as_space=False)
                result_parts.append(_fold_and_collapse(decoded, state))

                if full_line == "":
                    state.http_region = "BODY" if state.is_form_urlencoded else "RAW"

        elif state.http_region == "BODY":
            decoded = _decode_percent_stream(remaining, state, plus_as_space=True)
            result_parts.append(_fold_and_collapse(decoded, state))
            remaining = ""

        else:
            result_parts.append(remaining)
            remaining = ""

    return "".join(result_parts).encode("latin-1")
