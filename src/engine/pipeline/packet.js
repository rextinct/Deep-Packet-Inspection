/**
 * Packet Builder, Parser & Integrity Check (RevTab.pdf Section V.1.b & V.1.c)
 *
 * Supports Ethernet II -> IPv4 -> TCP / UDP binary frames (Uint8Array).
 * - Non-IPv4 (ARP, IPv6, VLAN) and non-TCP/UDP IPv4 (ICMP) are passed through unchanged & counted.
 * - Length consistency checks are always enabled.
 * - IPv4 / TCP / UDP checksum validation is configurable (UDP checksum 0 accepted).
 * - IPv4 fragments (MF flag or nonzero offset) are logged as uninspected and forwarded/dropped per policy.
 */

export const ETHERTYPE_IPV4 = 0x0800;
export const ETHERTYPE_ARP = 0x0806;
export const ETHERTYPE_VLAN = 0x8100;
export const ETHERTYPE_IPV6 = 0x86dd;

export const PROTO_ICMP = 1;
export const PROTO_TCP = 6;
export const PROTO_UDP = 17;

export const TCP_FIN = 0x01;
export const TCP_SYN = 0x02;
export const TCP_RST = 0x04;
export const TCP_PSH = 0x08;
export const TCP_ACK = 0x10;

export function ipv4ToBytes(ipStr) {
  const parts = ipStr.split(".").map((n) => parseInt(n, 10) & 0xff);
  return new Uint8Array(parts.length === 4 ? parts : [0, 0, 0, 0]);
}

export function bytesToIpv4(buf, offset) {
  return `${buf[offset]}.${buf[offset + 1]}.${buf[offset + 2]}.${buf[offset + 3]}`;
}

/**
 * Standard RFC 1071 16-bit one's complement Internet checksum.
 */
export function internetChecksum(buf, start, length, initialSum = 0) {
  let sum = initialSum;
  let i = start;
  const end = start + length;
  while (i + 1 < end) {
    sum += (buf[i] << 8) | buf[i + 1];
    i += 2;
  }
  if (i < end) {
    sum += buf[i] << 8;
  }
  while (sum >>> 16) {
    sum = (sum & 0xffff) + (sum >>> 16);
  }
  return (~sum) & 0xffff;
}

function pseudoHeaderSum(buf, srcIpOff, dstIpOff, proto, l4Len) {
  let sum = 0;
  sum += (buf[srcIpOff] << 8) | buf[srcIpOff + 1];
  sum += (buf[srcIpOff + 2] << 8) | buf[srcIpOff + 3];
  sum += (buf[dstIpOff] << 8) | buf[dstIpOff + 1];
  sum += (buf[dstIpOff + 2] << 8) | buf[dstIpOff + 3];
  sum += proto;
  sum += l4Len;
  return sum;
}

/**
 * Construct a real binary Ethernet II frame for simulation and crafted TCP reassembly tests.
 */
export function buildEthernetFrame(opts) {
  const {
    etherType = ETHERTYPE_IPV4,
    proto = PROTO_TCP,
    srcIp = "192.168.1.10",
    dstIp = "10.0.0.5",
    srcPort = 50000,
    dstPort = 80,
    seq = 1000,
    ack = 0,
    tcpFlags = TCP_ACK | TCP_PSH,
    windowSize = 65535,
    payload = new Uint8Array(0),
    moreFragments = false,
    fragOffset = 0,
    corruptIpChecksum = false,
    corruptL4Checksum = false,
    truncateBytes = 0,
    udpZeroChecksum = false,
  } = opts;

  const payloadBytes =
    typeof payload === "string" ? new TextEncoder().encode(payload) : payload;

  // Non-IPv4 frames (ARP, IPv6, VLAN)
  if (etherType !== ETHERTYPE_IPV4) {
    const frame = new Uint8Array(14 + Math.max(46, payloadBytes.length));
    // Dst MAC + Src MAC
    frame.set([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02], 0);
    frame[12] = (etherType >>> 8) & 0xff;
    frame[13] = etherType & 0xff;
    frame.set(payloadBytes, 14);
    return frame;
  }

  const ipHeaderLen = 20;
  const l4HeaderLen = proto === PROTO_TCP ? 20 : proto === PROTO_UDP ? 8 : 8;
  const ipTotalLen = ipHeaderLen + l4HeaderLen + payloadBytes.length;
  const fullLen = 14 + ipTotalLen;
  const frame = new Uint8Array(fullLen);

  // Ethernet II header (14 bytes)
  frame.set([0x02, 0x42, 0xac, 0x11, 0x00, 0x02, 0x02, 0x42, 0xac, 0x11, 0x00, 0x01], 0);
  frame[12] = 0x08;
  frame[13] = 0x00;

  // IPv4 header (20 bytes at offset 14)
  const ipOff = 14;
  frame[ipOff] = 0x45; // Version 4, IHL 5
  frame[ipOff + 1] = 0x00;
  frame[ipOff + 2] = (ipTotalLen >>> 8) & 0xff;
  frame[ipOff + 3] = ipTotalLen & 0xff;
  frame[ipOff + 4] = 0x12;
  frame[ipOff + 5] = 0x34;
  const flagsFrag = ((moreFragments ? 0x2000 : 0) | (fragOffset & 0x1fff)) & 0xffff;
  frame[ipOff + 6] = (flagsFrag >>> 8) & 0xff;
  frame[ipOff + 7] = flagsFrag & 0xff;
  frame[ipOff + 8] = 64; // TTL
  frame[ipOff + 9] = proto;
  // checksum filled below
  frame.set(ipv4ToBytes(srcIp), ipOff + 12);
  frame.set(ipv4ToBytes(dstIp), ipOff + 16);

  let ipCsum = internetChecksum(frame, ipOff, ipHeaderLen);
  if (corruptIpChecksum) ipCsum ^= 0x00ff;
  frame[ipOff + 10] = (ipCsum >>> 8) & 0xff;
  frame[ipOff + 11] = ipCsum & 0xff;

  const l4Off = ipOff + ipHeaderLen;
  const l4Len = l4HeaderLen + payloadBytes.length;

  if (proto === PROTO_TCP) {
    frame[l4Off] = (srcPort >>> 8) & 0xff;
    frame[l4Off + 1] = srcPort & 0xff;
    frame[l4Off + 2] = (dstPort >>> 8) & 0xff;
    frame[l4Off + 3] = dstPort & 0xff;
    // 32-bit seq
    frame[l4Off + 4] = (seq >>> 24) & 0xff;
    frame[l4Off + 5] = (seq >>> 16) & 0xff;
    frame[l4Off + 6] = (seq >>> 8) & 0xff;
    frame[l4Off + 7] = seq & 0xff;
    // 32-bit ack
    frame[l4Off + 8] = (ack >>> 24) & 0xff;
    frame[l4Off + 9] = (ack >>> 16) & 0xff;
    frame[l4Off + 10] = (ack >>> 8) & 0xff;
    frame[l4Off + 11] = ack & 0xff;
    frame[l4Off + 12] = 0x50; // data offset = 5 (20 bytes)
    frame[l4Off + 13] = tcpFlags & 0xff;
    frame[l4Off + 14] = (windowSize >>> 8) & 0xff;
    frame[l4Off + 15] = windowSize & 0xff;
    frame.set(payloadBytes, l4Off + 20);

    const pSum = pseudoHeaderSum(frame, ipOff + 12, ipOff + 16, PROTO_TCP, l4Len);
    let tcpCsum = internetChecksum(frame, l4Off, l4Len, pSum);
    if (corruptL4Checksum) tcpCsum ^= 0x00ff;
    frame[l4Off + 16] = (tcpCsum >>> 8) & 0xff;
    frame[l4Off + 17] = tcpCsum & 0xff;
  } else if (proto === PROTO_UDP) {
    frame[l4Off] = (srcPort >>> 8) & 0xff;
    frame[l4Off + 1] = srcPort & 0xff;
    frame[l4Off + 2] = (dstPort >>> 8) & 0xff;
    frame[l4Off + 3] = dstPort & 0xff;
    frame[l4Off + 4] = (l4Len >>> 8) & 0xff;
    frame[l4Off + 5] = l4Len & 0xff;
    frame.set(payloadBytes, l4Off + 8);

    if (!udpZeroChecksum) {
      const pSum = pseudoHeaderSum(frame, ipOff + 12, ipOff + 16, PROTO_UDP, l4Len);
      let udpCsum = internetChecksum(frame, l4Off, l4Len, pSum);
      if (udpCsum === 0) udpCsum = 0xffff;
      if (corruptL4Checksum) udpCsum ^= 0x00ff;
      frame[l4Off + 6] = (udpCsum >>> 8) & 0xff;
      frame[l4Off + 7] = udpCsum & 0xff;
    }
  } else {
    // ICMP echo placeholder
    frame[l4Off] = 8; // Echo request
    frame.set(payloadBytes, l4Off + 8);
  }

  if (truncateBytes > 0 && truncateBytes < frame.length) {
    return frame.slice(0, frame.length - truncateBytes);
  }
  return frame;
}

/**
 * Parse Ethernet II / IPv4 / TCP / UDP fields and run Section V.1.c Integrity Check.
 */
export function parseAndValidateFrame(frame, policy) {
  const frameLen = frame.length;
  if (frameLen < 14) {
    return {
      ok: false,
      disposition: "integrity_drop",
      reason: "Truncated Ethernet II frame (< 14 bytes)",
      action: "Dropped",
      frameLen,
    };
  }

  const etherType = (frame[12] << 8) | frame[13];

  // Non-IPv4 frames: ARP, IPv6, VLAN-tagged -> forwarded unchanged & counted (Section V.1.b)
  if (etherType !== ETHERTYPE_IPV4) {
    const label =
      etherType === ETHERTYPE_ARP
        ? "ARP"
        : etherType === ETHERTYPE_IPV6
        ? "IPv6"
        : etherType === ETHERTYPE_VLAN
        ? "VLAN"
        : `0x${etherType.toString(16)}`;
    return {
      ok: true,
      disposition: "non_ip_passthrough",
      protocolLabel: label,
      action: "Forwarded",
      frameLen,
    };
  }

  const ipOff = 14;
  if (frameLen < ipOff + 20) {
    return {
      ok: false,
      disposition: "integrity_drop",
      reason: "Truncated IPv4 header",
      action: "Dropped",
      frameLen,
    };
  }

  const version = frame[ipOff] >>> 4;
  const ihl = (frame[ipOff] & 0x0f) * 4;
  const ipTotalLen = (frame[ipOff + 2] << 8) | frame[ipOff + 3];

  if (version !== 4 || ihl < 20 || ipTotalLen < ihl || ipOff + ipTotalLen > frameLen) {
    return {
      ok: false,
      disposition: "integrity_drop",
      reason: `IPv4 header/length mismatch (ver=${version}, ihl=${ihl}, tot=${ipTotalLen}, frame=${frameLen})`,
      action: "Dropped",
      frameLen,
    };
  }

  if (policy.checksumValidation) {
    const csum = internetChecksum(frame, ipOff, ihl);
    if (csum !== 0) {
      return {
        ok: false,
        disposition: "integrity_drop",
        reason: "Invalid IPv4 header checksum",
        action: "Dropped",
        frameLen,
      };
    }
  }

  const flagsAndFrag = (frame[ipOff + 6] << 8) | frame[ipOff + 7];
  const moreFragments = (flagsAndFrag & 0x2000) !== 0;
  const fragOffset = flagsAndFrag & 0x1fff;
  const ipProto = frame[ipOff + 9];
  const srcIp = bytesToIpv4(frame, ipOff + 12);
  const dstIp = bytesToIpv4(frame, ipOff + 16);

  // IPv4 fragments: not reassembled, logged as uninspected, forwarded by default (or dropped in prevention mode if configured)
  if (moreFragments || fragOffset !== 0) {
    const dropFrag = policy.mode === "Prevention" && policy.fragments === "Drop";
    return {
      ok: true,
      disposition: "ipv4_fragment",
      protocolLabel: "IPv4-Frag",
      srcIp,
      dstIp,
      action: dropFrag ? "Dropped" : "Forwarded",
      reason: `IPv4 fragment (MF=${moreFragments ? 1 : 0}, offset=${fragOffset})`,
      frameLen,
    };
  }

  // Non-TCP/UDP IPv4 (e.g., ICMP) -> forwarded unchanged & counted
  if (ipProto !== PROTO_TCP && ipProto !== PROTO_UDP) {
    return {
      ok: true,
      disposition: "non_tcp_udp_passthrough",
      protocolLabel: ipProto === PROTO_ICMP ? "ICMP" : `IP-${ipProto}`,
      srcIp,
      dstIp,
      action: "Forwarded",
      frameLen,
    };
  }

  const l4Off = ipOff + ihl;
  const l4Len = ipTotalLen - ihl;

  if (ipProto === PROTO_TCP) {
    if (l4Len < 20) {
      return {
        ok: false,
        disposition: "integrity_drop",
        reason: "Truncated TCP header",
        srcIp,
        dstIp,
        action: "Dropped",
        frameLen,
      };
    }
    const dataOffset = (frame[l4Off + 12] >>> 4) * 4;
    if (dataOffset < 20 || dataOffset > l4Len) {
      return {
        ok: false,
        disposition: "integrity_drop",
        reason: `Invalid TCP data offset (${dataOffset} > ${l4Len})`,
        srcIp,
        dstIp,
        action: "Dropped",
        frameLen,
      };
    }
    if (policy.checksumValidation) {
      const pSum = pseudoHeaderSum(frame, ipOff + 12, ipOff + 16, PROTO_TCP, l4Len);
      const tcpCsum = internetChecksum(frame, l4Off, l4Len, pSum);
      if (tcpCsum !== 0) {
        return {
          ok: false,
          disposition: "integrity_drop",
          reason: "Invalid TCP checksum",
          srcIp,
          dstIp,
          action: "Dropped",
          frameLen,
        };
      }
    }

    const srcPort = (frame[l4Off] << 8) | frame[l4Off + 1];
    const dstPort = (frame[l4Off + 2] << 8) | frame[l4Off + 3];
    const seq =
      ((frame[l4Off + 4] << 24) |
        (frame[l4Off + 5] << 16) |
        (frame[l4Off + 6] << 8) |
        frame[l4Off + 7]) >>>
      0;
    const ack =
      ((frame[l4Off + 8] << 24) |
        (frame[l4Off + 9] << 16) |
        (frame[l4Off + 10] << 8) |
        frame[l4Off + 11]) >>>
      0;
    const flags = frame[l4Off + 13];
    const windowSize = (frame[l4Off + 14] << 8) | frame[l4Off + 15];
    const payload = frame.subarray(l4Off + dataOffset, l4Off + l4Len);

    return {
      ok: true,
      disposition: "inspect",
      proto: "TCP",
      srcIp,
      srcPort,
      dstIp,
      dstPort,
      seq,
      ack,
      flags,
      windowSize,
      payload,
      frameLen,
    };
  }

  // PROTO_UDP
  if (l4Len < 8) {
    return {
      ok: false,
      disposition: "integrity_drop",
      reason: "Truncated UDP header",
      srcIp,
      dstIp,
      action: "Dropped",
      frameLen,
    };
  }
  const udpLen = (frame[l4Off + 4] << 8) | frame[l4Off + 5];
  if (udpLen < 8 || udpLen > l4Len) {
    return {
      ok: false,
      disposition: "integrity_drop",
      reason: `UDP length mismatch (udpLen=${udpLen}, l4Len=${l4Len})`,
      srcIp,
      dstIp,
      action: "Dropped",
      frameLen,
    };
  }
  const rawUdpCsum = (frame[l4Off + 6] << 8) | frame[l4Off + 7];
  // Section V.1.c: "A UDP checksum of 0 is accepted."
  if (policy.checksumValidation && rawUdpCsum !== 0) {
    const pSum = pseudoHeaderSum(frame, ipOff + 12, ipOff + 16, PROTO_UDP, udpLen);
    const udpCsum = internetChecksum(frame, l4Off, udpLen, pSum);
    if (udpCsum !== 0) {
      return {
        ok: false,
        disposition: "integrity_drop",
        reason: "Invalid UDP checksum",
        srcIp,
        dstIp,
        action: "Dropped",
        frameLen,
      };
    }
  }

  const srcPort = (frame[l4Off] << 8) | frame[l4Off + 1];
  const dstPort = (frame[l4Off + 2] << 8) | frame[l4Off + 3];
  const payload = frame.subarray(l4Off + 8, l4Off + udpLen);

  return {
    ok: true,
    disposition: "inspect",
    proto: "UDP",
    srcIp,
    srcPort,
    dstIp,
    dstPort,
    seq: 0,
    ack: 0,
    flags: 0,
    windowSize: 0,
    payload,
    frameLen,
  };
}
