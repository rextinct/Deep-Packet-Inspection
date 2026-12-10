/**
 * Real-Time Binary Traffic Simulator & Dataset Replay (RevTab.pdf Section V.6)
 *
 * Emits genuine Ethernet II -> IPv4 -> TCP/UDP Uint8Array frames with full TCP handshakes,
 * split-packet payloads, out-of-order delivery, overlapping retransmissions, streaming
 * percent-encoding across segments, encrypted TLS/SSH, malformed checksums, and benign traffic.
 */

import {
  buildEthernetFrame,
  ETHERTYPE_ARP,
  ETHERTYPE_IPV6,
  PROTO_ICMP,
  PROTO_TCP,
  PROTO_UDP,
  TCP_SYN,
  TCP_ACK,
  TCP_FIN,
  TCP_PSH,
} from "./pipeline/packet.js";

const ATTACKER_IPS = [
  "198.51.100.23",
  "203.0.113.45",
  "185.220.101.14",
  "45.155.205.88",
  "192.0.2.77",
];

const BENIGN_CLIENT_IPS = [
  "192.168.1.12",
  "192.168.1.24",
  "192.168.1.38",
  "192.168.1.51",
  "192.168.1.64",
];

const SERVER_IPS = ["10.0.0.10", "10.0.0.20", "10.0.0.53", "10.0.0.21"];

let nextPort = 41000;
function allocPort() {
  nextPort = nextPort >= 64000 ? 41000 : nextPort + 1;
  return nextPort;
}

function pick(arr) {
  return arr[Math.floor(Math.random() * arr.length)];
}

/**
 * Helper to build a complete TCP flow: SYN -> SYN-ACK -> data segments -> FIN.
 */
function buildTcpFlowFrames({
  srcIp,
  dstIp,
  srcPort,
  dstPort,
  segments,
  groundTruth,
  closeWithFin = true,
  corruptPayloadChecksum = false,
}) {
  const frames = [];
  const isnClient = 10000 + Math.floor(Math.random() * 50000);
  const isnServer = 80000 + Math.floor(Math.random() * 50000);

  // SYN
  frames.push({
    frame: buildEthernetFrame({
      proto: PROTO_TCP,
      srcIp,
      dstIp,
      srcPort,
      dstPort,
      seq: isnClient,
      ack: 0,
      tcpFlags: TCP_SYN,
    }),
    meta: { groundTruth },
  });

  // SYN-ACK
  frames.push({
    frame: buildEthernetFrame({
      proto: PROTO_TCP,
      srcIp: dstIp,
      dstIp: srcIp,
      srcPort: dstPort,
      dstPort: srcPort,
      seq: isnServer,
      ack: isnClient + 1,
      tcpFlags: TCP_SYN | TCP_ACK,
    }),
    meta: { groundTruth },
  });

  // Data segments (each segment can specify relative seqOffset for OOO / overlap!)
  let maxEndOffset = 0;
  for (const seg of segments) {
    const payloadBytes =
      typeof seg.data === "string" ? new TextEncoder().encode(seg.data) : seg.data;
    const relOff = seg.seqOffset ?? maxEndOffset;
    frames.push({
      frame: buildEthernetFrame({
        proto: PROTO_TCP,
        srcIp,
        dstIp,
        srcPort,
        dstPort,
        seq: (isnClient + 1 + relOff) >>> 0,
        ack: isnServer + 1,
        tcpFlags: TCP_ACK | TCP_PSH,
        payload: payloadBytes,
        corruptL4Checksum: Boolean(seg.corruptChecksum || corruptPayloadChecksum),
      }),
      meta: { groundTruth },
    });
    if (relOff + payloadBytes.length > maxEndOffset) {
      maxEndOffset = relOff + payloadBytes.length;
    }
  }

  if (closeWithFin) {
    frames.push({
      frame: buildEthernetFrame({
        proto: PROTO_TCP,
        srcIp,
        dstIp,
        srcPort,
        dstPort,
        seq: (isnClient + 1 + maxEndOffset) >>> 0,
        ack: isnServer + 1,
        tcpFlags: TCP_FIN | TCP_ACK,
      }),
      meta: { groundTruth },
    });
    frames.push({
      frame: buildEthernetFrame({
        proto: PROTO_TCP,
        srcIp: dstIp,
        dstIp: srcIp,
        srcPort: dstPort,
        dstPort: srcPort,
        seq: isnServer + 1,
        ack: (isnClient + 2 + maxEndOffset) >>> 0,
        tcpFlags: TCP_FIN | TCP_ACK,
      }),
      meta: { groundTruth },
    });
  }

  return frames;
}

// ============================================================
// Specific Demo & Evaluation Scenarios
// ============================================================

export function buildBenignHttpFlow() {
  const paths = [
    "/index.html",
    "/api/v1/products?page=2&sort=asc",
    "/assets/app.css",
    "/docs/getting-started",
    "/healthz",
    "/profile?user=alice",
  ];
  const req = `GET ${pick(paths)} HTTP/1.1\r\nHost: portal.corp.local\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n`;
  return buildTcpFlowFrames({
    srcIp: pick(BENIGN_CLIENT_IPS),
    dstIp: "10.0.0.10",
    srcPort: allocPort(),
    dstPort: 80,
    segments: [{ data: req, seqOffset: 0 }],
    groundTruth: "benign",
  });
}

export function buildBenignDnsDatagram() {
  // Minimal plaintext-safe DNS query payload
  const dnsPayload = new Uint8Array([
    0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x03, 0x77, 0x77, 0x77, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
    0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01,
  ]);
  return [
    {
      frame: buildEthernetFrame({
        proto: PROTO_UDP,
        srcIp: pick(BENIGN_CLIENT_IPS),
        dstIp: "10.0.0.53",
        srcPort: allocPort(),
        dstPort: 53,
        payload: dnsPayload,
        udpZeroChecksum: Math.random() < 0.3, // exercises Section V.1.c UDP checksum 0 acceptance
      }),
      meta: { groundTruth: "benign" },
    },
  ];
}

export function buildBenignFtpFlow() {
  return buildTcpFlowFrames({
    srcIp: pick(BENIGN_CLIENT_IPS),
    dstIp: "10.0.0.21",
    srcPort: allocPort(),
    dstPort: 21,
    segments: [{ data: "USER deploy\r\nPWD\r\nLIST\r\nQUIT\r\n", seqOffset: 0 }],
    groundTruth: "benign",
  });
}

export function buildEncryptedHttpsFlow() {
  // Authentic TLS 1.2 ClientHello record header (0x16 0x03 0x01 ...)
  const tlsClientHello = new Uint8Array([
    0x16, 0x03, 0x01, 0x00, 0x2e, 0x01, 0x00, 0x00, 0x2a, 0x03, 0x03,
    0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x11, 0x22, 0x33, 0x44,
    0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04,
  ]);
  return buildTcpFlowFrames({
    srcIp: pick(BENIGN_CLIENT_IPS),
    dstIp: "10.0.0.10",
    srcPort: allocPort(),
    dstPort: 443,
    segments: [{ data: tlsClientHello, seqOffset: 0 }],
    groundTruth: "encrypted",
  });
}

export function buildEncryptedSshFlow() {
  return buildTcpFlowFrames({
    srcIp: pick(BENIGN_CLIENT_IPS),
    dstIp: "10.0.0.20",
    srcPort: allocPort(),
    dstPort: 22,
    segments: [{ data: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n", seqOffset: 0 }],
    groundTruth: "encrypted",
  });
}

export function buildPassthroughFrame() {
  const r = Math.random();
  if (r < 0.34) {
    return [{ frame: buildEthernetFrame({ etherType: ETHERTYPE_ARP }), meta: {} }];
  }
  if (r < 0.67) {
    return [{ frame: buildEthernetFrame({ etherType: ETHERTYPE_IPV6 }), meta: {} }];
  }
  return [
    {
      frame: buildEthernetFrame({
        proto: PROTO_ICMP,
        srcIp: pick(BENIGN_CLIENT_IPS),
        dstIp: "10.0.0.10",
        payload: "ping-echo",
      }),
      meta: {},
    },
  ];
}

export function buildFragmentOrMalformedFrame() {
  if (Math.random() < 0.5) {
    return [
      {
        frame: buildEthernetFrame({
          proto: PROTO_TCP,
          srcIp: pick(ATTACKER_IPS),
          dstIp: "10.0.0.10",
          srcPort: allocPort(),
          dstPort: 80,
          moreFragments: true,
          fragOffset: 0,
          payload: "GET /partial-fragment",
        }),
        meta: {},
      },
    ];
  }
  return [
    {
      frame: buildEthernetFrame({
        proto: PROTO_TCP,
        srcIp: pick(ATTACKER_IPS),
        dstIp: "10.0.0.10",
        srcPort: allocPort(),
        dstPort: 80,
        corruptIpChecksum: true,
        payload: "corrupted-frame",
      }),
      meta: {},
    },
  ];
}

/**
 * Attack Scenario 1: URL-encoded & whitespace-obfuscated SQLi + Recon (Multi-stage Escalation!)
 * Demonstrates: HTTP query '+' decoding, '%20' single-pass decoding, case folding,
 * AND +1 tier escalation (Recon Low + SQLi High -> Critical!).
 */
export function buildMultiStageSqliFlow() {
  const req1 =
    "GET /login?user=admin HTTP/1.1\r\nHost: app.local\r\nUser-Agent: sqlmap/1.7.11\r\n\r\n";
  const req2 =
    "GET /items?id=1+UNION%20%20SELECT+username,password+FROM+users HTTP/1.1\r\nHost: app.local\r\n\r\n";
  return buildTcpFlowFrames({
    srcIp: pick(ATTACKER_IPS),
    dstIp: "10.0.0.10",
    srcPort: allocPort(),
    dstPort: 80,
    segments: [
      { data: req1, seqOffset: 0 },
      { data: req2, seqOffset: req1.length },
    ],
    groundTruth: "payload_attack",
  });
}

/**
 * Attack Scenario 2: Cross-Packet Split XSS (Directly mirrors Figure 2 of RevTab.pdf!)
 * Segment 1 carries `<scr`, Segment 2 carries `ipt>alert(document.cookie)</script>`.
 */
export function buildSplitXssFlow() {
  const seg1 = "GET /comment?msg=<scr";
  const seg2 = "ipt>alert(document.cookie)</script> HTTP/1.1\r\nHost: app.local\r\n\r\n";
  return buildTcpFlowFrames({
    srcIp: pick(ATTACKER_IPS),
    dstIp: "10.0.0.10",
    srcPort: allocPort(),
    dstPort: 80,
    segments: [
      { data: seg1, seqOffset: 0 },
      { data: seg2, seqOffset: seg1.length },
    ],
    groundTruth: "payload_attack",
  });
}

/**
 * Attack Scenario 3: Out-of-Order + Split Percent-Encoding SQLi
 * Segment 2 (`0SELECT * FROM users`) arrives BEFORE Segment 1 (`GET /q?a=UNION%2`)!
 * Tests BOTH TCP Reorder Buffer AND Streaming Normalizer carry-over (`%2` + `0`)!
 */
export function buildOutOfOrderSqliFlow() {
  const seg1 = "GET /api/data?q=1+UNION%2";
  const seg2 = "0SELECT+*+FROM+accounts HTTP/1.1\r\nHost: app.local\r\n\r\n";
  return buildTcpFlowFrames({
    srcIp: pick(ATTACKER_IPS),
    dstIp: "10.0.0.10",
    srcPort: allocPort(),
    dstPort: 80,
    segments: [
      // Deliberately out of order: seg2 arrives first!
      { data: seg2, seqOffset: seg1.length },
      { data: seg1, seqOffset: 0 },
    ],
    groundTruth: "payload_attack",
  });
}

/**
 * Attack Scenario 4: Overlapping Retransmission (First-wins trimming)
 */
export function buildOverlappingTraversalFlow() {
  const seg1 = "GET /download?file=../../etc/";
  const overlapRetransmit = "/etc/passwd HTTP/1.1\r\nHost: app.local\r\n\r\n";
  return buildTcpFlowFrames({
    srcIp: pick(ATTACKER_IPS),
    dstIp: "10.0.0.10",
    srcPort: allocPort(),
    dstPort: 80,
    segments: [
      { data: seg1, seqOffset: 0 },
      // Overlaps last 5 bytes ("/etc/") of seg1
      { data: overlapRetransmit, seqOffset: seg1.length - 5 },
    ],
    groundTruth: "payload_attack",
  });
}

export function buildFtpBruteForceFlow() {
  return buildTcpFlowFrames({
    srcIp: pick(ATTACKER_IPS),
    dstIp: "10.0.0.21",
    srcPort: allocPort(),
    dstPort: 21,
    segments: [
      { data: "USER   ROOT\r\n", seqOffset: 0 },
      { data: "PASS   123456\r\n", seqOffset: 13 },
    ],
    groundTruth: "payload_attack",
  });
}

export function buildReconFlow() {
  const scanners = ["Nikto/2.5.0", "gobuster/3.6", "WPScan v3.8", "Acunetix-Product"];
  const req = `GET /admin HTTP/1.1\r\nHost: app.local\r\nUser-Agent: ${pick(scanners)}\r\n\r\n`;
  return buildTcpFlowFrames({
    srcIp: pick(ATTACKER_IPS),
    dstIp: "10.0.0.10",
    srcPort: allocPort(),
    dstPort: 80,
    segments: [{ data: req, seqOffset: 0 }],
    groundTruth: "payload_attack",
  });
}

export function buildShellcodeRceFlow() {
  if (Math.random() < 0.5) {
    // Raw binary x86 NOP sled (\x90\x90\x90\x90) + /bin/sh on non-HTTP port
    const sled = new Uint8Array([
      0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x31, 0xc0, 0x2f, 0x62, 0x69, 0x6e,
      0x2f, 0x73, 0x68, 0x00,
    ]);
    return buildTcpFlowFrames({
      srcIp: pick(ATTACKER_IPS),
      dstIp: "10.0.0.20",
      srcPort: allocPort(),
      dstPort: 4444,
      segments: [{ data: sled, seqOffset: 0 }],
      groundTruth: "payload_attack",
    });
  }
  const req =
    "POST /api/exec HTTP/1.1\r\nHost: app.local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 32\r\n\r\ncmd=powershell+-e+SQBFAFgA&ok=1 ";
  return buildTcpFlowFrames({
    srcIp: pick(ATTACKER_IPS),
    dstIp: "10.0.0.10",
    srcPort: allocPort(),
    dstPort: 80,
    segments: [{ data: req, seqOffset: 0 }],
    groundTruth: "payload_attack",
  });
}

export function buildPlaintextC2Flow() {
  const payload =
    Math.random() < 0.5
      ? "beacon_checkin id=node-42 cmd_exec:id\n"
      : "c2_heartbeat seq=19 exfil_start\n";
  return buildTcpFlowFrames({
    srcIp: pick(ATTACKER_IPS),
    dstIp: "10.0.0.20",
    srcPort: allocPort(),
    dstPort: 9001,
    segments: [{ data: payload, seqOffset: 0 }],
    groundTruth: "payload_attack",
  });
}

export function buildOutOfScopePortScanFlow() {
  // Pure SYN/FIN port scan carries no payload signature (expected miss, tracked separately per V.6)
  return buildTcpFlowFrames({
    srcIp: pick(ATTACKER_IPS),
    dstIp: "10.0.0.20",
    srcPort: allocPort(),
    dstPort: 8081,
    segments: [],
    groundTruth: "non_payload_attack",
  });
}

/**
 * Generate a single realistic traffic burst for the chosen dataset mode.
 */
export function generateTrafficBurst(datasetMode = "Live") {
  if (datasetMode === "CIC-IDS2017 (Web + FTP)") {
    const r = Math.random();
    if (r < 0.35) return buildBenignHttpFlow();
    if (r < 0.48) return buildBenignDnsDatagram();
    if (r < 0.56) return buildEncryptedHttpsFlow();
    if (r < 0.66) return buildMultiStageSqliFlow();
    if (r < 0.76) return buildSplitXssFlow();
    if (r < 0.85) return buildOverlappingTraversalFlow();
    if (r < 0.93) return buildFtpBruteForceFlow();
    if (r < 0.97) return buildReconFlow();
    return buildOutOfScopePortScanFlow();
  }

  if (datasetMode === "UNSW-NB15 (Exploits & Shellcode)") {
    const r = Math.random();
    if (r < 0.38) return buildBenignHttpFlow();
    if (r < 0.50) return buildBenignDnsDatagram();
    if (r < 0.58) return buildEncryptedSshFlow();
    if (r < 0.74) return buildShellcodeRceFlow();
    if (r < 0.88) return buildPlaintextC2Flow();
    if (r < 0.95) return buildReconFlow();
    return buildOutOfScopePortScanFlow();
  }

  if (datasetMode === "Crafted Reassembly Suite") {
    const r = Math.random();
    if (r < 0.25) return buildSplitXssFlow();
    if (r < 0.50) return buildOutOfOrderSqliFlow();
    if (r < 0.72) return buildOverlappingTraversalFlow();
    if (r < 0.88) return buildBenignHttpFlow();
    return buildMultiStageSqliFlow();
  }

  // Default: "Live" balanced mix showcasing every capability in RevTab.pdf
  const r = Math.random();
  if (r < 0.26) return buildBenignHttpFlow();
  if (r < 0.36) return buildBenignDnsDatagram();
  if (r < 0.42) return buildBenignFtpFlow();
  if (r < 0.50) return buildEncryptedHttpsFlow();
  if (r < 0.55) return buildEncryptedSshFlow();
  if (r < 0.61) return buildPassthroughFrame();
  if (r < 0.66) return buildFragmentOrMalformedFrame();
  if (r < 0.72) return buildMultiStageSqliFlow();
  if (r < 0.78) return buildSplitXssFlow();
  if (r < 0.83) return buildOutOfOrderSqliFlow();
  if (r < 0.88) return buildOverlappingTraversalFlow();
  if (r < 0.92) return buildFtpBruteForceFlow();
  if (r < 0.95) return buildReconFlow();
  if (r < 0.98) return buildShellcodeRceFlow();
  return buildPlaintextC2Flow();
}

export const NAMED_DEMO_ATTACKS = [
  { id: "split-xss", label: "Split TCP XSS (Fig. 2)", build: buildSplitXssFlow },
  { id: "ooo-sqli", label: "Out-of-Order + %20 SQLi", build: buildOutOfOrderSqliFlow },
  { id: "multistage", label: "Multi-Stage Recon→SQLi (Escalation)", build: buildMultiStageSqliFlow },
  { id: "overlap-trav", label: "Overlapping Path Traversal", build: buildOverlappingTraversalFlow },
  { id: "ftp-brute", label: "FTP Brute-Force", build: buildFtpBruteForceFlow },
  { id: "rce-shellcode", label: "Shellcode / RCE (NOP Sled)", build: buildShellcodeRceFlow },
  { id: "c2-beacon", label: "Plaintext C2 Beacon", build: buildPlaintextC2Flow },
];
