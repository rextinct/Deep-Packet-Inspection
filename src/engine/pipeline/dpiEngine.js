/**
 * Core 5-Component Inline DPI-IPS Engine (RevTab.pdf Sections V.1 – V.6)
 *
 * 1. Packet Capture & Preprocessing (parseAndValidateFrame: Ethernet II, IPv4, TCP/UDP, integrity check)
 * 2. Flow Tracking, TCP Stream Reassembly & Stream Preprocessing (5-tuple, reorder buffer, encryption check, streaming normalizer)
 * 3. Automata Engine (single combined DFA or k-DFA fallback via scanBytesWithDfa)
 * 4. Verdict (CVSS v3.1 base severity + multi-category +1 escalation, Unflagged summary)
 * 5. Output (Event logging, per-sig per-conn alert deduplication with repeat counter, Forward/Drop & Block)
 */

import { compileSignatures, scanBytesWithDfa } from "../automata/compiler.js";
import { runBaselineBenchmark } from "../automata/baselines.js";
import {
  parseAndValidateFrame,
  TCP_SYN,
  TCP_ACK,
  TCP_FIN,
  TCP_RST,
} from "./packet.js";
import { checkStreamEncryption, classifyPlaintextL7 } from "./encryption.js";
import { createNormalizerState, normalizeStreamChunk } from "./normalizer.js";
import {
  SEVERITY_RANK,
  ATTACK_CATEGORIES,
  computeRunningSeverity,
  meetsDropThreshold,
} from "./verdict.js";

export const DEFAULT_POLICY = {
  mode: "Prevention",             // "Detection" | "Prevention"
  dropThreshold: "High",          // "Low" | "Medium" | "High" | "Critical"
  flowIdleTimeoutSec: 60,         // seconds
  reorderGapTimeoutMs: 500,       // milliseconds
  flowTableFull: "Fail-open",     // "Fail-open" | "Fail-closed"
  checksumValidation: true,       // On / Off
  fragments: "Forward",           // "Forward" | "Drop" (in Prevention mode)
  maxFlows: 512,
  maxReorderBytes: 65536,
  dfaStateLimit: 4096,
};

function seqDiff(a, b) {
  return (a - b) | 0; // signed 32-bit modular difference
}

function makeFlowKey(proto, srcIp, srcPort, dstIp, dstPort) {
  return `${proto}|${srcIp}:${srcPort}->${dstIp}:${dstPort}`;
}

function makeConnectionKey(proto, ipA, portA, ipB, portB) {
  const a = `${ipA}:${portA}`;
  const b = `${ipB}:${portB}`;
  return a <= b ? `${proto}|${a}<->${b}` : `${proto}|${b}<->${a}`;
}

function formatTime(ts) {
  const d = new Date(ts);
  return d.toTimeString().slice(0, 8);
}

const latin1Decoder = new TextDecoder("latin1");

export class DpiEngine {
  constructor(initialSignatures, initialPolicy = {}) {
    this.policy = { ...DEFAULT_POLICY, ...initialPolicy };
    this.signatures = initialSignatures.map((s) => ({ ...s }));
    this.compiled = compileSignatures(this.signatures, {
      stateLimit: this.policy.dfaStateLimit,
    });
    this.baselines = runBaselineBenchmark(this.compiled, this.signatures);

    this.resetRuntimeState();
  }

  resetRuntimeState() {
    this.flowTable = new Map();        // flowKey -> DirectionalFlow
    this.connections = new Map();      // connKey -> ConnectionRecord
    this.events = [];                  // Detection events (newest first, capped)
    this.trafficLog = [];              // Recent traffic rows for Traffic page (newest first, capped)
    this.systemLogs = [];              // Integrity drops, unflagged summaries, gap skips, desyncs

    // Counters
    this.totalPackets = 0;
    this.totalBytes = 0;
    this.droppedPackets = 0;
    this.forwardedPackets = 0;
    this.totalAlerts = 0;
    this.unflaggedFlows = 0;
    this.uninspectedFlows = 0;
    this.integrityDrops = 0;
    this.inspectedPlaintextPackets = 0;
    this.uninspectedEncryptedPackets = 0;
    this.passthroughNonInspectedPackets = 0;
    this.totalInspectLatencyUs = 0;
    this.inspectedLatencySamples = 0;

    // Evaluation confusion matrix (per flow, Section V.6)
    this.evalStats = {
      tp: 0,
      fp: 0,
      tn: 0,
      fn: 0,
      outOfScopeAttacks: 0, // DoS / port-scan reported separately
      encryptedExcluded: 0,
    };

    // Aggregations for charts
    this.protocolCounts = {
      HTTP: 0,
      HTTPS: 0,
      DNS: 0,
      FTP: 0,
      Telnet: 0,
      SSH: 0,
      Other: 0,
    };
    this.categoryCounts = Object.fromEntries(ATTACK_CATEGORIES.map((c) => [c, 0]));
    this.severityCounts = { Low: 0, Medium: 0, High: 0, Critical: 0 };
    this.sourceAlertCounts = new Map(); // srcIp -> { count, categories: Map }
    this.talkerCounts = new Map();      // srcIp -> { packets, bytes, dstPorts: Map }

    // Time-series buckets (1-second windows, keep last 60 points for smooth live charts)
    this.trafficSeries = [];
    this.alertSeries = [];
    this._currentBucketSec = Math.floor(Date.now() / 1000);
    this._bucketPkts = 0;
    this._bucketBytes = 0;
    this._bucketAlerts = { Low: 0, Medium: 0, High: 0, Critical: 0 };
    this._nextEventId = 1;
    this._nextTrafficId = 1;
    this._recentPayloads = [];
  }

  recompile(newSignatures = null, newStateLimit = null) {
    if (newSignatures) {
      this.signatures = newSignatures.map((s) => ({ ...s }));
    }
    if (newStateLimit !== null && newStateLimit !== undefined) {
      this.policy.dfaStateLimit = Math.max(32, Number(newStateLimit) || 4096);
    }
    this.compiled = compileSignatures(this.signatures, {
      stateLimit: this.policy.dfaStateLimit,
    });
    // Reset active flow DFA state vectors to match new compiled DFA count k
    const k = this.compiled.dfas.length;
    for (const flow of this.flowTable.values()) {
      flow.dfaState = new Int32Array(k);
    }
    this.baselines = runBaselineBenchmark(
      this.compiled,
      this.signatures,
      this._recentPayloads.length >= 6 ? this._recentPayloads.slice(0, 12) : null
    );
    return this.compiled.stats;
  }

  updatePolicy(patch) {
    const prevLimit = this.policy.dfaStateLimit;
    this.policy = { ...this.policy, ...patch };
    if (this.policy.dfaStateLimit !== prevLimit) {
      this.recompile(null, this.policy.dfaStateLimit);
    }
    return this.policy;
  }

  resetPolicy() {
    this.policy = { ...DEFAULT_POLICY };
    this.recompile(null, this.policy.dfaStateLimit);
    return this.policy;
  }

  toggleSignature(sigId, enabled) {
    const updated = this.signatures.map((s) =>
      s.id === sigId ? { ...s, enabled } : s
    );
    return this.recompile(updated);
  }

  unblockConnection(connKey) {
    const conn = this.connections.get(connKey);
    if (!conn) return false;
    conn.blocked = false;
    return true;
  }

  _rollTimeBuckets(nowMs) {
    const sec = Math.floor(nowMs / 1000);
    if (sec <= this._currentBucketSec) return;

    const label = formatTime(this._currentBucketSec * 1000);
    const mbps = +((this._bucketBytes * 8) / 1e6).toFixed(2);
    this.trafficSeries.push({
      time: label,
      pps: this._bucketPkts,
      mbps,
    });
    if (this.trafficSeries.length > 40) this.trafficSeries.shift();

    this.alertSeries.push({
      time: label,
      ...this._bucketAlerts,
    });
    if (this.alertSeries.length > 40) this.alertSeries.shift();

    this._currentBucketSec = sec;
    this._bucketPkts = 0;
    this._bucketBytes = 0;
    this._bucketAlerts = { Low: 0, Medium: 0, High: 0, Critical: 0 };
  }

  /**
   * Periodic maintenance: evict idle flows & enforce TCP reorder gap timeouts.
   */
  tickMaintenance(nowMs = Date.now()) {
    this._rollTimeBuckets(nowMs);
    const idleLimitMs = this.policy.flowIdleTimeoutSec * 1000;
    const gapLimitMs = this.policy.reorderGapTimeoutMs;

    for (const [flowKey, flow] of this.flowTable.entries()) {
      // Check reorder gap timeout
      if (flow.reorderBuffer.length > 0) {
        const oldestGapAge = nowMs - flow.reorderBuffer[0].arrivalTs;
        if (oldestGapAge >= gapLimitMs) {
          this._handleGapFailure(flow, "Reorder gap timeout exceeded", nowMs);
        }
      }

      // Check idle timeout
      if (nowMs - flow.lastSeen >= idleLimitMs) {
        this._closeFlow(flowKey, "Idle timeout", nowMs);
      }
    }
  }

  _getOrCreateConnection(proto, srcIp, srcPort, dstIp, dstPort, groundTruth, nowMs) {
    const connKey = makeConnectionKey(proto, srcIp, srcPort, dstIp, dstPort);
    let conn = this.connections.get(connKey);
    if (!conn) {
      conn = {
        key: connKey,
        proto,
        endpoints: `${srcIp}:${srcPort} ↔ ${dstIp}:${dstPort}`,
        srcIp,
        dstIp,
        srcPort,
        dstPort,
        blocked: false,
        categoriesSeen: new Set(),
        maxBaseRank: 0,
        runningSeverity: null,
        escalated: false,
        alertsBySigId: new Map(),
        matched: false,
        uninspected: false,
        groundTruth: groundTruth || null,
        evaluated: false,
        createdAt: nowMs,
        lastSeen: nowMs,
        flowKeys: new Set(),
      };
      this.connections.set(connKey, conn);
    } else if (groundTruth && !conn.groundTruth) {
      conn.groundTruth = groundTruth;
    }
    conn.lastSeen = nowMs;
    return conn;
  }

  _evaluateConnectionOnce(conn) {
    if (!conn || conn.evaluated || !conn.groundTruth) return;
    conn.evaluated = true;

    const gt = conn.groundTruth;
    if (gt === "encrypted" || conn.uninspected) {
      this.evalStats.encryptedExcluded++;
      return;
    }
    if (gt === "non_payload_attack") {
      this.evalStats.outOfScopeAttacks++;
      return;
    }
    if (gt === "payload_attack") {
      if (conn.matched) this.evalStats.tp++;
      else this.evalStats.fn++;
    } else if (gt === "benign") {
      if (conn.matched) this.evalStats.fp++;
      else this.evalStats.tn++;
    }
  }

  _closeFlow(flowKey, reason, nowMs) {
    const flow = this.flowTable.get(flowKey);
    if (!flow) return;
    this.flowTable.delete(flowKey);

    const conn = this.connections.get(flow.connKey);
    if (conn) {
      conn.flowKeys.delete(flowKey);
      if (conn.flowKeys.size === 0) {
        if (!conn.matched && !conn.uninspected) {
          this.unflaggedFlows++;
          this._pushSystemLog({
            time: formatTime(nowMs),
            type: "Unflagged Summary",
            flow: conn.endpoints,
            detail: `No Known Signature Detected (Unflagged) — ${reason}`,
            action: "Forwarded",
          });
        }
        this._evaluateConnectionOnce(conn);
        // Keep blocked connections visible for manual unblock; prune unblocked closed records if table grows
        if (!conn.blocked && this.connections.size > this.policy.maxFlows * 2) {
          this.connections.delete(conn.key);
        }
      }
    }
  }

  _ensureFlowCapacity(nowMs) {
    if (this.flowTable.size < this.policy.maxFlows) return true;

    // Evict oldest idle entry first (Section V.2.c)
    let oldestKey = null;
    let oldestTs = Infinity;
    for (const [k, f] of this.flowTable.entries()) {
      if (f.lastSeen < oldestTs) {
        oldestTs = f.lastSeen;
        oldestKey = k;
      }
    }
    if (oldestKey && nowMs - oldestTs >= 2000) {
      this._closeFlow(oldestKey, "Evicted (flow table full)", nowMs);
      return true;
    }
    return false;
  }

  _pushSystemLog(entry) {
    this.systemLogs.unshift(entry);
    if (this.systemLogs.length > 200) this.systemLogs.pop();
  }

  _recordTrafficRow(row) {
    this.trafficLog.unshift({ id: this._nextTrafficId++, ...row });
    if (this.trafficLog.length > 120) this.trafficLog.pop();
  }

  _bumpTalker(srcIp, dstPort, frameLen) {
    let t = this.talkerCounts.get(srcIp);
    if (!t) {
      t = { ip: srcIp, packets: 0, bytes: 0, dstPorts: new Map() };
      this.talkerCounts.set(srcIp, t);
    }
    t.packets++;
    t.bytes += frameLen;
    if (dstPort) {
      t.dstPorts.set(dstPort, (t.dstPorts.get(dstPort) || 0) + 1);
    }
  }

  _bumpProto(l7) {
    if (l7 === "HTTP") this.protocolCounts.HTTP++;
    else if (l7 === "HTTPS" || l7 === "TLS" || l7 === "TLS-Upgrade") this.protocolCounts.HTTPS++;
    else if (l7 === "DNS") this.protocolCounts.DNS++;
    else if (l7 === "FTP") this.protocolCounts.FTP++;
    else if (l7 === "Telnet") this.protocolCounts.Telnet++;
    else if (l7 === "SSH") this.protocolCounts.SSH++;
    else this.protocolCounts.Other++;
  }

  /**
   * Main entry point: inspect a single raw binary Ethernet II frame (Uint8Array).
   * Optional `meta` carries simulator/dataset ground-truth label (`payload_attack` | `benign` | `encrypted` | `non_payload_attack`).
   */
  processFrame(rawFrame, meta = {}) {
    const tStart = performance.now();
    const nowMs = meta.timestamp || Date.now();
    this._rollTimeBuckets(nowMs);

    this.totalPackets++;
    this.totalBytes += rawFrame.length;
    this._bucketPkts++;
    this._bucketBytes += rawFrame.length;

    // 1. Parse & Integrity Check (Section V.1.b & V.1.c)
    const parsed = parseAndValidateFrame(rawFrame, this.policy);

    if (!parsed.ok && parsed.disposition === "integrity_drop") {
      this.integrityDrops++;
      this.droppedPackets++;
      this._pushSystemLog({
        time: formatTime(nowMs),
        type: "Integrity Drop",
        flow: parsed.srcIp ? `${parsed.srcIp} → ${parsed.dstIp}` : "L2 Frame",
        detail: parsed.reason,
        action: "Dropped",
      });
      this._recordTrafficRow({
        time: formatTime(nowMs),
        src: parsed.srcIp || "malformed",
        dst: parsed.dstIp || "malformed",
        proto: "IPv4",
        l7: "Malformed",
        status: "Integrity drop",
        action: "Dropped",
        flowKey: null,
        connKey: null,
        note: parsed.reason,
      });
      return { action: "Dropped", status: "Integrity drop", reason: parsed.reason };
    }

    if (
      parsed.disposition === "non_ip_passthrough" ||
      parsed.disposition === "non_tcp_udp_passthrough"
    ) {
      this.passthroughNonInspectedPackets++;
      this.forwardedPackets++;
      this._bumpProto("Other");
      this._recordTrafficRow({
        time: formatTime(nowMs),
        src: parsed.srcIp || "L2-src",
        dst: parsed.dstIp || "L2-dst",
        proto: parsed.protocolLabel,
        l7: "—",
        status: "Not inspected",
        action: "Forwarded",
        flowKey: null,
        connKey: null,
      });
      return { action: "Forwarded", status: "Not inspected" };
    }

    if (parsed.disposition === "ipv4_fragment") {
      this.passthroughNonInspectedPackets++;
      if (parsed.action === "Dropped") this.droppedPackets++;
      else this.forwardedPackets++;
      this._bumpProto("Other");
      this._pushSystemLog({
        time: formatTime(nowMs),
        type: "IPv4 Fragment",
        flow: `${parsed.srcIp} → ${parsed.dstIp}`,
        detail: parsed.reason,
        action: parsed.action,
      });
      this._recordTrafficRow({
        time: formatTime(nowMs),
        src: parsed.srcIp,
        dst: parsed.dstIp,
        proto: "IPv4-Frag",
        l7: "Fragment",
        status: "Uninspected",
        action: parsed.action,
        flowKey: null,
        connKey: null,
      });
      return { action: parsed.action, status: "Uninspected" };
    }

    // Valid TCP or UDP IPv4 packet
    this._bumpTalker(parsed.srcIp, parsed.dstPort, parsed.frameLen);

    let result;
    if (parsed.proto === "UDP") {
      result = this._processUdp(parsed, meta, nowMs);
    } else {
      result = this._processTcp(parsed, meta, nowMs);
    }

    const elapsedUs = (performance.now() - tStart) * 1000;
    this.totalInspectLatencyUs += elapsedUs;
    this.inspectedLatencySamples++;

    return result;
  }

  /**
   * UDP: per-datagram inspection with state reset to s for each datagram (Section V.2.b).
   */
  _processUdp(pkt, meta, nowMs) {
    const conn = this._getOrCreateConnection(
      "UDP",
      pkt.srcIp,
      pkt.srcPort,
      pkt.dstIp,
      pkt.dstPort,
      meta.groundTruth,
      nowMs
    );
    const l7 = classifyPlaintextL7("UDP", pkt.srcPort, pkt.dstPort, pkt.payload);
    this._bumpProto(l7);

    // Check encryption (e.g., QUIC/443)
    const enc = checkStreamEncryption(pkt.payload, pkt.srcPort, pkt.dstPort, false);
    if (enc.encrypted) {
      this.uninspectedEncryptedPackets++;
      if (!conn.uninspected) {
        conn.uninspected = true;
        this.uninspectedFlows++;
      }
      this.forwardedPackets++;
      this._evaluateConnectionOnce(conn);
      this._recordTrafficRow({
        time: formatTime(nowMs),
        src: `${pkt.srcIp}:${pkt.srcPort}`,
        dst: `${pkt.dstIp}:${pkt.dstPort}`,
        proto: "UDP",
        l7: enc.l7,
        status: "Uninspected",
        action: "Forwarded",
        flowKey: null,
        connKey: conn.key,
      });
      return { action: "Forwarded", status: "Uninspected" };
    }

    if (conn.blocked && this.policy.mode === "Prevention") {
      this.droppedPackets++;
      return { action: "Dropped", status: "Blocked" };
    }

    this.inspectedPlaintextPackets++;
    if (pkt.payload.length > 0 && this._recentPayloads.length < 24) {
      this._recentPayloads.push(new Uint8Array(pkt.payload));
    }

    // Reset state to s (0) per UDP datagram
    const stateVec = new Int32Array(this.compiled.dfas.length);
    const snippet = latin1Decoder.decode(pkt.payload.subarray(0, 180));
    const flowLabel = `UDP ${pkt.srcIp}:${pkt.srcPort} → ${pkt.dstIp}:${pkt.dstPort}`;
    const verdict = this._scanAndRecord(
      conn,
      stateVec,
      pkt.payload,
      0,
      0,
      flowLabel,
      snippet,
      pkt.srcIp,
      nowMs
    );

    if (verdict.action === "Dropped") this.droppedPackets++;
    else this.forwardedPackets++;

    if (!conn.matched) {
      this.unflaggedFlows++;
    }
    this._evaluateConnectionOnce(conn);

    this._recordTrafficRow({
      time: formatTime(nowMs),
      src: `${pkt.srcIp}:${pkt.srcPort}`,
      dst: `${pkt.dstIp}:${pkt.dstPort}`,
      proto: "UDP",
      l7,
      status: verdict.matched ? "Matched" : "Unflagged",
      action: verdict.action,
      flowKey: null,
      connKey: conn.key,
    });

    return verdict;
  }

  /**
   * TCP: 5-tuple flow tracking, SYN handshake initialization, reorder buffer,
   * first-wins overlap trimming, streaming normalization, and persistent DFA state.
   */
  _processTcp(pkt, meta, nowMs) {
    const flowKey = makeFlowKey("TCP", pkt.srcIp, pkt.srcPort, pkt.dstIp, pkt.dstPort);
    const isSyn = (pkt.flags & TCP_SYN) !== 0;
    const isAck = (pkt.flags & TCP_ACK) !== 0;
    const isFin = (pkt.flags & TCP_FIN) !== 0;
    const isRst = (pkt.flags & TCP_RST) !== 0;

    let flow = this.flowTable.get(flowKey);

    // Handle SYN / SYN-ACK flow creation (Section V.2.b)
    if (isSyn && !flow) {
      if (!this._ensureFlowCapacity(nowMs)) {
        // Flow table exhausted
        const dropOnFull = this.policy.flowTableFull === "Fail-closed";
        if (dropOnFull) this.droppedPackets++;
        else this.forwardedPackets++;
        this.uninspectedFlows++;
        this._pushSystemLog({
          time: formatTime(nowMs),
          type: "Flow Table Full",
          flow: `TCP ${pkt.srcIp}:${pkt.srcPort} → ${pkt.dstIp}:${pkt.dstPort}`,
          detail: `Exhausted (${this.policy.maxFlows}); applied ${this.policy.flowTableFull}`,
          action: dropOnFull ? "Dropped" : "Forwarded",
        });
        return { action: dropOnFull ? "Dropped" : "Forwarded", status: "Uninspected" };
      }

      const conn = this._getOrCreateConnection(
        "TCP",
        pkt.srcIp,
        pkt.srcPort,
        pkt.dstIp,
        pkt.dstPort,
        meta.groundTruth,
        nowMs
      );
      const l7Guess = classifyPlaintextL7("TCP", pkt.srcPort, pkt.dstPort, pkt.payload);
      const encPort = checkStreamEncryption(pkt.payload, pkt.srcPort, pkt.dstPort, false);

      flow = {
        key: flowKey,
        connKey: conn.key,
        proto: "TCP",
        srcIp: pkt.srcIp,
        srcPort: pkt.srcPort,
        dstIp: pkt.dstIp,
        dstPort: pkt.dstPort,
        l7: encPort.encrypted ? encPort.l7 : l7Guess,
        expectedSeq: (pkt.seq + 1) >>> 0,
        lastWindow: pkt.windowSize || 65535,
        reorderBuffer: [],
        reorderBytes: 0,
        dfaState: new Int32Array(this.compiled.dfas.length),
        normalizer: createNormalizerState(encPort.encrypted ? encPort.l7 : l7Guess),
        encrypted: encPort.encrypted,
        uninspected: encPort.encrypted,
        normalizedStreamOffset: 0,
        recentNormalizedText: "",
        finSeen: false,
        lastSeen: nowMs,
        packetsSeen: 1,
        bytesScanned: 0,
      };
      this.flowTable.set(flowKey, flow);
      conn.flowKeys.add(flowKey);

      if (encPort.encrypted && !conn.uninspected) {
        conn.uninspected = true;
        this.uninspectedFlows++;
      }

      // SYN / SYN-ACK has no payload -> forward immediately (unless connection blocked)
      if (conn.blocked && this.policy.mode === "Prevention") {
        this.droppedPackets++;
        return { action: "Dropped", status: "Blocked" };
      }
      this.forwardedPackets++;
      return { action: "Forwarded", status: isAck ? "SYN-ACK" : "SYN" };
    }

    // Mid-stream TCP flow whose handshake was not observed (Section V.2.b)
    if (!flow) {
      const conn = this._getOrCreateConnection(
        "TCP",
        pkt.srcIp,
        pkt.srcPort,
        pkt.dstIp,
        pkt.dstPort,
        meta.groundTruth,
        nowMs
      );
      if (!conn.uninspected) {
        conn.uninspected = true;
        this.uninspectedFlows++;
        this._pushSystemLog({
          time: formatTime(nowMs),
          type: "Mid-stream TCP",
          flow: `TCP ${pkt.srcIp}:${pkt.srcPort} → ${pkt.dstIp}:${pkt.dstPort}`,
          detail: "Handshake (SYN) not observed — forwarded as uninspected",
          action: "Forwarded",
        });
      }
      this.forwardedPackets++;
      this._bumpProto("Other");
      this._evaluateConnectionOnce(conn);
      this._recordTrafficRow({
        time: formatTime(nowMs),
        src: `${pkt.srcIp}:${pkt.srcPort}`,
        dst: `${pkt.dstIp}:${pkt.dstPort}`,
        proto: "TCP",
        l7: "Mid-stream",
        status: "Uninspected",
        action: "Forwarded",
        flowKey: null,
        connKey: conn.key,
      });
      return { action: "Forwarded", status: "Uninspected" };
    }

    const conn = this.connections.get(flow.connKey);
    flow.lastSeen = nowMs;
    flow.packetsSeen++;
    if (pkt.windowSize > 0) flow.lastWindow = pkt.windowSize;
    if (conn) conn.lastSeen = nowMs;

    // If connection is already blocked in Prevention mode -> drop all later segments in both directions!
    if (conn && conn.blocked && this.policy.mode === "Prevention") {
      this.droppedPackets++;
      this._bumpProto(flow.l7);
      this._recordTrafficRow({
        time: formatTime(nowMs),
        src: `${pkt.srcIp}:${pkt.srcPort}`,
        dst: `${pkt.dstIp}:${pkt.dstPort}`,
        proto: "TCP",
        l7: flow.l7,
        status: "Blocked",
        action: "Dropped",
        flowKey: flow.key,
        connKey: conn.key,
      });
      if (isRst || isFin) {
        this._closeFlow(flowKey, isRst ? "RST" : "FIN", nowMs);
      }
      return { action: "Dropped", status: "Blocked" };
    }

    // Handle RST (Section V.2.a: in-window RST closes flow; out-of-window RST ignored)
    if (isRst) {
      const diff = seqDiff(pkt.seq, flow.expectedSeq);
      const inWindow = diff >= 0 && diff <= Math.max(flow.lastWindow, 65535);
      this.forwardedPackets++;
      if (inWindow) {
        this._closeFlow(flowKey, "In-window RST", nowMs);
      }
      return { action: "Forwarded", status: inWindow ? "RST" : "Out-of-window RST" };
    }

    // Pure control segment (no payload): forward immediately, not held in reorder buffer (V.2.b)
    if (pkt.payload.length === 0) {
      this.forwardedPackets++;
      if (isFin) {
        flow.finSeen = true;
        flow.expectedSeq = (flow.expectedSeq + 1) >>> 0;
        // Close when both directions saw FIN (or only one direction exists)
        const allFin = [...(conn?.flowKeys || [])].every((fk) => {
          const f = this.flowTable.get(fk);
          return !f || f.finSeen;
        });
        if (allFin && conn) {
          for (const fk of [...conn.flowKeys]) {
            this._closeFlow(fk, "FIN handshake complete", nowMs);
          }
        }
      }
      return { action: "Forwarded", status: isFin ? "FIN" : "ACK" };
    }

    // Encrypted / already-uninspected stream: bypass DFA and forward
    if (flow.encrypted || flow.uninspected) {
      this.uninspectedEncryptedPackets++;
      this.forwardedPackets++;
      this._bumpProto(flow.l7);
      this._recordTrafficRow({
        time: formatTime(nowMs),
        src: `${pkt.srcIp}:${pkt.srcPort}`,
        dst: `${pkt.dstIp}:${pkt.dstPort}`,
        proto: "TCP",
        l7: flow.l7,
        status: "Uninspected",
        action: "Forwarded",
        flowKey: flow.key,
        connKey: conn?.key || null,
      });
      return { action: "Forwarded", status: "Uninspected" };
    }

    // TCP Reordering & First-Wins Overlap Trimming (Section V.2.b)
    const diff = seqDiff(pkt.seq, flow.expectedSeq);
    const releasedSegments = [];

    if (diff < 0) {
      // Retransmission or overlapping segment -> trim to unseen portion (first-wins!)
      const overlap = -diff;
      if (overlap >= pkt.payload.length) {
        // Fully duplicate segment: forward without rescanning
        this.forwardedPackets++;
        this._bumpProto(flow.l7);
        this._recordTrafficRow({
          time: formatTime(nowMs),
          src: `${pkt.srcIp}:${pkt.srcPort}`,
          dst: `${pkt.dstIp}:${pkt.dstPort}`,
          proto: "TCP",
          l7: flow.l7,
          status: "Retransmit (dup)",
          action: "Forwarded",
          flowKey: flow.key,
          connKey: conn?.key || null,
        });
        return { action: "Forwarded", status: "Retransmit (dup)" };
      }
      const unseen = pkt.payload.subarray(overlap);
      releasedSegments.push({ seq: flow.expectedSeq, data: unseen, originalSeq: pkt.seq });
      flow.expectedSeq = (flow.expectedSeq + unseen.length) >>> 0;
      this._drainReorderBuffer(flow, releasedSegments);
    } else if (diff === 0) {
      // Exact expected sequence number -> release immediately
      releasedSegments.push({ seq: pkt.seq, data: pkt.payload, originalSeq: pkt.seq });
      flow.expectedSeq = (flow.expectedSeq + pkt.payload.length) >>> 0;
      this._drainReorderBuffer(flow, releasedSegments);
    } else {
      // Out-of-order future segment -> hold in bounded reorder buffer
      if (flow.reorderBytes + pkt.payload.length > this.policy.maxReorderBytes) {
        return this._handleGapFailure(flow, "Reorder buffer limit reached", nowMs);
      }
      flow.reorderBuffer.push({
        seq: pkt.seq,
        data: new Uint8Array(pkt.payload),
        arrivalTs: nowMs,
      });
      flow.reorderBytes += pkt.payload.length;
      flow.reorderBuffer.sort((a, b) => seqDiff(a.seq, b.seq));

      this._bumpProto(flow.l7);
      this._recordTrafficRow({
        time: formatTime(nowMs),
        src: `${pkt.srcIp}:${pkt.srcPort}`,
        dst: `${pkt.dstIp}:${pkt.dstPort}`,
        proto: "TCP",
        l7: flow.l7,
        status: `Buffered (OOO, gap ${diff}B)`,
        action: "Held",
        flowKey: flow.key,
        connKey: conn?.key || null,
      });
      return { action: "Held", status: "Buffered (OOO)" };
    }

    // Process released contiguous bytes in order
    const outcome = this._inspectReleasedSegments(flow, conn, releasedSegments, nowMs);

    if (isFin) {
      flow.finSeen = true;
      flow.expectedSeq = (flow.expectedSeq + 1) >>> 0;
    }

    return outcome;
  }

  _drainReorderBuffer(flow, releasedSegments) {
    while (flow.reorderBuffer.length > 0) {
      const head = flow.reorderBuffer[0];
      const d = seqDiff(head.seq, flow.expectedSeq);
      if (d > 0) break; // still a gap
      flow.reorderBuffer.shift();
      flow.reorderBytes -= head.data.length;
      if (d < 0) {
        const overlap = -d;
        if (overlap >= head.data.length) continue;
        const unseen = head.data.subarray(overlap);
        releasedSegments.push({ seq: flow.expectedSeq, data: unseen, originalSeq: head.seq });
        flow.expectedSeq = (flow.expectedSeq + unseen.length) >>> 0;
      } else {
        releasedSegments.push({ seq: head.seq, data: head.data, originalSeq: head.seq });
        flow.expectedSeq = (flow.expectedSeq + head.data.length) >>> 0;
      }
    }
  }

  _handleGapFailure(flow, reason, nowMs) {
    const conn = this.connections.get(flow.connKey);
    if (this.policy.mode === "Prevention") {
      if (conn) conn.blocked = true;
      flow.reorderBuffer = [];
      flow.reorderBytes = 0;
      this.droppedPackets++;
      this._pushSystemLog({
        time: formatTime(nowMs),
        type: "Reorder Gap Drop",
        flow: `${flow.srcIp}:${flow.srcPort} → ${flow.dstIp}:${flow.dstPort}`,
        detail: `${reason} — Prevention mode dropped flow`,
        action: "Dropped",
      });
      return { action: "Dropped", status: "Gap drop" };
    }

    // Detection mode: skip gap, reset DFA to s (0), log event, and release buffered bytes
    flow.dfaState.fill(0);
    this._pushSystemLog({
      time: formatTime(nowMs),
      type: "Reorder Gap Skip",
      flow: `${flow.srcIp}:${flow.srcPort} → ${flow.dstIp}:${flow.dstPort}`,
      detail: `${reason} — Detection mode skipped gap & reset DFA to s0`,
      action: "Forwarded",
    });

    if (flow.reorderBuffer.length > 0) {
      flow.expectedSeq = flow.reorderBuffer[0].seq;
      const released = [];
      this._drainReorderBuffer(flow, released);
      return this._inspectReleasedSegments(flow, conn, released, nowMs);
    }
    return { action: "Forwarded", status: "Gap skipped" };
  }

  _inspectReleasedSegments(flow, conn, releasedSegments, nowMs) {
    let anyMatched = false;
    let finalAction = "Forwarded";

    for (const seg of releasedSegments) {
      // Refine L7 classification once first payload bytes arrive
      if (flow.bytesScanned === 0) {
        const refinedL7 = classifyPlaintextL7("TCP", flow.srcPort, flow.dstPort, seg.data);
        if (refinedL7 !== flow.l7) {
          flow.l7 = refinedL7;
          flow.normalizer = createNormalizerState(refinedL7);
        }
      }

      // Per-stream Encryption Check after reassembly (Section V.2.d)
      const enc = checkStreamEncryption(seg.data, flow.srcPort, flow.dstPort, false);
      if (enc.encrypted) {
        flow.encrypted = true;
        flow.uninspected = true;
        flow.l7 = enc.l7;
        if (conn && !conn.uninspected) {
          conn.uninspected = true;
          this.uninspectedFlows++;
        }
        this.uninspectedEncryptedPackets++;
        this.forwardedPackets++;
        this._bumpProto(flow.l7);
        this._pushSystemLog({
          time: formatTime(nowMs),
          type: "Encrypted Stream",
          flow: `${flow.srcIp}:${flow.srcPort} → ${flow.dstIp}:${flow.dstPort}`,
          detail: enc.reason,
          action: "Forwarded",
        });
        this._recordTrafficRow({
          time: formatTime(nowMs),
          src: `${flow.srcIp}:${flow.srcPort}`,
          dst: `${flow.dstIp}:${flow.dstPort}`,
          proto: "TCP",
          l7: flow.l7,
          status: "Uninspected",
          action: "Forwarded",
          flowKey: flow.key,
          connKey: conn?.key || null,
        });
        return { action: "Forwarded", status: "Uninspected" };
      }

      // Streaming per-protocol normalization (Section V.2.e)
      const norm = normalizeStreamChunk(flow.normalizer, seg.data);
      if (norm.desyncedNow) {
        this._pushSystemLog({
          time: formatTime(nowMs),
          type: "HTTP Desync",
          flow: `${flow.srcIp}:${flow.srcPort} → ${flow.dstIp}:${flow.dstPort}`,
          detail: "HTTP parser lost synchronization — scanning remainder raw",
          action: "Forwarded",
        });
      }

      const normBytes = norm.bytes;
      const chunkText = latin1Decoder.decode(normBytes);
      flow.recentNormalizedText = (flow.recentNormalizedText + chunkText).slice(-240);

      if (normBytes.length > 0 && this._recentPayloads.length < 24) {
        this._recentPayloads.push(new Uint8Array(normBytes));
      }

      this.inspectedPlaintextPackets++;
      const flowLabel = `TCP ${flow.srcIp}:${flow.srcPort} → ${flow.dstIp}:${flow.dstPort}`;
      const verdict = this._scanAndRecord(
        conn,
        flow.dfaState,
        normBytes,
        flow.normalizedStreamOffset,
        seg.originalSeq,
        flowLabel,
        flow.recentNormalizedText,
        flow.srcIp,
        nowMs
      );

      flow.normalizedStreamOffset += normBytes.length;
      flow.bytesScanned += seg.data.length;

      if (verdict.matched) anyMatched = true;
      if (verdict.action === "Dropped") {
        finalAction = "Dropped";
        break; // halt-on-drop drops this completing segment and blocks all subsequent segments
      }
    }

    if (finalAction === "Dropped") this.droppedPackets++;
    else this.forwardedPackets++;

    this._bumpProto(flow.l7);
    this._recordTrafficRow({
      time: formatTime(nowMs),
      src: `${flow.srcIp}:${flow.srcPort}`,
      dst: `${flow.dstIp}:${flow.dstPort}`,
      proto: "TCP",
      l7: flow.l7,
      status: anyMatched ? "Matched" : "Unflagged",
      action: finalAction,
      flowKey: flow.key,
      connKey: conn?.key || null,
    });

    return { action: finalAction, status: anyMatched ? "Matched" : "Unflagged" };
  }

  /**
   * Feed normalized bytes into the Compiled DFA, update ConnectionRecord severity & escalation,
   * deduplicate alerts per (connection, sigId), and decide Forward vs Drop.
   */
  _scanAndRecord(conn, stateVec, bytes, baseOffset, completingSeq, flowLabel, snippet, srcIp, nowMs) {
    let shouldDrop = false;
    let matchedAny = false;

    const handleMatch = ({ offset, sigIds }) => {
      matchedAny = true;
      conn.matched = true;

      for (const sigId of sigIds) {
        const sig = this.compiled.sigById.get(sigId);
        if (!sig) continue;

        conn.categoriesSeen.add(sig.category);
        const baseRank = SEVERITY_RANK[sig.baseSeverity] || 1;
        if (baseRank > conn.maxBaseRank) conn.maxBaseRank = baseRank;

        const running = computeRunningSeverity(conn.maxBaseRank, conn.categoriesSeen.size);
        conn.runningSeverity = running.severity;
        conn.escalated = running.escalated;

        const dropNow =
          this.policy.mode === "Prevention" &&
          meetsDropThreshold(conn.runningSeverity, this.policy.dropThreshold);

        if (dropNow) {
          shouldDrop = true;
          conn.blocked = true;
        }

        const actionLabel = dropNow ? "Dropped" : "Alert only";

        // Alert deduplication: at most 1 alert per signature per connection, with repeat counter (V.5.b)
        const existing = conn.alertsBySigId.get(sigId);
        if (existing) {
          existing.repeatCount++;
          existing.time = formatTime(nowMs);
          existing.timestamp = nowMs;
          existing.severity = conn.runningSeverity;
          existing.escalated = conn.escalated;
          existing.action = dropNow ? "Dropped" : existing.action;
          existing.offset = offset;
          existing.seq = completingSeq;
          existing.lambda = [...sigIds];
          existing.snippet = snippet;
        } else {
          const alertObj = {
            id: this._nextEventId++,
            time: formatTime(nowMs),
            timestamp: nowMs,
            sigId: sig.id,
            pattern: sig.pattern,
            category: sig.category,
            baseSeverity: sig.baseSeverity,
            severity: conn.runningSeverity,
            escalated: conn.escalated,
            categoriesInFlow: [...conn.categoriesSeen],
            flow: flowLabel,
            connKey: conn.key,
            srcIp,
            offset,
            seq: completingSeq,
            lambda: [...sigIds],
            action: actionLabel,
            repeatCount: 1,
            snippet,
          };
          conn.alertsBySigId.set(sigId, alertObj);
          this.events.unshift(alertObj);
          if (this.events.length > 300) this.events.pop();

          // Update dashboard alert counters
          this.totalAlerts++;
          if (this.categoryCounts[sig.category] !== undefined) {
            this.categoryCounts[sig.category]++;
          }
          if (this.severityCounts[alertObj.severity] !== undefined) {
            this.severityCounts[alertObj.severity]++;
          }
          if (this._bucketAlerts[alertObj.severity] !== undefined) {
            this._bucketAlerts[alertObj.severity]++;
          }

          let srcEntry = this.sourceAlertCounts.get(srcIp);
          if (!srcEntry) {
            srcEntry = { ip: srcIp, count: 0, categories: new Map() };
            this.sourceAlertCounts.set(srcIp, srcEntry);
          }
          srcEntry.count++;
          srcEntry.categories.set(sig.category, (srcEntry.categories.get(sig.category) || 0) + 1);
        }
      }

      // Halt-on-drop in Prevention mode (Section V.3.d.3)
      return shouldDrop;
    };

    scanBytesWithDfa(this.compiled, stateVec, bytes, baseOffset, handleMatch);

    return {
      matched: matchedAny,
      action: shouldDrop ? "Dropped" : "Forwarded",
    };
  }

  /**
   * Build a clean, immutable UI snapshot consumed by all 4 React pages.
   */
  getSnapshot() {
    const { tp, fp, tn, fn, outOfScopeAttacks, encryptedExcluded } = this.evalStats;
    const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
    const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
    const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
    const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;

    const latestBucket =
      this.trafficSeries.length > 0
        ? this.trafficSeries[this.trafficSeries.length - 1]
        : { pps: this._bucketPkts, mbps: +((this._bucketBytes * 8) / 1e6).toFixed(2) };

    const avgLatencyUs =
      this.inspectedLatencySamples > 0
        ? +(this.totalInspectLatencyUs / this.inspectedLatencySamples).toFixed(1)
        : 0;
    const dropRatePct =
      this.totalPackets > 0 ? +((this.droppedPackets / this.totalPackets) * 100).toFixed(1) : 0;
    const flowUsagePct = Math.min(
      100,
      Math.round((this.flowTable.size / this.policy.maxFlows) * 100)
    );

    const blockedConnections = [];
    for (const conn of this.connections.values()) {
      if (conn.blocked) {
        blockedConnections.push({
          key: conn.key,
          endpoints: conn.endpoints,
          severity: conn.runningSeverity || "High",
          categories: [...conn.categoriesSeen],
        });
      }
    }

    const highestSeverity =
      this.severityCounts.Critical > 0
        ? "Critical"
        : this.severityCounts.High > 0
        ? "High"
        : this.severityCounts.Medium > 0
        ? "Medium"
        : this.severityCounts.Low > 0
        ? "Low"
        : "None";

    const topSources = [...this.sourceAlertCounts.values()]
      .sort((a, b) => b.count - a.count)
      .slice(0, 6)
      .map((s) => {
        let topCat = "—";
        let topCnt = -1;
        for (const [cat, c] of s.categories.entries()) {
          if (c > topCnt) {
            topCnt = c;
            topCat = cat;
          }
        }
        return { ip: s.ip, alerts: s.count, topCategory: topCat };
      });

    const topTalkers = [...this.talkerCounts.values()]
      .sort((a, b) => b.packets - a.packets)
      .slice(0, 6)
      .map((t) => {
        let topPort = 0;
        let topCnt = -1;
        for (const [p, c] of t.dstPorts.entries()) {
          if (c > topCnt) {
            topCnt = c;
            topPort = p;
          }
        }
        return { ip: t.ip, packets: t.packets, bytes: t.bytes, topPort };
      });

    return {
      policy: { ...this.policy },
      signatures: this.signatures,
      automataStats: { ...this.compiled.stats },
      baselines: this.baselines,
      stats: {
        totalPackets: this.totalPackets,
        pps: latestBucket.pps,
        mbps: latestBucket.mbps,
        activeFlows: this.flowTable.size,
        totalAlerts: this.totalAlerts,
        blockedCount: blockedConnections.length,
        unflaggedFlows: this.unflaggedFlows,
        uninspectedFlows: this.uninspectedFlows,
        droppedPackets: this.droppedPackets,
        highestSeverity,
        avgLatencyUs,
        dropRatePct,
        flowUsagePct,
      },
      coverage: {
        inspectedPlaintext: this.inspectedPlaintextPackets,
        uninspectedEncrypted: this.uninspectedEncryptedPackets,
        passthroughNonInspected: this.passthroughNonInspectedPackets,
        integrityDrops: this.integrityDrops,
      },
      evalMetrics: {
        tp,
        fp,
        tn,
        fn,
        precision: +precision.toFixed(3),
        recall: +recall.toFixed(3),
        f1: +f1.toFixed(3),
        fpr: +fpr.toFixed(3),
        outOfScopeAttacks,
        encryptedExcluded,
      },
      protocolCounts: { ...this.protocolCounts },
      categoryCounts: { ...this.categoryCounts },
      severityCounts: { ...this.severityCounts },
      trafficSeries: [...this.trafficSeries],
      alertSeries: [...this.alertSeries],
      topSources,
      topTalkers,
      trafficLog: this.trafficLog.slice(0, 60),
      events: this.events.slice(0, 120),
      blockedConnections,
      systemLogs: this.systemLogs.slice(0, 50),
    };
  }

  /**
   * Inspect live internal state of a selected flow / connection for Traffic row-click detail.
   */
  getFlowDetail(connKey) {
    if (!connKey) return null;
    const conn = this.connections.get(connKey);
    if (!conn) return null;

    const directions = [];
    for (const fk of conn.flowKeys) {
      const f = this.flowTable.get(fk);
      if (!f) continue;
      directions.push({
        flowKey: f.key,
        direction: `${f.srcIp}:${f.srcPort} → ${f.dstIp}:${f.dstPort}`,
        l7: f.l7,
        expectedSeq: f.expectedSeq,
        dfaState: [...f.dfaState],
        reorderBufferedSegments: f.reorderBuffer.length,
        reorderBufferedBytes: f.reorderBytes,
        normalizerRegion: f.normalizer?.httpRegion || "raw",
        pendingPercent: f.normalizer?.pendingPercent || "none",
        encrypted: f.encrypted,
        bytesScanned: f.bytesScanned,
      });
    }

    return {
      connKey: conn.key,
      endpoints: conn.endpoints,
      proto: conn.proto,
      blocked: conn.blocked,
      matched: conn.matched,
      uninspected: conn.uninspected,
      runningSeverity: conn.runningSeverity || "None",
      escalated: conn.escalated,
      categoriesSeen: [...conn.categoriesSeen],
      alertCount: conn.alertsBySigId.size,
      directions,
    };
  }

  exportReport(format = "json") {
    const snap = this.getSnapshot();
    if (format === "csv") {
      const header = "Time,Sig ID,Category,Base Severity,Running Severity,Escalated,Flow,Offset,Seq,Repeats,Action";
      const rows = snap.events.map((e) =>
        [
          e.time,
          e.sigId,
          `"${e.category}"`,
          e.baseSeverity,
          e.severity,
          e.escalated ? "Yes" : "No",
          `"${e.flow}"`,
          e.offset,
          e.seq,
          e.repeatCount,
          e.action,
        ].join(",")
      );
      return [header, ...rows].join("\n");
    }
    return JSON.stringify(
      {
        exportedAt: new Date().toISOString(),
        policy: snap.policy,
        automataStats: snap.automataStats,
        stats: snap.stats,
        coverage: snap.coverage,
        evalMetrics: snap.evalMetrics,
        baselines: snap.baselines,
        events: snap.events,
        blockedConnections: snap.blockedConnections,
      },
      null,
      2
    );
  }
}
