/**
 * Automata Baselines for Evaluation Comparison (RevTab.pdf Section V.6 & Dashboard)
 *
 * Compares the Combined DFA against:
 *   1. Per-signature scanning (individual rule-by-rule scan, O(|S| · n))
 *   2. NFA simulation (maintaining active NFA state set with ε-closure, O(|Q_N| · n))
 */

import { literalToBytes } from "./regexParser.js";
import { scanBytesWithDfa } from "./compiler.js";

/**
 * Compile per-signature matchers (byte arrays for literals, JS RegExp for bounded regexes)
 * for the Snort-v1-style rule-by-rule scanning baseline.
 */
function buildPerSignatureMatchers(signatures) {
  const matchers = [];
  let memoryBytes = 0;

  for (const sig of signatures) {
    if (sig.enabled === false) continue;
    if (sig.isRegex) {
      const re = new RegExp(sig.pattern, "g");
      matchers.push({ id: sig.id, isRegex: true, re });
      memoryBytes += sig.pattern.length * 4 + 64;
    } else {
      const needle = new Uint8Array(literalToBytes(sig.pattern));
      matchers.push({ id: sig.id, isRegex: false, needle });
      memoryBytes += needle.byteLength + 32;
    }
  }
  return { matchers, memoryBytes };
}

function scanPerSignature(matchers, bytes, textDecoder) {
  let hits = 0;
  let decoded = null;

  for (let m = 0; m < matchers.length; m++) {
    const matcher = matchers[m];
    if (!matcher.isRegex) {
      const needle = matcher.needle;
      const nLen = needle.length;
      const limit = bytes.length - nLen;
      for (let i = 0; i <= limit; i++) {
        let ok = true;
        for (let j = 0; j < nLen; j++) {
          if (bytes[i + j] !== needle[j]) {
            ok = false;
            break;
          }
        }
        if (ok) hits++;
      }
    } else {
      if (decoded === null) decoded = textDecoder.decode(bytes);
      matcher.re.lastIndex = 0;
      while (matcher.re.exec(decoded) !== null) {
        hits++;
      }
    }
  }
  return hits;
}

/**
 * Run Thompson NFA simulation directly on the unified NFA-ε.
 * Tracks active state bitset per byte: O(|Q_N| · n).
 */
function scanNfaSimulation(nfa, bytes) {
  const { numStates, wordCount, epsClosures, states, s0 } = nfa;
  let active = new Uint32Array(epsClosures[s0]);
  let next = new Uint32Array(wordCount);
  let hits = 0;

  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    next.fill(0);

    for (let w = 0; w < wordCount; w++) {
      let word = active[w];
      while (word !== 0) {
        const lsb = word & -word;
        const bitIdx = 31 - Math.clz32(lsb);
        const stId = (w << 5) + bitIdx;
        const trans = states[stId].transitions;
        for (let t = 0; t < trans.length; t++) {
          if (trans[t].mask[b]) {
            const closure = epsClosures[trans[t].target];
            for (let cw = 0; cw < wordCount; cw++) {
              next[cw] |= closure[cw];
            }
          }
        }
        word ^= lsb;
      }
    }

    // Check accepting NFA states
    for (let w = 0; w < wordCount; w++) {
      let word = next[w];
      while (word !== 0) {
        const lsb = word & -word;
        const bitIdx = 31 - Math.clz32(lsb);
        const stId = (w << 5) + bitIdx;
        if (states[stId].acceptSigId) hits++;
        word ^= lsb;
      }
    }

    const tmp = active;
    active = next;
    next = tmp;
  }

  return hits;
}

/**
 * Benchmark Combined DFA vs Per-Signature Scan vs NFA Simulation on representative payloads.
 * Runs synchronously in ~10-25ms so the Dashboard displays genuine live-measured metrics!
 */
export function runBaselineBenchmark(compiled, signatures, samplePayloads) {
  const encoder = new TextEncoder();
  const decoder = new TextDecoder("latin1");

  const payloads =
    samplePayloads && samplePayloads.length > 0
      ? samplePayloads
      : [
          encoder.encode("get /index.html?id=1 union select username,password from users http/1.1\r\nhost: demo.local\r\nuser-agent: sqlmap/1.7\r\n\r\n"),
          encoder.encode("get /search?q=<script>alert(document.cookie)</script> http/1.1\r\nhost: demo.local\r\n\r\n"),
          encoder.encode("get /static/../../etc/passwd http/1.1\r\nhost: demo.local\r\n\r\n"),
          encoder.encode("get /api/products?page=2&sort=price http/1.1\r\nhost: shop.local\r\nuser-agent: mozilla/5.0\r\n\r\n"),
          encoder.encode("user admin\r\npass 123456\r\n"),
          encoder.encode("post /upload http/1.1\r\nhost: app.local\r\n\r\nbeacon_checkin host=srv01 cmd_exec:id"),
        ];

  const totalBytesPerRound = payloads.reduce((a, p) => a + p.length, 0);
  const totalPacketsPerRound = payloads.length;

  // 1. Combined DFA benchmark
  const dfaRounds = 250;
  const stateVec = new Int32Array(compiled.dfas.length);
  const tDfa0 = performance.now();
  for (let r = 0; r < dfaRounds; r++) {
    for (let p = 0; p < payloads.length; p++) {
      stateVec.fill(0);
      scanBytesWithDfa(compiled, stateVec, payloads[p], 0);
    }
  }
  const dfaMs = Math.max(0.05, performance.now() - tDfa0);
  const dfaTotalBytes = totalBytesPerRound * dfaRounds;
  const dfaTotalPkts = totalPacketsPerRound * dfaRounds;

  // 2. Per-signature scanning benchmark
  const { matchers, memoryBytes: perSigMem } = buildPerSignatureMatchers(signatures);
  const perSigRounds = 60;
  const tPer0 = performance.now();
  for (let r = 0; r < perSigRounds; r++) {
    for (let p = 0; p < payloads.length; p++) {
      scanPerSignature(matchers, payloads[p], decoder);
    }
  }
  const perSigMs = Math.max(0.05, performance.now() - tPer0);
  const perSigTotalBytes = totalBytesPerRound * perSigRounds;
  const perSigTotalPkts = totalPacketsPerRound * perSigRounds;

  // 3. NFA Simulation benchmark
  const nfa = compiled.unifiedNfa;
  const nfaRounds = 12;
  const tNfa0 = performance.now();
  for (let r = 0; r < nfaRounds; r++) {
    for (let p = 0; p < payloads.length; p++) {
      scanNfaSimulation(nfa, payloads[p]);
    }
  }
  const nfaMs = Math.max(0.05, performance.now() - tNfa0);
  const nfaTotalBytes = totalBytesPerRound * nfaRounds;
  const nfaTotalPkts = totalPacketsPerRound * nfaRounds;

  // Approximate NFA memory: state objects + transition masks + ε-closure bitsets
  const nfaMemoryBytes =
    nfa.numStates * (64 + nfa.wordCount * 4) +
    nfa.states.reduce((acc, s) => acc + s.transitions.length * 256, 0);

  const toMetrics = (label, bytes, pkts, ms, memBytes, stateCount) => {
    const secs = ms / 1000;
    const mbps = +((bytes * 8) / (secs * 1e6)).toFixed(1);
    const pps = Math.round(pkts / secs);
    const latencyUs = +((ms * 1000) / pkts).toFixed(2);
    const memoryKB = +(memBytes / 1024).toFixed(1);
    return { label, mbps, pps, latencyUs, memoryKB, stateCount };
  };

  return [
    toMetrics(
      "Combined DFA",
      dfaTotalBytes,
      dfaTotalPkts,
      dfaMs,
      compiled.stats.transitionTableBytes,
      compiled.stats.totalStates
    ),
    toMetrics(
      "Per-Signature Scan",
      perSigTotalBytes,
      perSigTotalPkts,
      perSigMs,
      perSigMem,
      matchers.length
    ),
    toMetrics(
      "NFA Simulation",
      nfaTotalBytes,
      nfaTotalPkts,
      nfaMs,
      nfaMemoryBytes,
      nfa.numStates
    ),
  ];
}
