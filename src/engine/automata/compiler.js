/**
 * Formal Signature Compiler & Single Combined DFA (RevTab.pdf Section V.3.b & Figure 3)
 *
 * Five-stage compilation pipeline:
 *   Stage 1: Parse predefined bounded-regex / byte signatures
 *   Stage 2: Thompson's NFA-ε construction per signature (Theorem 2.3)
 *   Stage 3: Unified NFA-ε union under start state s0 with Σ={0x00..0xFF} self-loop (Theorem 3.1)
 *   Stage 4: Byte-equivalence class compression + ε-CLOSURE & Subset Construction (Theorems 2.1, 2.2)
 *   Stage 5: Moore-preserving DFA Minimization partitioned by λ(q) (Theorem 3.10)
 *
 * Size Control (Yu et al., 2006):
 *   If |Q| exceeds configured stateLimit, reports offending rules and falls back to k smaller DFAs.
 */

import { parseSignaturePattern, BoundedRegexError } from "./regexParser.js";

/**
 * Build a unified Thompson NFA-ε from a list of signatures.
 * Exported so the NFA simulation baseline (V.6) runs on the exact same NFA!
 */
export function buildUnifiedNfa(signatures) {
  const states = [];
  const createState = (prefixLabel = "") => {
    const id = states.length;
    states.push({
      id,
      eps: [],          // number[] of ε-target state IDs
      transitions: [],  // { mask: Uint8Array(256), target: number }
      acceptSigId: null,
      prefixLabel,
    });
    return id;
  };

  // Stage 3: Unified start state s0 with full Σ={0x00..0xFF} self-loop
  const s0 = createState("ε");
  const fullSigma = new Uint8Array(256);
  fullSigma.fill(1);
  states[s0].transitions.push({ mask: fullSigma, target: s0 });

  // Stage 2: Build individual Thompson NFA-ε per signature and union into s0
  function compileAst(node, currentPrefix) {
    if (node.type === "epsilon") {
      const start = createState(currentPrefix);
      const end = createState(currentPrefix);
      states[start].eps.push(end);
      return { start, end, prefix: currentPrefix };
    }
    if (node.type === "bytes") {
      const start = createState(currentPrefix);
      const nextPrefix = currentPrefix === "ε" ? node.label : currentPrefix + node.label;
      const end = createState(nextPrefix);
      states[start].transitions.push({ mask: node.mask, target: end });
      return { start, end, prefix: nextPrefix };
    }
    if (node.type === "concat") {
      let frag = compileAst(node.parts[0], currentPrefix);
      for (let i = 1; i < node.parts.length; i++) {
        const next = compileAst(node.parts[i], frag.prefix);
        states[frag.end].eps.push(next.start);
        frag = { start: frag.start, end: next.end, prefix: next.prefix };
      }
      return frag;
    }
    if (node.type === "alt") {
      const start = createState(currentPrefix);
      const end = createState(currentPrefix);
      let longestPrefix = currentPrefix;
      for (const opt of node.options) {
        const sub = compileAst(opt, currentPrefix);
        states[start].eps.push(sub.start);
        states[sub.end].eps.push(end);
        if (sub.prefix.length > longestPrefix.length) {
          longestPrefix = sub.prefix;
        }
      }
      states[end].prefixLabel = longestPrefix;
      return { start, end, prefix: longestPrefix };
    }
    throw new Error(`Unknown AST node type: ${node.type}`);
  }

  const parsedErrors = [];
  const compiledSigs = [];

  for (const sig of signatures) {
    try {
      const ast = parseSignaturePattern(sig.pattern, Boolean(sig.isRegex), sig.id);
      const frag = compileAst(ast, "ε");
      states[s0].eps.push(frag.start);
      states[frag.end].acceptSigId = sig.id;
      compiledSigs.push(sig);
    } catch (err) {
      if (err instanceof BoundedRegexError) {
        parsedErrors.push({ sigId: sig.id, message: err.message });
      } else {
        throw err;
      }
    }
  }

  // Precompute ε-CLOSURE for every NFA state as bitsets (Uint32Array)
  const numStates = states.length;
  const wordCount = (numStates + 31) >>> 5;
  const epsClosures = new Array(numStates);

  for (let i = 0; i < numStates; i++) {
    const bits = new Uint32Array(wordCount);
    const stack = [i];
    bits[i >>> 5] |= 1 << (i & 31);
    while (stack.length > 0) {
      const curr = stack.pop();
      for (const nxt of states[curr].eps) {
        const w = nxt >>> 5;
        const m = 1 << (nxt & 31);
        if ((bits[w] & m) === 0) {
          bits[w] |= m;
          stack.push(nxt);
        }
      }
    }
    epsClosures[i] = bits;
  }

  return {
    s0,
    states,
    numStates,
    wordCount,
    epsClosures,
    compiledSigs,
    parsedErrors,
  };
}

/**
 * Compute byte-equivalence classes over Σ = {0x00..0xFF}.
 * Two bytes share an equivalence class iff every NFA transition mask agrees on them.
 */
function computeEquivalenceClasses(nfa) {
  // Assign each byte a group id, refining by every transition mask in the NFA
  let groupOf = new Int32Array(256); // initially all 0
  let numGroups = 1;

  for (let s = 0; s < nfa.numStates; s++) {
    const trans = nfa.states[s].transitions;
    for (let t = 0; t < trans.length; t++) {
      const mask = trans[t].mask;
      // Split each existing group by mask[b] ∈ {0, 1}
      const splitMap = new Int32Array(numGroups * 2);
      splitMap.fill(-1);
      let nextGroup = 0;
      const newGroupOf = new Int32Array(256);
      for (let b = 0; b < 256; b++) {
        const key = groupOf[b] * 2 + mask[b];
        let gid = splitMap[key];
        if (gid === -1) {
          gid = nextGroup++;
          splitMap[key] = gid;
        }
        newGroupOf[b] = gid;
      }
      groupOf = newGroupOf;
      numGroups = nextGroup;
      if (numGroups === 256) break;
    }
    if (numGroups === 256) break;
  }

  const byteToClass = new Uint8Array(256);
  const classRepresentative = new Uint8Array(numGroups);
  classRepresentative.fill(0);
  const seen = new Uint8Array(numGroups);
  for (let b = 0; b < 256; b++) {
    const c = groupOf[b];
    byteToClass[b] = c;
    if (!seen[c]) {
      seen[c] = 1;
      classRepresentative[c] = b;
    }
  }

  return { numClasses: numGroups, byteToClass, classRepresentative };
}

/**
 * Compile a group of signatures into a single minimized Moore DFA M = (Q, Σ, δ, s, F).
 * Returns null if subset construction exceeds stateLimit.
 */
function compileSingleDfa(signatures, stateLimit, keepLabels = false) {
  const nfa = buildUnifiedNfa(signatures);
  const { numClasses, byteToClass, classRepresentative } = computeEquivalenceClasses(nfa);
  const { numStates: nfaCount, wordCount, epsClosures, states: nfaStates } = nfa;

  // Precompute per-NFA-state, per-class outgoing target lists
  const nfaMove = Array.from({ length: nfaCount }, () =>
    Array.from({ length: numClasses }, () => null)
  );
  for (let s = 0; s < nfaCount; s++) {
    const trans = nfaStates[s].transitions;
    for (let c = 0; c < numClasses; c++) {
      const repByte = classRepresentative[c];
      let targets = null;
      for (let t = 0; t < trans.length; t++) {
        if (trans[t].mask[repByte]) {
          if (!targets) targets = [];
          targets.push(trans[t].target);
        }
      }
      nfaMove[s][c] = targets;
    }
  }

  function bitsetKey(bits) {
    let key = "";
    for (let w = 0; w < wordCount; w++) {
      if (w > 0) key += ",";
      key += bits[w].toString(36);
    }
    return key;
  }

  function extractAcceptsAndLabel(bits) {
    const accepts = [];
    const labels = keepLabels ? new Set() : null;
    for (let w = 0; w < wordCount; w++) {
      let word = bits[w];
      while (word !== 0) {
        const lsb = word & -word;
        const bitIdx = 31 - Math.clz32(lsb);
        const stateId = (w << 5) + bitIdx;
        const st = nfaStates[stateId];
        if (st.acceptSigId) accepts.push(st.acceptSigId);
        if (keepLabels && st.prefixLabel && st.prefixLabel !== "ε") {
          labels.add(st.prefixLabel);
        }
        word ^= lsb;
      }
    }
    accepts.sort();
    let label = null;
    if (keepLabels) {
      const arr = [...labels].sort((a, b) => a.length - b.length || a.localeCompare(b));
      label = arr.length === 0 ? "ε" : arr.join(", ");
    }
    return { accepts, label };
  }

  // Stage 4: Subset Construction (BFS from ε-CLOSURE({s0}))
  const initBits = new Uint32Array(epsClosures[nfa.s0]);
  const stateMap = new Map();
  const stateBitsets = [initBits];
  const rawTransitions = []; // flat array chunks of length numClasses
  const rawAccepts = [];     // string[] per DFA state
  const rawLabels = [];      // string | null per DFA state

  stateMap.set(bitsetKey(initBits), 0);
  const initInfo = extractAcceptsAndLabel(initBits);
  rawAccepts.push(initInfo.accepts);
  rawLabels.push(initInfo.label);

  const nextBits = new Uint32Array(wordCount);
  let head = 0;

  while (head < stateBitsets.length) {
    const currBits = stateBitsets[head++];
    const row = new Int32Array(numClasses);

    // Collect active NFA states once for this DFA state
    const activeStates = [];
    for (let w = 0; w < wordCount; w++) {
      let word = currBits[w];
      while (word !== 0) {
        const lsb = word & -word;
        const bitIdx = 31 - Math.clz32(lsb);
        activeStates.push((w << 5) + bitIdx);
        word ^= lsb;
      }
    }

    for (let c = 0; c < numClasses; c++) {
      nextBits.fill(0);
      for (let i = 0; i < activeStates.length; i++) {
        const targets = nfaMove[activeStates[i]][c];
        if (!targets) continue;
        for (let j = 0; j < targets.length; j++) {
          const closure = epsClosures[targets[j]];
          for (let w = 0; w < wordCount; w++) {
            nextBits[w] |= closure[w];
          }
        }
      }

      const key = bitsetKey(nextBits);
      let targetDfaId = stateMap.get(key);
      if (targetDfaId === undefined) {
        if (stateBitsets.length >= stateLimit) {
          return {
            exceeded: true,
            partialStateCount: stateBitsets.length,
            parsedErrors: nfa.parsedErrors,
          };
        }
        targetDfaId = stateBitsets.length;
        const copy = new Uint32Array(nextBits);
        stateBitsets.push(copy);
        stateMap.set(key, targetDfaId);
        const info = extractAcceptsAndLabel(copy);
        rawAccepts.push(info.accepts);
        rawLabels.push(info.label);
      }
      row[c] = targetDfaId;
    }
    rawTransitions.push(row);
  }

  // Stage 5: Moore-Preserving DFA Minimization (Theorem 3.10)
  // Partition states initially by λ(q) so accepting signature sets stay distinct.
  const rawCount = stateBitsets.length;
  const minimized = minimizeMooreDfa(
    rawCount,
    numClasses,
    rawTransitions,
    rawAccepts,
    rawLabels,
    keepLabels
  );

  return {
    exceeded: false,
    dfa: {
      numStates: minimized.numStates,
      unminimizedStates: rawCount,
      startState: minimized.startState,
      numClasses,
      byteToClass,
      transitions: minimized.transitions, // Int32Array(numStates * numClasses)
      acceptMap: minimized.acceptMap,     // Map<number, string[]>
      stateLabels: minimized.stateLabels, // string[] | null
      signatureIds: nfa.compiledSigs.map((s) => s.id),
      transitionTableBytes: minimized.transitions.byteLength + byteToClass.byteLength,
    },
    nfa,
    parsedErrors: nfa.parsedErrors,
  };
}

function minimizeMooreDfa(numStates, numClasses, rawTransitions, rawAccepts, rawLabels, keepLabels) {
  // Initial partition by Moore output λ(q)
  const lambdaGroup = new Map();
  let stateClass = new Int32Array(numStates);
  let numPartitions = 0;

  for (let q = 0; q < numStates; q++) {
    const key = rawAccepts[q].join("|");
    let pid = lambdaGroup.get(key);
    if (pid === undefined) {
      pid = numPartitions++;
      lambdaGroup.set(key, pid);
    }
    stateClass[q] = pid;
  }

  // Iterative signature refinement until fixed point
  while (true) {
    const nextMap = new Map();
    const nextClass = new Int32Array(numStates);
    let nextCount = 0;

    for (let q = 0; q < numStates; q++) {
      const row = rawTransitions[q];
      let sig = `${stateClass[q]}:`;
      for (let c = 0; c < numClasses; c++) {
        sig += `${stateClass[row[c]]},`;
      }
      let nid = nextMap.get(sig);
      if (nid === undefined) {
        nid = nextCount++;
        nextMap.set(sig, nid);
      }
      nextClass[q] = nid;
    }

    stateClass = nextClass;
    if (nextCount === numPartitions) break;
    numPartitions = nextCount;
  }

  // Reorder partitions so start state is always 0 (clean for display and runtime)
  const startOldPid = stateClass[0];
  const remap = new Int32Array(numPartitions);
  remap.fill(-1);
  remap[startOldPid] = 0;
  let nextId = 1;
  for (let q = 0; q < numStates; q++) {
    const p = stateClass[q];
    if (remap[p] === -1) remap[p] = nextId++;
  }

  const finalStates = numPartitions;
  const transitions = new Int32Array(finalStates * numClasses);
  const acceptMap = new Map();
  const stateLabels = keepLabels ? new Array(finalStates).fill(null) : null;
  const filled = new Uint8Array(finalStates);

  for (let q = 0; q < numStates; q++) {
    const mq = remap[stateClass[q]];
    if (keepLabels) {
      const lbl = rawLabels[q];
      if (!stateLabels[mq] || (lbl && lbl.length < stateLabels[mq].length)) {
        stateLabels[mq] = lbl;
      }
    }
    if (filled[mq]) continue;
    filled[mq] = 1;

    const row = rawTransitions[q];
    const base = mq * numClasses;
    for (let c = 0; c < numClasses; c++) {
      transitions[base + c] = remap[stateClass[row[c]]];
    }
    if (rawAccepts[q].length > 0) {
      acceptMap.set(mq, rawAccepts[q]);
    }
  }

  return {
    numStates: finalStates,
    startState: 0,
    transitions,
    acceptMap,
    stateLabels,
  };
}

/**
 * Compile enabled signatures with automatic size control & multi-DFA fallback (Yu et al., 2006).
 */
export function compileSignatures(allSignatures, options = {}) {
  const { stateLimit = 4096, keepLabels = false } = options;
  const t0 = performance.now();
  const enabled = allSignatures.filter((s) => s.enabled !== false);

  if (enabled.length === 0) {
    const emptyByteToClass = new Uint8Array(256);
    return {
      dfas: [
        {
          numStates: 1,
          unminimizedStates: 1,
          startState: 0,
          numClasses: 1,
          byteToClass: emptyByteToClass,
          transitions: new Int32Array([0]),
          acceptMap: new Map(),
          stateLabels: keepLabels ? ["ε"] : null,
          signatureIds: [],
          transitionTableBytes: 260,
        },
      ],
      sigById: new Map(allSignatures.map((s) => [s.id, s])),
      unifiedNfa: buildUnifiedNfa([]),
      stats: {
        totalStates: 1,
        unminimizedStates: 1,
        stateLimit,
        activeDfas: 1,
        rulesOverLimit: [],
        rejectedRules: [],
        equivalenceClasses: 1,
        transitionTableBytes: 260,
        compileTimeMs: +(performance.now() - t0).toFixed(2),
        enabledCount: 0,
      },
    };
  }

  // Attempt single combined DFA first
  const single = compileSingleDfa(enabled, stateLimit, keepLabels);
  const sigById = new Map(allSignatures.map((s) => [s.id, s]));

  if (!single.exceeded) {
    const dfa = single.dfa;
    return {
      dfas: [dfa],
      sigById,
      unifiedNfa: single.nfa,
      stats: {
        totalStates: dfa.numStates,
        unminimizedStates: dfa.unminimizedStates,
        stateLimit,
        activeDfas: 1,
        rulesOverLimit: [],
        rejectedRules: single.parsedErrors,
        equivalenceClasses: dfa.numClasses,
        transitionTableBytes: dfa.transitionTableBytes,
        compileTimeMs: +(performance.now() - t0).toFixed(2),
        enabledCount: enabled.length,
      },
    };
  }

  // Multi-DFA fallback (Yu et al., 2006): greedily pack rules into k DFAs <= stateLimit
  const dfas = [];
  const rulesOverLimit = [];
  let currentGroup = [];
  let lastValid = null;

  for (const sig of enabled) {
    const candidate = [...currentGroup, sig];
    const attempt = compileSingleDfa(candidate, stateLimit, keepLabels);
    if (!attempt.exceeded) {
      currentGroup = candidate;
      lastValid = attempt.dfa;
    } else {
      rulesOverLimit.push(sig.id);
      if (lastValid) {
        dfas.push(lastValid);
      }
      // Start a new DFA group with this signature
      const solo = compileSingleDfa([sig], stateLimit, keepLabels);
      if (!solo.exceeded) {
        currentGroup = [sig];
        lastValid = solo.dfa;
      } else {
        // Even alone it exceeds stateLimit; compile with relaxed ceiling so rule stays active
        const relaxed = compileSingleDfa([sig], Math.max(stateLimit * 4, 8192), keepLabels);
        if (!relaxed.exceeded) dfas.push(relaxed.dfa);
        currentGroup = [];
        lastValid = null;
      }
    }
  }
  if (lastValid) dfas.push(lastValid);

  const totalStates = dfas.reduce((acc, d) => acc + d.numStates, 0);
  const unminimizedStates = dfas.reduce((acc, d) => acc + d.unminimizedStates, 0);
  const totalBytes = dfas.reduce((acc, d) => acc + d.transitionTableBytes, 0);
  const unifiedNfa = buildUnifiedNfa(enabled);

  return {
    dfas,
    sigById,
    unifiedNfa,
    stats: {
      totalStates,
      unminimizedStates,
      stateLimit,
      activeDfas: dfas.length,
      rulesOverLimit,
      rejectedRules: unifiedNfa.parsedErrors,
      equivalenceClasses: Math.max(...dfas.map((d) => d.numClasses)),
      transitionTableBytes: totalBytes,
      compileTimeMs: +(performance.now() - t0).toFixed(2),
      enabledCount: enabled.length,
    },
  };
}

/**
 * Advance a flow's DFA state vector across a Uint8Array payload chunk.
 * Supports all-match mode (default for Detection) and halt-on-drop callback (for Prevention).
 *
 * @param {object} compiled - Output of compileSignatures()
 * @param {Int32Array} stateVec - Mutable state vector of length k (updated in-place!)
 * @param {Uint8Array} bytes - Normalized payload bytes
 * @param {number} baseStreamOffset - Normalized stream offset of bytes[0]
 * @param {function} [onMatch] - Optional callback({ offset, sigIds }) -> return true to halt immediately
 * @returns {{ matches: Array<{ offset: number, sigIds: string[] }>, halted: boolean, bytesScanned: number }}
 */
export function scanBytesWithDfa(compiled, stateVec, bytes, baseStreamOffset = 0, onMatch = null) {
  const dfas = compiled.dfas;
  const k = dfas.length;
  const matches = [];
  let halted = false;
  let bytesScanned = 0;

  // Fast path for single combined DFA (k === 1)
  if (k === 1) {
    const dfa = dfas[0];
    const { transitions, byteToClass, numClasses, acceptMap } = dfa;
    let q = stateVec[0];

    for (let i = 0; i < bytes.length; i++) {
      const cls = byteToClass[bytes[i]];
      q = transitions[q * numClasses + cls];
      bytesScanned++;

      const hit = acceptMap.get(q);
      if (hit) {
        const matchObj = { offset: baseStreamOffset + i, sigIds: hit };
        matches.push(matchObj);
        if (onMatch && onMatch(matchObj) === true) {
          halted = true;
          break;
        }
      }
    }
    stateVec[0] = q;
    return { matches, halted, bytesScanned };
  }

  // Multi-DFA fallback path: O(k·n)
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    let hitIds = null;
    for (let d = 0; d < k; d++) {
      const dfa = dfas[d];
      const cls = dfa.byteToClass[b];
      const q = dfa.transitions[stateVec[d] * dfa.numClasses + cls];
      stateVec[d] = q;
      const hit = dfa.acceptMap.get(q);
      if (hit) {
        if (!hitIds) hitIds = [...hit];
        else hitIds.push(...hit);
      }
    }
    bytesScanned++;
    if (hitIds) {
      const matchObj = { offset: baseStreamOffset + i, sigIds: hitIds };
      matches.push(matchObj);
      if (onMatch && onMatch(matchObj) === true) {
        halted = true;
        break;
      }
    }
  }

  return { matches, halted, bytesScanned };
}

/**
 * Interactive step-by-step DFA trace for the "DFA Trace Demo" page.
 * Compiles the given signatures into a single minimized combined DFA (with readable state labels)
 * and records every byte transition δ(q, a) -> q' and Moore output λ(q').
 */
export function buildDfaTrace(signatures, payloadString) {
  const compiled = compileSignatures(signatures, { stateLimit: 2048, keepLabels: true });
  const dfa = compiled.dfas[0];
  const bytes = new TextEncoder().encode(payloadString);

  const steps = [
    {
      stepIndex: 0,
      byteChar: null,
      byteHex: null,
      prevState: null,
      state: dfa.startState,
      stateLabel: dfa.stateLabels?.[dfa.startState] || "ε",
      isAccepting: dfa.acceptMap.has(dfa.startState),
      lambda: dfa.acceptMap.get(dfa.startState) || [],
    },
  ];

  let q = dfa.startState;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    const cls = dfa.byteToClass[b];
    const nextQ = dfa.transitions[q * dfa.numClasses + cls];
    const ch = b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : `\\x${b.toString(16).padStart(2, "0")}`;
    steps.push({
      stepIndex: i + 1,
      byteChar: ch,
      byteHex: `0x${b.toString(16).padStart(2, "0").toUpperCase()}`,
      prevState: q,
      state: nextQ,
      stateLabel: dfa.stateLabels?.[nextQ] || "ε",
      isAccepting: dfa.acceptMap.has(nextQ),
      lambda: dfa.acceptMap.get(nextQ) || [],
    });
    q = nextQ;
  }

  return {
    compiled,
    dfa,
    payload: payloadString,
    bytes: [...bytes].map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : `\\x${b.toString(16).padStart(2, "0")}`)),
    steps,
  };
}
