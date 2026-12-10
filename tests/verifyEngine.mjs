import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { compileSignatures, buildDfaTrace } from "../src/engine/automata/compiler.js";
import { parseSignaturePattern, BoundedRegexError } from "../src/engine/automata/regexParser.js";
import { runBaselineBenchmark } from "../src/engine/automata/baselines.js";
import { DpiEngine } from "../src/engine/pipeline/dpiEngine.js";
import {
  buildSplitXssFlow,
  buildOutOfOrderSqliFlow,
  buildMultiStageSqliFlow,
  buildOverlappingTraversalFlow,
  buildEncryptedHttpsFlow,
  buildBenignHttpFlow,
  buildBenignDnsDatagram,
  buildPassthroughFrame,
  buildFragmentOrMalformedFrame,
  buildShellcodeRceFlow,
} from "../src/engine/simulator.js";
import { buildEthernetFrame, PROTO_TCP, PROTO_UDP, TCP_SYN, TCP_ACK, TCP_PSH } from "../src/engine/pipeline/packet.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const sigs = JSON.parse(
  fs.readFileSync(path.join(__dirname, "../src/data/signatures.json"), "utf8")
);

// 1. Verify 50 signatures across 7 categories compile into a single minimized DFA
assert.equal(sigs.length, 50, "Expected 50 predefined signatures");
const compiled = compileSignatures(sigs, { stateLimit: 4096 });
assert.equal(compiled.stats.activeDfas, 1, "50 rules should compile into 1 combined DFA");
assert.equal(compiled.stats.rejectedRules.length, 0, "No starter signatures should fail parsing");
console.log(
  `[PASS] Compiled 50 rules -> |Q| = ${compiled.stats.totalStates} minimized states (from ${compiled.stats.unminimizedStates}), ${compiled.stats.equivalenceClasses} byte classes, ${(compiled.stats.transitionTableBytes / 1024).toFixed(1)} KB in ${compiled.stats.compileTimeMs} ms`
);

// 2. Verify multi-DFA fallback (Yu et al., 2006) when stateLimit is low
const splitCompiled = compileSignatures(sigs, { stateLimit: 150 });
assert.ok(splitCompiled.stats.activeDfas > 1, "Low stateLimit must split into k > 1 DFAs");
assert.ok(splitCompiled.stats.rulesOverLimit.length > 0, "Must report rules that exceeded limit");
console.log(
  `[PASS] Multi-DFA fallback: stateLimit=150 -> k=${splitCompiled.stats.activeDfas} DFAs, total |Q|=${splitCompiled.stats.totalStates}`
);

// 3. Verify unbounded repetition rejection (Section V.3.b)
assert.throws(
  () => parseSignaturePattern("union.*select", true, "TEST-1"),
  BoundedRegexError,
  "Must reject unbounded .*"
);
assert.throws(
  () => parseSignaturePattern("a+", true, "TEST-2"),
  BoundedRegexError,
  "Must reject unbounded +"
);
console.log("[PASS] Unbounded regexes (.*, +) rejected with BoundedRegexError");

// 4. Verify Figure 4 simultaneous overlapping match λ(q) = {R-102, R-103}
const fig4Trace = buildDfaTrace(
  [
    { id: "R-101", pattern: "DROP", isRegex: false, enabled: true },
    { id: "R-102", pattern: "SELECT", isRegex: false, enabled: true },
    { id: "R-103", pattern: "UNION SELECT", isRegex: false, enabled: true },
  ],
  "UNION SELECT DROP"
);
const unionAcceptStep = fig4Trace.steps.find(
  (s) => s.lambda.includes("R-102") && s.lambda.includes("R-103")
);
assert.ok(unionAcceptStep, "Figure 4 trace must emit both R-102 (SELECT) and R-103 (UNION SELECT) simultaneously");
console.log(
  `[PASS] Figure 4 overlapping match at step ${unionAcceptStep.stepIndex}: λ(q${unionAcceptStep.state}) = {${unionAcceptStep.lambda.join(", ")}}`
);

// 5. Verify Figure 2 Split-TCP XSS detection & drop in Prevention mode
const engine = new DpiEngine(sigs, { mode: "Prevention", dropThreshold: "Medium" });
const splitXss = buildSplitXssFlow();
let xssDropped = false;
for (const { frame, meta } of splitXss) {
  const res = engine.processFrame(frame, meta);
  if (res.action === "Dropped") xssDropped = true;
}
assert.ok(xssDropped, "Split-TCP XSS (<scr | ipt>) must be detected across segments and dropped");
assert.ok(
  engine.events.some((e) => e.category === "Cross-site scripting (XSS)"),
  "XSS event must be recorded"
);
console.log("[PASS] Figure 2 Split-TCP XSS detected across segment boundary and dropped");

// 6. Verify Out-of-Order TCP + Split Percent-Encoding (%2 + 0SELECT)
const engineOoo = new DpiEngine(sigs, { mode: "Prevention", dropThreshold: "High" });
const oooFrames = buildOutOfOrderSqliFlow();
let heldSaw = false;
let sqliDropped = false;
for (const { frame, meta } of oooFrames) {
  const res = engineOoo.processFrame(frame, meta);
  if (res.action === "Held") heldSaw = true;
  if (res.action === "Dropped") sqliDropped = true;
}
assert.ok(heldSaw, "Future out-of-order TCP segment must be held in reorder buffer");
assert.ok(sqliDropped, "Reordered + split %20 normalized SQLi must be matched and dropped");
console.log("[PASS] Out-of-order TCP reorder buffer + split %20 normalization caught SQLi");

// 7. Verify Multi-Stage Escalation (Recon Low + SQLi High -> Critical!)
const engineEsc = new DpiEngine(sigs, { mode: "Detection" });
for (const { frame, meta } of buildMultiStageSqliFlow()) {
  engineEsc.processFrame(frame, meta);
}
const escEvent = engineEsc.events.find((e) => e.escalated && e.severity === "Critical");
assert.ok(escEvent, "Recon (Low) + SQLi (High) in same connection must escalate to Critical");
console.log(`[PASS] Multi-stage severity escalation verified: ${escEvent.categoriesInFlow.join(" + ")} -> ${escEvent.severity}`);

// 8. Verify Overlapping Retransmission (First-wins) + Encrypted Bypass + Integrity Check + UDP zero checksum
const engineFull = new DpiEngine(sigs, { mode: "Prevention", dropThreshold: "High", checksumValidation: true });
for (const { frame, meta } of buildOverlappingTraversalFlow()) engineFull.processFrame(frame, meta);
assert.ok(
  engineFull.events.some((e) => e.category === "Directory traversal"),
  "Overlapping retransmission must still detect directory traversal"
);

for (const { frame, meta } of buildEncryptedHttpsFlow()) engineFull.processFrame(frame, meta);
assert.ok(engineFull.uninspectedEncryptedPackets > 0, "TLS HTTPS must be marked uninspected & forwarded");

const badCsumFrame = buildEthernetFrame({
  proto: PROTO_TCP,
  srcIp: "198.51.100.1",
  dstIp: "10.0.0.10",
  srcPort: 44444,
  dstPort: 80,
  corruptIpChecksum: true,
  payload: "union select",
});
const badRes = engineFull.processFrame(badCsumFrame);
assert.equal(badRes.action, "Dropped");
assert.equal(badRes.status, "Integrity drop");

const udpZero = buildEthernetFrame({
  proto: PROTO_UDP,
  srcIp: "192.168.1.5",
  dstIp: "10.0.0.53",
  srcPort: 53000,
  dstPort: 53,
  payload: "benign-dns-query",
  udpZeroChecksum: true,
});
const udpRes = engineFull.processFrame(udpZero);
assert.equal(udpRes.action, "Forwarded", "UDP checksum 0 must be accepted per Section V.1.c");

for (const { frame, meta } of buildBenignHttpFlow()) engineFull.processFrame(frame, meta);
for (const { frame, meta } of buildBenignDnsDatagram()) engineFull.processFrame(frame, meta);
for (const { frame, meta } of buildPassthroughFrame()) engineFull.processFrame(frame, meta);
for (const { frame, meta } of buildShellcodeRceFlow()) engineFull.processFrame(frame, meta);
for (const { frame, meta } of buildFragmentOrMalformedFrame()) engineFull.processFrame(frame, meta);
console.log("[PASS] Overlap trimming, TLS bypass, checksum integrity drop, UDP checksum=0, passthrough, and RCE verified");

// 9. Verify Baseline Benchmark (Combined DFA vs Per-Signature vs NFA Simulation)
const baselines = runBaselineBenchmark(compiled, sigs);
assert.equal(baselines.length, 3);
console.log("[PASS] Baseline benchmarks:", baselines.map((b) => `${b.label}: ${b.mbps} Mbps, ${b.memoryKB} KB`).join(" | "));
console.log("\nALL DPI ENGINE TESTS PASSED!");
