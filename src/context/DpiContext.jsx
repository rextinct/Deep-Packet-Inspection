import { createContext, useContext, useEffect, useRef, useState, useCallback } from "react";
import initialSignatures from "../data/signatures.json";
import { DpiEngine } from "../engine/pipeline/dpiEngine.js";
import { generateTrafficBurst, NAMED_DEMO_ATTACKS } from "../engine/simulator.js";
import { parsePcapBuffer } from "../engine/pcapParser.js";
import { parseSignaturePattern } from "../engine/automata/regexParser.js";

const DpiContext = createContext(null);

export const DATASET_OPTIONS = [
  "Live",
  "CIC-IDS2017 (Web + FTP)",
  "UNSW-NB15 (Exploits & Shellcode)",
  "Crafted Reassembly Suite",
];

function seedInitialTraffic(engine, dataset = "Live") {
  // Seed ~12 realistic seconds of initial history so charts & tables look alive immediately
  const now = Date.now();
  for (let secAgo = 11; secAgo >= 1; secAgo--) {
    const ts = now - secAgo * 1000;
    const bursts = 2;
    for (let b = 0; b < bursts; b++) {
      const items = generateTrafficBurst(dataset);
      for (const { frame, meta } of items) {
        engine.processFrame(frame, { ...meta, timestamp: ts });
      }
    }
    engine.tickMaintenance(ts);
  }
  engine.tickMaintenance(now);
}

export function DpiProvider({ children }) {
  const engineRef = useRef(null);
  if (!engineRef.current) {
    const engine = new DpiEngine(initialSignatures);
    seedInitialTraffic(engine, "Live");
    engineRef.current = engine;
  }

  const [snapshot, setSnapshot] = useState(() => engineRef.current.getSnapshot());
  const [running, setRunning] = useState(true);
  const [dataset, setDataset] = useState("Live");
  const [statusMessage, setStatusMessage] = useState(null);

  const sync = useCallback(() => {
    setSnapshot(engineRef.current.getSnapshot());
  }, []);

  // Live simulation loop
  useEffect(() => {
    if (!running) return;
    const timer = setInterval(() => {
      const engine = engineRef.current;
      const bursts = dataset === "Live" ? 2 : 3;
      for (let i = 0; i < bursts; i++) {
        const items = generateTrafficBurst(dataset);
        for (const { frame, meta } of items) {
          engine.processFrame(frame, meta);
        }
      }
      engine.tickMaintenance(Date.now());
      setSnapshot(engine.getSnapshot());
    }, 850);
    return () => clearInterval(timer);
  }, [running, dataset]);

  const updatePolicy = useCallback(
    (patch) => {
      engineRef.current.updatePolicy(patch);
      sync();
    },
    [sync]
  );

  const resetPolicy = useCallback(() => {
    engineRef.current.resetPolicy();
    sync();
  }, [sync]);

  const toggleSignature = useCallback(
    (sigId, enabled) => {
      engineRef.current.toggleSignature(sigId, enabled);
      sync();
    },
    [sync]
  );

  const addCustomSignature = useCallback(
    (newSig) => {
      // Validate bounded regex / pattern before adding
      parseSignaturePattern(newSig.pattern, Boolean(newSig.isRegex), newSig.id);
      const nextSigs = [...engineRef.current.signatures, { ...newSig, enabled: true }];
      engineRef.current.recompile(nextSigs);
      sync();
    },
    [sync]
  );

  const unblockConnection = useCallback(
    (connKey) => {
      engineRef.current.unblockConnection(connKey);
      sync();
    },
    [sync]
  );

  const injectAttack = useCallback(
    (attackId) => {
      const entry = NAMED_DEMO_ATTACKS.find((a) => a.id === attackId);
      if (!entry) return;
      const frames = entry.build();
      for (const { frame, meta } of frames) {
        engineRef.current.processFrame(frame, meta);
      }
      engineRef.current.tickMaintenance(Date.now());
      setStatusMessage(`Injected: ${entry.label} (${frames.length} frames)`);
      sync();
    },
    [sync]
  );

  const switchDataset = useCallback(
    (nextDataset) => {
      setDataset(nextDataset);
      const engine = engineRef.current;
      engine.resetRuntimeState();
      // Section V.6: Disable checksum validation for dataset replay runs if desired; keep Live on
      if (nextDataset !== "Live") {
        engine.updatePolicy({ checksumValidation: false });
      }
      seedInitialTraffic(engine, nextDataset);
      setStatusMessage(`Loaded dataset: ${nextDataset}`);
      sync();
    },
    [sync]
  );

  const replayPcapFile = useCallback(
    async (file) => {
      const buffer = await file.arrayBuffer();
      const { frames } = parsePcapBuffer(buffer);
      const engine = engineRef.current;
      // Section V.1.c & V.6: disable checksum validation for PCAP replay runs
      const prevCsum = engine.policy.checksumValidation;
      engine.updatePolicy({ checksumValidation: false });
      for (const item of frames) {
        engine.processFrame(item.frame, { timestamp: Date.now() });
      }
      engine.tickMaintenance(Date.now());
      engine.updatePolicy({ checksumValidation: prevCsum });
      setStatusMessage(`Replayed ${frames.length} frames from ${file.name}`);
      sync();
      return frames.length;
    },
    [sync]
  );

  const resetEngine = useCallback(() => {
    engineRef.current.resetRuntimeState();
    sync();
    setStatusMessage("Counters and logs cleared");
  }, [sync]);

  const getFlowDetail = useCallback((connKey) => {
    return engineRef.current.getFlowDetail(connKey);
  }, []);

  const exportReport = useCallback((format = "json") => {
    const content = engineRef.current.exportReport(format);
    const mime = format === "csv" ? "text/csv;charset=utf-8" : "application/json;charset=utf-8";
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `dpi-ips-report-${new Date().toISOString().slice(0, 19).replace(/:/g, "-")}.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  }, []);

  const value = {
    snapshot,
    running,
    setRunning,
    dataset,
    switchDataset,
    statusMessage,
    setStatusMessage,
    updatePolicy,
    resetPolicy,
    toggleSignature,
    addCustomSignature,
    unblockConnection,
    injectAttack,
    replayPcapFile,
    resetEngine,
    getFlowDetail,
    exportReport,
  };

  return <DpiContext.Provider value={value}>{children}</DpiContext.Provider>;
}

export function useDpi() {
  const ctx = useContext(DpiContext);
  if (!ctx) throw new Error("useDpi must be used inside <DpiProvider>");
  return ctx;
}
