import { useState } from "react";
import MainLayout from "./layouts/MainLayout";
import Traffic from "./pages/Traffic";
import Detection from "./pages/Detection";
import Dashboard from "./pages/Dashboard";
import Trace from "./pages/Trace";
import AttackDemo from "./pages/AttackDemo";
import DFADiagram from "./pages/DFADiagram";
import useBackend from "./hooks/useBackend";

const pages = [
  ["Traffic & Summary", Traffic],
  ["Detection & Prevention", Detection],
  ["Dashboard", Dashboard],
  ["DFA Trace Demo", Trace],
  ["5. Attack Demo", AttackDemo],
  ["DFA Diagram", DFADiagram],
];

export default function App() {
  const [active, setActive] = useState(0);
  const [tracePrefill, setTracePrefill] = useState(null);
  const backend = useBackend();
  const Page = pages[active][1];

  return (
    <MainLayout pages={pages} active={active} onSelect={setActive} backend={backend}>
      <Page backend={backend} tracePrefill={tracePrefill}
        onTracePayload={(payload, protocol) => {
          setTracePrefill({ payload, protocol });
          setActive(3);
        }} />
    </MainLayout>
  );
}
