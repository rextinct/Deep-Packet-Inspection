import { useState } from "react";
import MainLayout from "./layouts/MainLayout";
import Traffic from "./pages/Traffic";
import Detection from "./pages/Detection";
import Dashboard from "./pages/Dashboard";
import Trace from "./pages/Trace";
import useBackend from "./hooks/useBackend";

const pages = [
  ["Traffic & Summary", Traffic],
  ["Detection & Prevention", Detection],
  ["Dashboard", Dashboard],
  ["DFA Trace Demo", Trace],
];

export default function App() {
  const [active, setActive] = useState(0);
  const backend = useBackend();
  const Page = pages[active][1];

  return (
    <MainLayout pages={pages} active={active} onSelect={setActive} backend={backend}>
      <Page backend={backend} />
    </MainLayout>
  );
}
