import { useState } from "react";
import { DpiProvider } from "./context/DpiContext";
import MainLayout from "./layouts/MainLayout";
import Traffic from "./pages/Traffic";
import Detection from "./pages/Detection";
import Dashboard from "./pages/Dashboard";
import Trace from "./pages/Trace";

const pages = [
  ["Traffic & Summary", Traffic],
  ["Detection & Prevention", Detection],
  ["Dashboard", Dashboard],
  ["DFA Trace Demo", Trace],
];

export default function App() {
  const [active, setActive] = useState(0);
  const Page = pages[active][1];

  return (
    <DpiProvider>
      <MainLayout pages={pages} active={active} onSelect={setActive}>
        <Page />
      </MainLayout>
    </DpiProvider>
  );
}
