import { useEffect } from "react";
import { useCloudStore } from "./app/store";
import { CloudShell } from "./features/workbench/CloudShell";

export function App() {
  const bootstrap = useCloudStore((s) => s.bootstrap);

  useEffect(() => {
    void bootstrap();
  }, [bootstrap]);

  return <CloudShell />;
}

export default App;
