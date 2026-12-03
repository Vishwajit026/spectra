import { QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import { OfflineBanner } from "@/components/layout/OfflineBanner";
import { Shell } from "@/components/layout/Shell";
import { RuleWorkshop } from "@/components/rules/RuleWorkshop";
import { useRealtime } from "@/hooks/useRealtime";
import { useTheme } from "@/hooks/useTheme";
import { Dashboard } from "@/pages/Dashboard";
import { HostsPage } from "@/pages/HostsPage";
import { HuntPage } from "@/pages/HuntPage";
import { MitrePage } from "@/pages/MitrePage";
import { ModelsPage } from "@/pages/ModelsPage";
import { TimelinePage } from "@/pages/TimelinePage";
import { queryClient } from "@/services/api";

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/" element={<Dashboard />} />
      <Route path="/timeline" element={<TimelinePage />} />
      <Route path="/hosts" element={<HostsPage />} />
      <Route path="/hunt" element={<HuntPage />} />
      <Route path="/mitre" element={<MitrePage />} />
      <Route path="/models" element={<ModelsPage />} />
      <Route path="/rules" element={<RuleWorkshop />} />
    </Routes>
  );
}

export function App() {
  useTheme();
  useRealtime();
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <Shell>
          <AppRoutes />
        </Shell>
        <OfflineBanner />
      </BrowserRouter>
    </QueryClientProvider>
  );
}

export default App;
