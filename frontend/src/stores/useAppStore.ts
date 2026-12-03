import { create } from "zustand";
import { persist } from "zustand/middleware";

export type Theme = "light" | "dark" | "system";

export interface AppState {
  theme: Theme;
  setTheme: (t: Theme) => void;
  sidebarOpen: boolean;
  toggleSidebar: () => void;
  activeAlertId: number | null;
  setActiveAlert: (id: number | null) => void;
  selectedHostIp: string | null;
  setSelectedHostIp: (ip: string | null) => void;
  timeRange: { from?: Date; to?: Date };
  setTimeRange: (r: { from?: Date; to?: Date }) => void;
}

export function applyTheme(t: Theme): void {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  const resolved =
    t === "system"
      ? window.matchMedia("(prefers-color-scheme: dark)").matches
        ? "dark"
        : "light"
      : t;
  root.classList.toggle("dark", resolved === "dark");
}

export const useAppStore = create<AppState>()(
  persist(
    (set) => ({
      theme: "system",
      setTheme: (t) => {
        set({ theme: t });
        applyTheme(t);
      },
      sidebarOpen: true,
      toggleSidebar: () => set((s) => ({ sidebarOpen: !s.sidebarOpen })),
      activeAlertId: null,
      setActiveAlert: (id) => set({ activeAlertId: id }),
      selectedHostIp: null,
      setSelectedHostIp: (ip) => set({ selectedHostIp: ip }),
      timeRange: {},
      setTimeRange: (r) => set({ timeRange: r }),
    }),
    {
      name: "spectra-app",
      partialize: (s) => ({ theme: s.theme }),
    },
  ),
);
