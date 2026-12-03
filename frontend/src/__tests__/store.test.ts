import { beforeEach, describe, expect, it } from "vitest";
import { useAppStore } from "@/stores/useAppStore";

describe("useAppStore", () => {
  beforeEach(() => {
    useAppStore.setState({
      theme: "system",
      sidebarOpen: true,
      activeAlertId: null,
      selectedHostIp: null,
      timeRange: {},
    });
  });

  it("toggles sidebar and updates active alert and theme", () => {
    expect(useAppStore.getState().sidebarOpen).toBe(true);
    useAppStore.getState().toggleSidebar();
    expect(useAppStore.getState().sidebarOpen).toBe(false);

    useAppStore.getState().setActiveAlert(99);
    expect(useAppStore.getState().activeAlertId).toBe(99);

    useAppStore.getState().setSelectedHostIp("10.0.0.5");
    expect(useAppStore.getState().selectedHostIp).toBe("10.0.0.5");

    useAppStore.getState().setTheme("dark");
    expect(useAppStore.getState().theme).toBe("dark");
    expect(document.documentElement.classList.contains("dark")).toBe(true);
  });
});
