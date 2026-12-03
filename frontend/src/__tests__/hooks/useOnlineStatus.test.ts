import { act, render, renderHook, screen } from "@testing-library/react";
import { createElement } from "react";
import { describe, expect, it } from "vitest";
import { OfflineBanner } from "@/components/layout/OfflineBanner";
import { useOnlineStatus } from "@/hooks/useOnlineStatus";

describe("useOnlineStatus & OfflineBanner", () => {
  it("tracks online/offline events and renders banner when offline", () => {
    Object.defineProperty(navigator, "onLine", { value: true, configurable: true });
    const { result } = renderHook(() => useOnlineStatus());
    expect(result.current).toBe(true);

    act(() => {
      window.dispatchEvent(new Event("offline"));
    });
    expect(result.current).toBe(false);

    Object.defineProperty(navigator, "onLine", { value: false, configurable: true });
    render(createElement(OfflineBanner));
    expect(screen.getByText(/Offline — showing cached data/i)).toBeTruthy();
  });
});
