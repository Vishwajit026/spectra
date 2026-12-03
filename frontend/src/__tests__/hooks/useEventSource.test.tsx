import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useEventSource } from "@/hooks/useEventSource";

class MockEventSource {
  static instances: MockEventSource[] = [];
  url: string;
  onopen: (() => void) | null = null;
  onerror: ((err: Event) => void) | null = null;
  listeners: Record<string, Array<(e: MessageEvent<string>) => void>> = {};
  closed = false;

  constructor(url: string) {
    this.url = url;
    MockEventSource.instances.push(this);
  }

  addEventListener(name: string, fn: (e: MessageEvent<string>) => void): void {
    this.listeners[name] = this.listeners[name] ?? [];
    this.listeners[name]?.push(fn);
  }

  close(): void {
    this.closed = true;
  }

  emitOpen(): void {
    this.onopen?.();
  }

  emitError(): void {
    this.onerror?.(new Event("error"));
  }
}

describe("useEventSource", () => {
  beforeEach(() => {
    MockEventSource.instances = [];
    vi.useFakeTimers();
    vi.stubGlobal("EventSource", MockEventSource);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("connects, handles open, and reconnects with exponential backoff", () => {
    const { result, unmount } = renderHook(() =>
      useEventSource({ url: "/api/v1/alerts/stream", reconnectInterval: 1000 }),
    );
    expect(result.current.status).toBe("connecting");
    const first = MockEventSource.instances[0];
    expect(first).toBeDefined();

    act(() => {
      first?.emitOpen();
    });
    expect(result.current.status).toBe("open");

    act(() => {
      first?.emitError();
    });
    expect(result.current.status).toBe("error");
    expect(first?.closed).toBe(true);

    act(() => {
      vi.advanceTimersByTime(1000);
    });
    expect(MockEventSource.instances.length).toBe(2);

    unmount();
    expect(MockEventSource.instances[1]?.closed).toBe(true);
  });
});
