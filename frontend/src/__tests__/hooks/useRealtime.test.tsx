import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useRealtime } from "@/hooks/useRealtime";
import { useRealtimeStore } from "@/stores/useRealtimeStore";

class MockEventSource {
  static latest: MockEventSource | null = null;
  onopen: (() => void) | null = null;
  onerror: ((err: Event) => void) | null = null;
  listeners: Record<string, Array<(e: MessageEvent<string>) => void>> = {};

  constructor() {
    MockEventSource.latest = this;
  }

  addEventListener(name: string, fn: (e: MessageEvent<string>) => void): void {
    this.listeners[name] = this.listeners[name] ?? [];
    this.listeners[name]?.push(fn);
  }

  close(): void {}

  emitEvent(name: string, data: unknown): void {
    const evt = new MessageEvent(name, { data: JSON.stringify(data) });
    this.listeners[name]?.forEach((fn) => fn(evt));
  }
}

describe("useRealtime", () => {
  beforeEach(() => {
    useRealtimeStore.setState({
      alertBuffer: [],
      assetUpdates: new Map(),
      modelMetrics: new Map(),
      connectionStatus: "closed",
    });
    vi.stubGlobal("EventSource", MockEventSource);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("wires SSE events into useRealtimeStore", () => {
    renderHook(() => useRealtime(true));
    const es = MockEventSource.latest;
    expect(es).not.toBeNull();

    act(() => {
      es?.emitEvent("alert", {
        id: 501,
        ts: new Date().toISOString(),
        src_ip: "10.0.0.1",
        dst_ip: "10.0.0.2",
        proto: "tcp",
        source: "suricata",
        threat_score: 88,
        confidence: 0.9,
        severity: "high",
        mitre_tactic_ids: [],
        mitre_technique_ids: [],
        explanation: {},
        status: "new",
      });
      es?.emitEvent("asset_update", { ip: "10.0.0.1", threat_score: 88 });
      es?.emitEvent("model_metric", { model_name: "iforest", f1: 0.91 });
    });

    expect(useRealtimeStore.getState().alertBuffer).toHaveLength(1);
    expect(useRealtimeStore.getState().assetUpdates.get("10.0.0.1")?.threat_score).toBe(88);
    expect(useRealtimeStore.getState().modelMetrics.get("iforest")?.f1).toBe(0.91);
  });
});
