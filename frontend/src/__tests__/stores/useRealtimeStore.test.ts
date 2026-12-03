import { beforeEach, describe, expect, it } from "vitest";
import { useRealtimeStore } from "@/stores/useRealtimeStore";
import type { Alert } from "@/types/api";

function makeAlert(id: number): Alert {
  return {
    id,
    ts: new Date().toISOString(),
    src_ip: "10.0.0.1",
    dst_ip: "10.0.0.2",
    proto: "tcp",
    source: "suricata",
    threat_score: 75,
    confidence: 0.9,
    severity: "high",
    mitre_tactic_ids: [],
    mitre_technique_ids: [],
    explanation: {},
    status: "new",
  };
}

describe("useRealtimeStore", () => {
  beforeEach(() => {
    useRealtimeStore.setState({
      alertBuffer: [],
      assetUpdates: new Map(),
      modelMetrics: new Map(),
      connectionStatus: "closed",
    });
  });

  it("caps alertBuffer and modelMetric history at 100 entries", () => {
    for (let i = 1; i <= 110; i++) {
      useRealtimeStore.getState().pushAlert(makeAlert(i));
      useRealtimeStore.getState().updateModelMetric("iforest", {
        ts: new Date().toISOString(),
        f1: 0.8 + i * 0.001,
      });
    }
    expect(useRealtimeStore.getState().alertBuffer).toHaveLength(100);
    expect(useRealtimeStore.getState().alertBuffer[0]?.id).toBe(110);
    expect(useRealtimeStore.getState().modelMetrics.get("iforest")?.history).toHaveLength(100);
  });
});
