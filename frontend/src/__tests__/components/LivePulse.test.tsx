import { act, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { LivePulse } from "@/components/livepulse/LivePulse";
import { useRealtimeStore } from "@/stores/useRealtimeStore";

describe("LivePulse", () => {
  beforeEach(() => {
    useRealtimeStore.setState({ alertBuffer: [], assetUpdates: new Map() });
  });

  it("renders graph and adds nodes when new alerts arrive", () => {
    const { container } = render(<LivePulse initialNodes={[]} initialLinks={[]} width={600} height={300} />);
    expect(screen.getByRole("img", { name: "Live network threat graph" })).toBeTruthy();

    act(() => {
      useRealtimeStore.getState().pushAlert({
        id: 1,
        ts: new Date().toISOString(),
        src_ip: "10.0.0.1",
        dst_ip: "10.0.0.2",
        proto: "tcp",
        source: "fusion",
        threat_score: 92,
        confidence: 0.95,
        severity: "critical",
        mitre_tactic_ids: [],
        mitre_technique_ids: [],
        explanation: {},
        status: "new",
      });
    });

    expect(container.querySelectorAll("circle").length).toBeGreaterThanOrEqual(2);
  });
});
