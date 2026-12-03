import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { Timeline } from "@/components/timeline/Timeline";
import * as apiModule from "@/services/api";
import { useRealtimeStore } from "@/stores/useRealtimeStore";

describe("Timeline", () => {
  beforeEach(() => {
    useRealtimeStore.setState({ alertBuffer: [] });
  });

  it("renders empty state and auto-prepends alerts from realtime store", async () => {
    vi.spyOn(apiModule, "fetchAlerts").mockResolvedValue({ items: [], total: 0 });
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={client}>
        <Timeline />
      </QueryClientProvider>,
    );

    expect(
      await screen.findByText("No alerts found for the selected time range."),
    ).toBeTruthy();

    act(() => {
      useRealtimeStore.getState().pushAlert({
        id: 99,
        ts: new Date().toISOString(),
        src_ip: "10.0.0.9",
        dst_ip: "10.0.0.10",
        proto: "tcp",
        source: "suricata",
        rule_name: "Live Alert Rule",
        threat_score: 85,
        confidence: 0.9,
        severity: "high",
        mitre_tactic_ids: [],
        mitre_technique_ids: [],
        explanation: {},
        status: "new",
      });
    });

    const cached = client.getQueryData<{ items: Array<{ id: number }>; total: number }>(
      apiModule.qk.alerts({ from: undefined, to: undefined, limit: 1000 }),
    );
    expect(cached?.total).toBe(1);
    expect(cached?.items[0]?.id).toBe(99);
  });
});
