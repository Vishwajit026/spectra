import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderHook, waitFor } from "@testing-library/react";
import { createElement, type ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";
import { useEnrichment } from "@/hooks/useEnrichment";
import * as api from "@/services/api";
import type { Alert } from "@/types/api";

describe("useEnrichment", () => {
  it("fetches alert and extracts enrichment payload", async () => {
    const mockAlert: Alert = {
      id: 42,
      ts: "2026-01-01T00:00:00Z",
      src_ip: "10.0.0.1",
      dst_ip: "1.1.1.1",
      proto: "tcp",
      source: "fusion",
      threat_score: 75,
      confidence: 0.8,
      severity: "high",
      mitre_tactic_ids: [],
      mitre_technique_ids: ["T1071.001"],
      status: "new",
      explanation: {
        enrichment: {
          mitre_inferred: ["T1071.001"],
        },
      },
    };
    vi.spyOn(api, "fetchAlert").mockResolvedValue(mockAlert);

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const wrapper = ({ children }: { children: ReactNode }) =>
      createElement(QueryClientProvider, { client: qc }, children);

    const { result } = renderHook(() => useEnrichment(42), { wrapper });
    await waitFor(() => expect(result.current.enrichment?.mitre_inferred).toEqual(["T1071.001"]));
  });
});
