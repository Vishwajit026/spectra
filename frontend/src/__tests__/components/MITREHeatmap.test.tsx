import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { MITREHeatmap } from "@/components/mitre/MITREHeatmap";
import * as apiModule from "@/services/api";

describe("MITREHeatmap", () => {
  it("renders canvas and draws cells", async () => {
    const fillRect = vi.fn();
    const fillText = vi.fn();
    const clearRect = vi.fn();
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue({
      clearRect,
      fillRect,
      fillText,
      font: "",
      fillStyle: "",
      textAlign: "left",
    } as unknown as CanvasRenderingContext2D);

    vi.spyOn(apiModule, "fetchMitreCoverage").mockResolvedValue({
      tactics: [{ tactic_id: "execution", name: "Execution" }],
      cells: [{ technique_id: "T1059", tactic_id: "execution", coverage: 1.0, alert_count: 2, rule_count: 1 }],
    });
    vi.spyOn(apiModule, "fetchMitreTechniques").mockResolvedValue([
      {
        id: "T1059",
        name: "Command & Scripting",
        tactic: "execution",
        description: "",
        detection_coverage: 1.0,
      },
    ]);

    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MITREHeatmap />
      </QueryClientProvider>,
    );

    expect(screen.getByLabelText("MITRE ATT&CK 14x14 Detection Coverage Heatmap")).toBeTruthy();
    await waitFor(() => {
      expect(fillRect).toHaveBeenCalled();
    });
  });
});
