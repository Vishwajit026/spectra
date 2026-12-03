import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ModelObservatory } from "@/components/models/ModelObservatory";
import * as apiModule from "@/services/api";

describe("ModelObservatory", () => {
  it("renders model cards with metrics", async () => {
    vi.spyOn(apiModule, "fetchModels").mockResolvedValue([
      {
        model_name: "iforest",
        model_version: "1.0.0",
        precision: 0.91,
        recall: 0.87,
        f1: 0.89,
        auc_pr: 0.92,
        false_positives_per_day: 2.1,
        feature_drift_js: 0.04,
        prediction_drift_ks: 0.03,
        f1_history: [0.86, 0.88, 0.89],
      },
    ]);

    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <ModelObservatory />
      </QueryClientProvider>,
    );

    expect(await screen.findByText("iforest")).toBeTruthy();
    expect(screen.getByText("89.0%")).toBeTruthy();
  });
});
