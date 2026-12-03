import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ModelsPage } from "@/pages/ModelsPage";
import * as apiModule from "@/services/api";

describe("ModelsPage", () => {
  it("renders Model Observatory page", async () => {
    vi.spyOn(apiModule, "fetchModels").mockResolvedValue([]);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <ModelsPage />
      </QueryClientProvider>,
    );
    expect(await screen.findByText("Model Observatory")).toBeTruthy();
  });
});
