import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { MitrePage } from "@/pages/MitrePage";
import * as apiModule from "@/services/api";

describe("MitrePage", () => {
  it("renders MITRE ATT&CK Coverage page", () => {
    vi.spyOn(apiModule, "fetchMitreCoverage").mockResolvedValue({ tactics: [], cells: [] });
    vi.spyOn(apiModule, "fetchMitreTechniques").mockResolvedValue([]);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MitrePage />
      </QueryClientProvider>,
    );
    expect(screen.getByText("MITRE ATT&CK Coverage")).toBeTruthy();
  });
});
