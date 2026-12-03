import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { RuleWorkshop } from "@/components/rules/RuleWorkshop";
import * as api from "@/services/api";

vi.mock("@monaco-editor/react", () => ({
  default: ({
    value,
    onChange,
  }: {
    value: string;
    onChange?: (val: string | undefined) => void;
  }) => (
    <textarea
      aria-label="Rule Editor"
      value={value}
      onChange={(e) => onChange?.(e.target.value)}
    />
  ),
}));

describe("RuleWorkshop", () => {
  it("renders rules, runs test, and triggers deploy", async () => {
    vi.spyOn(api, "fetchRules").mockResolvedValue([
      {
        id: "rule-1",
        name: "ET Test",
        source: "suricata",
        rule_text: 'alert tcp any any -> any any (msg:"Test"; sid:1000001; rev:1;)',
        compiled: true,
        enabled: true,
        severity: "medium",
        mitre_technique_ids: ["T1071.001"],
        created_at: "2026-01-01T00:00:00Z",
        updated_at: "2026-01-01T00:00:00Z",
        created_by: "api",
      },
    ]);
    vi.spyOn(api, "fetchRuleHistory").mockResolvedValue([]);
    const testSpy = vi.spyOn(api, "testRule").mockResolvedValue({
      passed: true,
      matched_count: 1,
      errors: [],
      matches: ["match-1"],
      alerts: [],
      stats: { packets_processed: 10 },
    });
    const deploySpy = vi.spyOn(api, "deployRule").mockResolvedValue({
      job_id: "job-1",
      status: "queued",
      targets: ["all"],
    });

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <RuleWorkshop />
      </QueryClientProvider>,
    );

    const ruleBtn = await screen.findByText("rule-1");
    fireEvent.click(ruleBtn);

    fireEvent.click(screen.getByRole("button", { name: /^Test$/i }));
    await waitFor(() => expect(testSpy).toHaveBeenCalled());
    expect(await screen.findByText("Test Results")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /Deploy/i }));
    await waitFor(() =>
      expect(deploySpy.mock.calls[0]?.[0]).toEqual({ rule_id: "rule-1", targets: ["all"] }),
    );
  });
});
