import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { AlertDetail } from "@/components/alerts/AlertDetail";
import type { Alert } from "@/types/api";

describe("AlertDetail", () => {
  it("renders enrichment tabs and switches content", () => {
    const alert: Alert = {
      id: 1,
      ts: "2026-01-01T00:00:00Z",
      src_ip: "10.0.0.5",
      dst_ip: "8.8.8.8",
      src_port: 50000,
      dst_port: 445,
      proto: "tcp",
      source: "fusion",
      rule_name: "Multi-Engine Fusion v2",
      threat_score: 88,
      confidence: 0.9,
      severity: "high",
      mitre_tactic_ids: [],
      mitre_technique_ids: ["T1021.002"],
      status: "new",
      explanation: {
        enrichment: {
          geoip: {
            src: { country: "LOCAL", city: "Internal", lat: 0, lon: 0 },
            dst: { country: "US", city: "Ashburn", lat: 39.04, lon: -77.48 },
          },
          asn: {
            src: { asn: 0, org: "Private" },
            dst: { asn: 15169, org: "Google LLC" },
          },
          ja3: {
            ja3: "51c64c77e60f3980eea90869b68c58a8",
            malicious: true,
            malware_family: "Cobalt Strike",
          },
          threat_intel: { otx: { pulses: 3 } },
          mitre_inferred: ["T1021.002"],
        },
      },
    };

    const qc = new QueryClient();
    render(
      <QueryClientProvider client={qc}>
        <AlertDetail alert={alert} />
      </QueryClientProvider>,
    );

    fireEvent.click(screen.getByRole("tab", { name: /GeoIP/i }));
    expect(screen.getByText(/US · Ashburn/i)).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: /JA3/i }));
    expect(screen.getByText("Cobalt Strike")).toBeTruthy();
  });
});
