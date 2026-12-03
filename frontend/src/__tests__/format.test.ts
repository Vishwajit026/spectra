import { describe, expect, it } from "vitest";
import {
  formatBytes,
  formatDate,
  formatDuration,
  formatRelative,
  severityBadge,
  threatColor,
} from "@/utils/format";

describe("format utilities", () => {
  it("formats bytes and durations", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1024)).toBe("1 KB");
    expect(formatDuration(500)).toBe("500ms");
    expect(formatDuration(90_000)).toBe("1.5m");
    expect(formatDuration(7_200_000)).toBe("2.0h");
  });

  it("formats dates and relative timestamps", () => {
    const now = new Date();
    expect(formatDate(now).length).toBeGreaterThan(0);
    expect(formatRelative(now)).toBe("just now");
    expect(formatRelative(new Date(Date.now() - 5 * 60_000))).toBe("5m ago");
    expect(formatRelative(new Date(Date.now() - 2 * 3_600_000))).toBe("2h ago");
  });

  it("maps threat scores and severity badges", () => {
    expect(threatColor(95)).toBe("threat-critical");
    expect(threatColor(75)).toBe("threat-high");
    expect(threatColor(45)).toBe("threat-medium");
    expect(threatColor(25)).toBe("threat-low");
    expect(threatColor(5)).toBe("threat-info");
    expect(severityBadge("critical")).toContain("threat-critical");
    expect(severityBadge("unknown")).toContain("threat-info");
  });
});
