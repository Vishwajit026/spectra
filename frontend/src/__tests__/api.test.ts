import { describe, expect, it, vi } from "vitest";
import { api, fetchAlert, fetchAlerts, fetchAsset, fetchAssets, qk, updateAlertStatus } from "@/services/api";

describe("api client and query keys", () => {
  it("builds deterministic query keys", () => {
    expect(qk.alerts({ limit: 10 })).toEqual(["alerts", { limit: 10 }]);
    expect(qk.alert(42)).toEqual(["alert", 42]);
    expect(qk.asset("10.0.0.1")).toEqual(["asset", "10.0.0.1"]);
  });

  it("calls expected endpoints via axios", async () => {
    const getSpy = vi.spyOn(api, "get").mockResolvedValue({ data: { items: [], total: 0 } });
    const patchSpy = vi.spyOn(api, "patch").mockResolvedValue({ data: { id: 1, status: "ack" } });

    const alerts = await fetchAlerts({ limit: 10 });
    expect(alerts.total).toBe(0);

    await fetchAlert(1);
    await fetchAssets({ limit: 20 });
    await fetchAsset("10.0.0.1");
    await updateAlertStatus(1, { status: "ack" });

    expect(getSpy).toHaveBeenCalledTimes(4);
    expect(patchSpy).toHaveBeenCalledWith("/alerts/1/status", { status: "ack" });

    getSpy.mockRestore();
    patchSpy.mockRestore();
  });
});
