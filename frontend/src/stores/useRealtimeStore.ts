import { create } from "zustand";
import type { Alert, Asset } from "@/types/api";
import type { EventSourceStatus } from "@/hooks/useEventSource";

export interface ModelMetricPoint {
  ts: string;
  f1?: number;
  fp_per_day?: number;
  drift_js?: number;
  history?: ModelMetricPoint[];
}

export interface RealtimeState {
  alertBuffer: Alert[];
  pushAlert: (alert: Alert) => void;
  assetUpdates: Map<string, Partial<Asset>>;
  updateAsset: (ip: string, patch: Partial<Asset>) => void;
  modelMetrics: Map<string, ModelMetricPoint>;
  updateModelMetric: (model: string, point: ModelMetricPoint) => void;
  connectionStatus: EventSourceStatus;
  setConnectionStatus: (s: EventSourceStatus) => void;
}

export const useRealtimeStore = create<RealtimeState>((set) => ({
  alertBuffer: [],
  pushAlert: (alert) =>
    set((s) => ({
      alertBuffer: [alert, ...s.alertBuffer.filter((a) => a.id !== alert.id)].slice(0, 100),
    })),
  assetUpdates: new Map(),
  updateAsset: (ip, patch) =>
    set((s) => {
      const next = new Map(s.assetUpdates);
      next.set(ip, { ...next.get(ip), ...patch });
      return { assetUpdates: next };
    }),
  modelMetrics: new Map(),
  updateModelMetric: (model, point) =>
    set((s) => {
      const next = new Map(s.modelMetrics);
      const existing = next.get(model);
      const history = [...(existing?.history ?? []), point].slice(-100);
      next.set(model, { ...existing, ...point, history });
      return { modelMetrics: next };
    }),
  connectionStatus: "closed",
  setConnectionStatus: (s) => set({ connectionStatus: s }),
}));
