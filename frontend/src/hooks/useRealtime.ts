import { useEffect, useMemo } from "react";
import { useRealtimeStore } from "@/stores/useRealtimeStore";
import type { Alert, Asset } from "@/types/api";
import { type EventMap, useEventSource } from "./useEventSource";

interface IncomingModelMetric {
  model_name: string;
  ts?: string;
  f1?: number;
  false_positives_per_day?: number;
  feature_drift_js?: number;
}

export function useRealtime(enabled = true) {
  const events = useMemo<EventMap>(
    () => ({
      alert: (e) => {
        const parsed = JSON.parse(e.data) as Alert;
        useRealtimeStore.getState().pushAlert(parsed);
      },
      asset_update: (e) => {
        const parsed = JSON.parse(e.data) as Partial<Asset> & { ip: string };
        useRealtimeStore.getState().updateAsset(parsed.ip, parsed);
      },
      model_metric: (e) => {
        const parsed = JSON.parse(e.data) as IncomingModelMetric;
        useRealtimeStore.getState().updateModelMetric(parsed.model_name, {
          ts: parsed.ts ?? new Date().toISOString(),
          f1: parsed.f1,
          fp_per_day: parsed.false_positives_per_day,
          drift_js: parsed.feature_drift_js,
        });
      },
      connected: () => {
        useRealtimeStore.getState().setConnectionStatus("open");
      },
    }),
    [],
  );

  const apiKey =
    typeof import.meta.env.VITE_API_KEY === "string" && import.meta.env.VITE_API_KEY.length > 0
      ? import.meta.env.VITE_API_KEY
      : "test";

  const { status, reconnect } = useEventSource({
    url: `/api/v1/alerts/stream?api_key=${encodeURIComponent(apiKey)}`,
    enabled,
    events,
    onError: () => useRealtimeStore.getState().setConnectionStatus("error"),
  });

  useEffect(() => {
    useRealtimeStore.getState().setConnectionStatus(status);
  }, [status]);

  return { status, reconnect };
}
