import { useQuery } from "@tanstack/react-query";
import { fetchAlert, qk } from "@/services/api";
import type { Alert, EnrichmentData } from "@/types/api";

function extractEnrichment(alert?: Alert): EnrichmentData | undefined {
  if (!alert) return undefined;
  const raw = alert.explanation?.enrichment;
  if (raw && typeof raw === "object") {
    return raw as EnrichmentData;
  }
  return undefined;
}

export function useEnrichment(alertId?: number, initialAlert?: Alert) {
  const query = useQuery({
    queryKey: qk.alert(alertId ?? 0),
    queryFn: () => fetchAlert(alertId ?? 0),
    enabled: Boolean(alertId) && !initialAlert,
    initialData: initialAlert,
  });

  const alert = initialAlert ?? query.data;
  return {
    ...query,
    alert,
    enrichment: extractEnrichment(alert),
  };
}
