import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import { useEffect, useRef } from "react";
import { Loader } from "@/components/common/Loader";
import { fetchAlerts, qk } from "@/services/api";
import { useAppStore } from "@/stores/useAppStore";
import { useRealtimeStore } from "@/stores/useRealtimeStore";
import type { Alert } from "@/types/api";
import { AlertCard } from "./AlertCard";

export function Timeline() {
  const { timeRange } = useAppStore();
  const queryClient = useQueryClient();
  const parentRef = useRef<HTMLDivElement>(null);
  const alertBuffer = useRealtimeStore((s) => s.alertBuffer);

  const queryKey = qk.alerts({
    from: timeRange.from?.toISOString(),
    to: timeRange.to?.toISOString(),
    limit: 1000,
  });

  const { data, isLoading, isFetching } = useQuery({
    queryKey,
    queryFn: ({ queryKey: key }) => fetchAlerts((key[1] ?? {}) as Record<string, unknown>),
    placeholderData: (prev) => prev,
  });

  useEffect(() => {
    if (alertBuffer.length === 0) return;
    queryClient.setQueryData<{ items: Alert[]; total: number }>(queryKey, (old) => {
      if (!old) return old;
      const newItems = alertBuffer.filter((a) => !old.items.some((o) => o.id === a.id));
      if (newItems.length === 0) return old;
      return {
        ...old,
        items: [...newItems, ...old.items].slice(0, 1000),
        total: old.total + newItems.length,
      };
    });
  }, [alertBuffer, queryClient, queryKey]);

  const items = data?.items ?? [];

  const virtualizer = useVirtualizer({
    count: items.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => 140,
    overscan: 10,
  });

  if (isLoading) {
    return (
      <div className="flex h-64 items-center justify-center">
        <Loader size="lg" />
      </div>
    );
  }

  if (items.length === 0) {
    return (
      <div className="flex h-64 items-center justify-center text-sm text-[hsl(var(--fg-muted))]">
        No alerts found for the selected time range.
      </div>
    );
  }

  return (
    <div
      className="h-[calc(100vh-8rem)] overflow-auto scrollbar-thin"
      ref={parentRef}
      style={{ contain: "strict" }}
    >
      <div style={{ height: virtualizer.getTotalSize(), width: "100%", position: "relative" }}>
        {virtualizer.getVirtualItems().map((virtualRow) => {
          const alert = items[virtualRow.index];
          if (!alert) return null;
          return (
            <div
              key={alert.id}
              style={{
                position: "absolute",
                top: 0,
                left: 0,
                right: 0,
                height: virtualRow.size,
                transform: `translateY(${virtualRow.start}px)`,
              }}
            >
              <AlertCard alert={alert} />
            </div>
          );
        })}
      </div>
      {isFetching ? (
        <div className="fixed bottom-4 right-4">
          <Loader size="sm" />
        </div>
      ) : null}
    </div>
  );
}
