import { type EventSourceStatus } from "@/hooks/useEventSource";
import { useRealtimeStore } from "@/stores/useRealtimeStore";
import { cn } from "@/utils/cn";

const COLORS: Record<EventSourceStatus, string> = {
  open: "bg-[hsl(var(--threat-low))]",
  connecting: "bg-[hsl(var(--threat-medium))] animate-pulse",
  closed: "bg-[hsl(var(--fg-muted))]",
  error: "bg-[hsl(var(--threat-critical))] animate-pulse",
};

const LABELS: Record<EventSourceStatus, string> = {
  open: "Connected",
  connecting: "Reconnecting…",
  closed: "Disconnected",
  error: "Connection Error",
};

export function ConnectionIndicator() {
  const status = useRealtimeStore((s) => s.connectionStatus);
  return (
    <div
      role="status"
      aria-label={`Realtime stream: ${LABELS[status]}`}
      className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[hsl(var(--bg-tertiary))] border border-[hsl(var(--border))]"
    >
      <span className={cn("w-2 h-2 rounded-full", COLORS[status])} />
      <span className="text-xs text-[hsl(var(--fg-secondary))]">{LABELS[status]}</span>
    </div>
  );
}
