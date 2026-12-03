export const formatDate = (
  date: string | Date,
  opts?: Intl.DateTimeFormatOptions,
): string =>
  new Date(date).toLocaleString(undefined, {
    dateStyle: "short",
    timeStyle: "medium",
    ...opts,
  });

export const formatRelative = (date: string | Date): string => {
  const ms = Date.now() - new Date(date).getTime();
  if (ms < 60_000) return "just now";
  if (ms < 3_600_000) return `${Math.floor(ms / 60_000)}m ago`;
  if (ms < 86_400_000) return `${Math.floor(ms / 3_600_000)}h ago`;
  return `${Math.floor(ms / 86_400_000)}d ago`;
};

export const formatBytes = (bytes: number, decimals = 1): string => {
  if (bytes === 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB", "TB"] as const;
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(k)), sizes.length - 1);
  const unit = sizes[i] ?? "B";
  return `${parseFloat((bytes / k ** i).toFixed(decimals))} ${unit}`;
};

export const formatDuration = (ms: number): string => {
  if (ms < 1000) return `${ms.toFixed(0)}ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)}s`;
  if (ms < 3_600_000) return `${(ms / 60_000).toFixed(1)}m`;
  return `${(ms / 3_600_000).toFixed(1)}h`;
};

export type ThreatColorToken =
  | "threat-critical"
  | "threat-high"
  | "threat-medium"
  | "threat-low"
  | "threat-info";

export const threatColor = (score: number): ThreatColorToken =>
  score >= 90
    ? "threat-critical"
    : score >= 70
      ? "threat-high"
      : score >= 40
        ? "threat-medium"
        : score >= 20
          ? "threat-low"
          : "threat-info";

export const severityBadge = (severity: string): string => {
  const map: Record<string, string> = {
    critical: "bg-[hsl(var(--threat-critical))] text-white",
    high: "bg-[hsl(var(--threat-high))] text-white",
    medium: "bg-[hsl(var(--threat-medium))] text-white",
    low: "bg-[hsl(var(--threat-low))] text-white",
    info: "bg-[hsl(var(--threat-info))] text-white",
  };
  return map[severity] ?? "bg-[hsl(var(--threat-info))] text-white";
};
