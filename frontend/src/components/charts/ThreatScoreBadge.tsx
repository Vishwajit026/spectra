import { cn } from "@/utils/cn";
import { threatColor } from "@/utils/format";

export interface ThreatScoreBadgeProps {
  score: number;
  showLabel?: boolean;
  label?: string;
  size?: "sm" | "md" | "lg";
}

export function ThreatScoreBadge({
  score,
  showLabel = true,
  label: customLabel,
  size = "md",
}: ThreatScoreBadgeProps) {
  const color = threatColor(score);
  const sizes: Record<NonNullable<ThreatScoreBadgeProps["size"]>, string> = {
    sm: "text-xs px-1.5 py-0.5",
    md: "text-sm px-2 py-0.5",
    lg: "text-base px-3 py-1",
  };
  const label =
    customLabel ??
    (score >= 90
      ? "Critical"
      : score >= 70
        ? "High"
        : score >= 40
          ? "Medium"
          : score >= 20
            ? "Low"
            : "Info");
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 font-mono font-semibold rounded",
        sizes[size],
        `bg-[hsl(var(--${color}))]/10 text-[hsl(var(--${color}))]`,
      )}
    >
      {score.toFixed(0)}
      {showLabel ? (
        <span className="font-normal text-[hsl(var(--fg-secondary))]">{label}</span>
      ) : null}
    </span>
  );
}
