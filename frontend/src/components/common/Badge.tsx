import { type HTMLAttributes, forwardRef } from "react";
import { cn } from "@/utils/cn";

export type BadgeVariant =
  | "default"
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info"
  | "success";

export interface BadgeProps extends HTMLAttributes<HTMLSpanElement> {
  variant?: BadgeVariant;
}

export const Badge = forwardRef<HTMLSpanElement, BadgeProps>(
  ({ className, variant = "default", children, ...props }, ref) => {
    const variants: Record<BadgeVariant, string> = {
      default: "bg-[hsl(var(--bg-tertiary))] text-[hsl(var(--fg-secondary))]",
      critical: "bg-[hsl(var(--threat-critical))]/10 text-[hsl(var(--threat-critical))]",
      high: "bg-[hsl(var(--threat-high))]/10 text-[hsl(var(--threat-high))]",
      medium: "bg-[hsl(var(--threat-medium))]/10 text-[hsl(var(--threat-medium))]",
      low: "bg-[hsl(var(--threat-low))]/10 text-[hsl(var(--threat-low))]",
      info: "bg-[hsl(var(--threat-info))]/10 text-[hsl(var(--threat-info))]",
      success: "bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-400",
    };
    return (
      <span
        ref={ref}
        className={cn(
          "inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium",
          variants[variant],
          className,
        )}
        {...props}
      >
        {children}
      </span>
    );
  },
);
Badge.displayName = "Badge";
