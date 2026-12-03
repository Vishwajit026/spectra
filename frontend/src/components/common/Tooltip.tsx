import type { ReactNode } from "react";
import { cn } from "@/utils/cn";

export interface TooltipProps {
  children: ReactNode;
  content: string;
  position?: "top" | "bottom" | "left" | "right";
  className?: string;
}

export function Tooltip({
  children,
  content,
  position = "top",
  className,
}: TooltipProps) {
  return (
    <div className={cn("group relative inline-block", className)} aria-label={content}>
      {children}
      <div
        role="tooltip"
        className={cn(
          "absolute z-50 px-2 py-1 text-xs text-white bg-[hsl(var(--fg-primary))] rounded shadow-lg opacity-0 group-hover:opacity-100 pointer-events-none transition-opacity whitespace-nowrap",
          position === "top" && "bottom-full left-1/2 -translate-x-1/2 mb-1",
          position === "bottom" && "top-full left-1/2 -translate-x-1/2 mt-1",
          position === "left" && "right-full top-1/2 -translate-y-1/2 mr-1",
          position === "right" && "left-full top-1/2 -translate-y-1/2 ml-1",
        )}
      >
        {content}
      </div>
    </div>
  );
}
