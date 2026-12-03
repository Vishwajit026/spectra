import { AlertTriangle, Brain, ChevronRight, GitBranch, Network, Shield } from "lucide-react";
import { ThreatScoreBadge } from "@/components/charts/ThreatScoreBadge";
import { Badge } from "@/components/common/Badge";
import type { Alert } from "@/types/api";
import { cn } from "@/utils/cn";
import { formatRelative } from "@/utils/format";

const sourceIcons = {
  suricata: Shield,
  supervised: Brain,
  unsupervised: AlertTriangle,
  graph: GitBranch,
  fusion: Network,
} as const;

export interface AlertCardProps {
  alert: Alert;
  onClick?: () => void;
}

export function AlertCard({ alert, onClick }: AlertCardProps) {
  const Icon = sourceIcons[alert.source] ?? Shield;
  return (
    <article
      className={cn(
        "border-b border-[hsl(var(--border))] p-4 hover:bg-[hsl(var(--bg-tertiary))] transition-colors",
        onClick && "cursor-pointer",
      )}
      onClick={onClick}
    >
      <div className="flex items-start gap-4">
        <div className="flex-shrink-0 w-10 h-10 rounded-lg bg-[hsl(var(--bg-tertiary))] flex items-center justify-center">
          <Icon size={18} className="text-[hsl(var(--fg-muted))]" />
        </div>
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="font-mono text-sm text-[hsl(var(--fg-muted))]">
              {formatRelative(alert.ts)}
            </span>
            <Badge variant={alert.severity}>{alert.severity.toUpperCase()}</Badge>
            <ThreatScoreBadge score={alert.threat_score} size="sm" />
            <Badge variant="default">{alert.source}</Badge>
          </div>
          <div className="mt-2 flex items-center gap-4 text-sm text-[hsl(var(--fg-secondary))] flex-wrap">
            <span className="font-mono">
              {alert.src_ip}:{alert.src_port ?? "*"}
            </span>
            <span className="text-[hsl(var(--fg-muted))]">→</span>
            <span className="font-mono">
              {alert.dst_ip}:{alert.dst_port ?? "*"}
            </span>
            <span className="text-[hsl(var(--border))]">|</span>
            <span className="font-mono uppercase">{alert.proto}</span>
          </div>
          {alert.rule_name ? (
            <div className="mt-1 text-sm text-[hsl(var(--fg-secondary))] truncate">
              {alert.rule_name}
            </div>
          ) : null}
          {alert.mitre_technique_ids.length > 0 ? (
            <div className="mt-2 flex flex-wrap gap-1">
              {alert.mitre_technique_ids.slice(0, 3).map((t) => (
                <Badge key={t} variant="default" className="text-xs">
                  {t}
                </Badge>
              ))}
              {alert.mitre_technique_ids.length > 3 ? (
                <Badge variant="default" className="text-xs">
                  +{alert.mitre_technique_ids.length - 3} more
                </Badge>
              ) : null}
            </div>
          ) : null}
        </div>
        <div className="flex-shrink-0 text-[hsl(var(--fg-muted))]">
          <ChevronRight size={18} />
        </div>
      </div>
    </article>
  );
}
