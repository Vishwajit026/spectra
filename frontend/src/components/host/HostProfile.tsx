import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Clock, Database, type LucideIcon, Network, Server, Shield, X, Zap } from "lucide-react";
import { ThreatScoreBadge } from "@/components/charts/ThreatScoreBadge";
import { Badge } from "@/components/common/Badge";
import { fetchAsset, qk } from "@/services/api";
import { useRealtimeStore } from "@/stores/useRealtimeStore";
import { cn } from "@/utils/cn";
import { formatBytes, formatDate } from "@/utils/format";

export interface HostProfileProps {
  ip: string;
  onClose: () => void;
}

export function HostProfile({ ip, onClose }: HostProfileProps) {
  const { data: fetchedAsset, isLoading } = useQuery({
    queryKey: qk.asset(ip),
    queryFn: () => fetchAsset(ip),
    enabled: Boolean(ip),
  });
  const livePatch = useRealtimeStore((s) => s.assetUpdates.get(ip));
  const asset = fetchedAsset ? { ...fetchedAsset, ...livePatch } : undefined;

  if (isLoading || !asset) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-labelledby="host-profile-title"
    >
      <div className="absolute inset-0 bg-black/50" onClick={onClose} />
      <div className="relative w-full max-w-2xl lg:max-w-4xl h-full bg-[hsl(var(--bg-primary))] border-l border-[hsl(var(--border))] flex flex-col overflow-hidden">
        <div className="flex items-center justify-between p-4 border-b border-[hsl(var(--border))] sticky top-0 bg-[hsl(var(--bg-primary))] z-10">
          <div className="flex items-center gap-3">
            <div
              className={cn(
                "w-10 h-10 rounded-lg flex items-center justify-center",
                asset.is_malicious
                  ? "bg-[hsl(var(--threat-critical))]/10"
                  : "bg-[hsl(var(--bg-tertiary))]",
              )}
            >
              {asset.is_malicious ? (
                <AlertTriangle size={20} className="text-[hsl(var(--threat-critical))]" />
              ) : (
                <Server size={20} className="text-[hsl(var(--fg-muted))]" />
              )}
            </div>
            <div>
              <h2 id="host-profile-title" className="font-semibold text-lg">
                {asset.ip}
              </h2>
              <p className="text-sm text-[hsl(var(--fg-muted))]">
                {asset.hostname ?? "No hostname"}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <ThreatScoreBadge score={asset.threat_score} />
            <button
              type="button"
              onClick={onClose}
              className="p-1 rounded hover:bg-[hsl(var(--bg-tertiary))]"
              aria-label="Close"
            >
              <X size={20} />
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-6 scrollbar-thin">
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <StatCard label="First Seen" value={formatDate(asset.first_seen)} icon={Clock} />
            <StatCard label="Last Seen" value={formatDate(asset.last_seen)} icon={Clock} />
            <StatCard label="Type" value={asset.asset_type ?? "Unknown"} icon={Server} />
            <StatCard label="Criticality" value={`${asset.criticality}/5`} icon={Shield} />
          </div>

          {asset.is_malicious || asset.intel_sources.length > 0 ? (
            <section>
              <h3 className="font-medium mb-3">Threat Intelligence</h3>
              <div className="rounded-lg border border-[hsl(var(--border))] p-4 space-y-2">
                <div className="flex items-center justify-between">
                  <span>Malicious</span>
                  <Badge variant={asset.is_malicious ? "critical" : "success"}>
                    {asset.is_malicious ? "Yes" : "No"}
                  </Badge>
                </div>
                <div>
                  <span className="text-sm text-[hsl(var(--fg-muted))]">Sources</span>
                  <div className="flex flex-wrap gap-1 mt-1">
                    {asset.intel_sources.map((s) => (
                      <Badge key={s} variant="default" className="text-xs">
                        {s}
                      </Badge>
                    ))}
                  </div>
                </div>
              </div>
            </section>
          ) : null}

          <section>
            <h3 className="font-medium mb-3">Behavioral Baselines</h3>
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <StatCard
                label="Avg Daily Connections"
                value={asset.avg_daily_connections.toFixed(0)}
                icon={Network}
              />
              <StatCard
                label="Avg Daily Traffic"
                value={formatBytes(asset.avg_daily_bytes)}
                icon={Database}
              />
              <StatCard
                label="Common Ports"
                value={asset.common_ports.slice(0, 5).join(", ") || "—"}
                icon={Zap}
              />
              <StatCard
                label="Protocols"
                value={asset.common_protocols.join(", ") || "—"}
                icon={Network}
              />
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}

interface StatCardProps {
  label: string;
  value: string;
  icon: LucideIcon;
}

function StatCard({ label, value, icon: Icon }: StatCardProps) {
  return (
    <div className="rounded-lg border border-[hsl(var(--border))] p-4">
      <div className="flex items-center gap-2 text-sm text-[hsl(var(--fg-muted))] mb-1">
        <Icon size={14} />
        {label}
      </div>
      <p className="font-mono text-lg truncate">{value}</p>
    </div>
  );
}
