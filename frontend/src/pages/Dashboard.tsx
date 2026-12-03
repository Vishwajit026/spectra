import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Brain, Network, Shield } from "lucide-react";
import { Link } from "react-router-dom";
import { Card, CardContent, CardHeader } from "@/components/common/Card";
import { LivePulse } from "@/components/livepulse/LivePulse";
import {
  fetchAlerts,
  fetchAssets,
  fetchMitreCoverage,
  fetchModels,
  qk,
} from "@/services/api";
import { cn } from "@/utils/cn";

export function Dashboard() {
  const { data: alertsData } = useQuery({
    queryKey: qk.alerts({ limit: 5, sort: "-ts" }),
    queryFn: ({ queryKey }) => fetchAlerts((queryKey[1] ?? {}) as Record<string, unknown>),
    refetchInterval: 30_000,
  });

  const { data: assetsData } = useQuery({
    queryKey: qk.assets({ limit: 1 }),
    queryFn: ({ queryKey }) => fetchAssets((queryKey[1] ?? {}) as Record<string, unknown>),
    refetchInterval: 30_000,
  });

  const { data: mitreData } = useQuery({
    queryKey: qk.mitreCoverage(),
    queryFn: fetchMitreCoverage,
    refetchInterval: 30_000,
  });

  const { data: modelsData } = useQuery({
    queryKey: qk.models(),
    queryFn: fetchModels,
    refetchInterval: 30_000,
  });

  const coveredCount = mitreData?.cells.filter((c) => c.coverage > 0).length ?? 0;
  const totalCells = mitreData?.cells.length ?? 0;
  const coveragePct = totalCells > 0 ? Math.round((coveredCount / totalCells) * 100) : 0;

  const avgF1 =
    modelsData && modelsData.length > 0
      ? Math.round(
          (modelsData.reduce((acc, m) => acc + (m.f1 ?? 0), 0) / modelsData.length) * 100,
        )
      : 0;

  const statCards = [
    {
      label: "Active Alerts",
      value: String(alertsData?.total ?? 0),
      icon: AlertTriangle,
      color: "threat-critical",
    },
    {
      label: "Monitored Hosts",
      value: String(assetsData?.total ?? 0),
      icon: Network,
      color: "threat-info",
    },
    {
      label: "MITRE Coverage",
      value: `${coveragePct}%`,
      icon: Shield,
      color: "threat-low",
    },
    {
      label: "Model Health",
      value: `${avgF1}%`,
      icon: Brain,
      color: "threat-medium",
    },
  ] as const;

  return (
    <div className="space-y-6">
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {statCards.map((stat) => {
          const Icon = stat.icon;
          return (
            <Card key={stat.label}>
              <CardContent className="p-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-[hsl(var(--fg-muted))]">{stat.label}</p>
                    <p className="text-3xl font-bold mt-1">{stat.value}</p>
                  </div>
                  <div
                    className={cn(
                      "w-12 h-12 rounded-xl flex items-center justify-center",
                      `bg-[hsl(var(--${stat.color}))]/10`,
                    )}
                  >
                    <Icon size={24} className={cn(`text-[hsl(var(--${stat.color}))]`)} />
                  </div>
                </div>
              </CardContent>
            </Card>
          );
        })}
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <h3 className="font-semibold">Live Pulse</h3>
          </CardHeader>
          <CardContent>
            <LivePulse initialNodes={[]} initialLinks={[]} width={800} height={400} />
            <p className="text-sm text-[hsl(var(--fg-muted))] mt-2 text-center">
              Connect sensors to see live network graph
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex items-center justify-between">
            <h3 className="font-semibold">Recent Alerts</h3>
            <Link to="/timeline" className="text-sm text-[hsl(var(--ring))] hover:underline">
              View all
            </Link>
          </CardHeader>
          <CardContent>
            {alertsData?.items.length ? (
              <div className="space-y-3 max-h-96 overflow-y-auto scrollbar-thin">
                {alertsData.items.map((alert) => (
                  <div
                    key={alert.id}
                    className="flex items-center gap-3 p-3 rounded-lg hover:bg-[hsl(var(--bg-tertiary))] cursor-pointer"
                  >
                    <div className="w-8 h-8 rounded-lg bg-[hsl(var(--bg-tertiary))] flex items-center justify-center">
                      <AlertTriangle size={14} className="text-[hsl(var(--fg-muted))]" />
                    </div>
                    <div className="flex-1 min-w-0">
                      <p className="text-sm font-mono truncate">
                        {alert.src_ip} → {alert.dst_ip}
                      </p>
                      <p className="text-xs text-[hsl(var(--fg-muted))]">
                        {alert.rule_name ?? alert.source}
                      </p>
                    </div>
                    <span
                      className={cn(
                        "text-xs font-medium px-2 py-0.5 rounded",
                        `bg-[hsl(var(--threat-${alert.severity}))]/10 text-[hsl(var(--threat-${alert.severity}))]`,
                      )}
                    >
                      {alert.severity}
                    </span>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-[hsl(var(--fg-muted))] text-center py-8">
                No alerts yet. Ingest some traffic.
              </p>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
