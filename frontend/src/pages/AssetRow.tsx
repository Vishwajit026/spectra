import { AlertTriangle, MousePointerClick, Network, Server } from "lucide-react";
import { ThreatScoreBadge } from "@/components/charts/ThreatScoreBadge";
import { Badge } from "@/components/common/Badge";
import { useAppStore } from "@/stores/useAppStore";
import type { Asset } from "@/types/api";
import { formatRelative } from "@/utils/format";

export interface AssetRowProps {
  asset: Asset;
}

export function AssetRow({ asset }: AssetRowProps) {
  const { setSelectedHostIp } = useAppStore();
  return (
    <button
      type="button"
      onClick={() => setSelectedHostIp(asset.ip)}
      className="w-full text-left p-4 hover:bg-[hsl(var(--bg-tertiary))] transition-colors flex items-center gap-4"
    >
      <div className="w-10 h-10 rounded-lg bg-[hsl(var(--bg-tertiary))] flex items-center justify-center shrink-0">
        {asset.is_malicious ? (
          <AlertTriangle size={18} className="text-[hsl(var(--threat-critical))]" />
        ) : asset.asset_type === "server" ? (
          <Server size={18} />
        ) : (
          <Network size={18} />
        )}
      </div>
      <div className="grid grid-cols-12 gap-4 flex-1 min-w-0 items-center">
        <div className="col-span-3">
          <p className="font-mono text-sm truncate">{asset.ip}</p>
          <p className="text-xs text-[hsl(var(--fg-muted))] truncate">
            {asset.hostname ?? "Unknown"}
          </p>
        </div>
        <div className="col-span-2">
          <Badge variant="default" className="text-xs">
            {asset.asset_type ?? "unknown"}
          </Badge>
        </div>
        <div className="col-span-2">
          <ThreatScoreBadge score={asset.threat_score} showLabel={false} size="sm" />
        </div>
        <div className="col-span-3 text-sm text-[hsl(var(--fg-muted))]">
          {formatRelative(asset.last_seen)}
        </div>
        <div className="col-span-2 text-right">
          <MousePointerClick size={16} className="text-[hsl(var(--fg-muted))] ml-auto" />
        </div>
      </div>
    </button>
  );
}
