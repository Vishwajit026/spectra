import { useQuery } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import { Filter, Search } from "lucide-react";
import { useRef } from "react";
import { Button } from "@/components/common/Button";
import { Card, CardContent, CardHeader } from "@/components/common/Card";
import { Loader } from "@/components/common/Loader";
import { HostProfile } from "@/components/host/HostProfile";
import { fetchAssets, qk } from "@/services/api";
import { useAppStore } from "@/stores/useAppStore";
import { AssetRow } from "./AssetRow";

export function HostsPage() {
  const { selectedHostIp, setSelectedHostIp } = useAppStore();
  const parentRef = useRef<HTMLDivElement>(null);
  const { data, isLoading } = useQuery({
    queryKey: qk.assets({ limit: 500 }),
    queryFn: ({ queryKey }) => fetchAssets((queryKey[1] ?? {}) as Record<string, unknown>),
  });

  const items = data?.items ?? [];
  const virtualizer = useVirtualizer({
    count: items.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => 56,
    overscan: 10,
  });

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between flex-wrap gap-2">
        <h1 className="text-2xl font-semibold">Hosts &amp; Assets</h1>
        <div className="flex gap-2">
          <Button variant="ghost" size="sm">
            <Search size={16} className="mr-1" />
            Search
          </Button>
          <Button variant="ghost" size="sm">
            <Filter size={16} className="mr-1" />
            Filters
          </Button>
        </div>
      </div>
      <Card>
        <CardHeader className="border-b">
          <div className="grid grid-cols-12 gap-4 px-4 py-2 text-sm font-medium text-[hsl(var(--fg-muted))]">
            <span className="col-span-3">IP Address</span>
            <span className="col-span-2">Type</span>
            <span className="col-span-2">Threat Score</span>
            <span className="col-span-3">Last Seen</span>
            <span className="col-span-2 text-right">Inspect</span>
          </div>
        </CardHeader>
        <CardContent className="p-0">
          {isLoading ? (
            <div className="flex h-64 items-center justify-center">
              <Loader />
            </div>
          ) : items.length ? (
            <div
              ref={parentRef}
              className="max-h-[calc(100vh-16rem)] overflow-y-auto scrollbar-thin"
            >
              <div style={{ height: virtualizer.getTotalSize(), position: "relative" }}>
                {virtualizer.getVirtualItems().map((row) => {
                  const asset = items[row.index];
                  if (!asset) return null;
                  return (
                    <div
                      key={asset.ip}
                      className="border-b border-[hsl(var(--border))]"
                      style={{
                        position: "absolute",
                        top: 0,
                        left: 0,
                        right: 0,
                        height: row.size,
                        transform: `translateY(${row.start}px)`,
                      }}
                    >
                      <AssetRow asset={asset} />
                    </div>
                  );
                })}
              </div>
            </div>
          ) : (
            <p className="text-sm text-[hsl(var(--fg-muted))] text-center py-10">
              No hosts discovered yet.
            </p>
          )}
        </CardContent>
      </Card>
      {selectedHostIp ? (
        <HostProfile ip={selectedHostIp} onClose={() => setSelectedHostIp(null)} />
      ) : null}
    </div>
  );
}
