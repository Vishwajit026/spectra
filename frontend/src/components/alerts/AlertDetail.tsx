import { AlertTriangle, Fingerprint, MapPin, Server, Shield } from "lucide-react";
import { Badge } from "@/components/common/Badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/common/Tabs";
import { useEnrichment } from "@/hooks/useEnrichment";
import type { Alert } from "@/types/api";

export function AlertDetail({ alert }: { alert: Alert }) {
  const { enrichment: enrich } = useEnrichment(alert.id, alert);

  return (
    <Tabs defaultValue="overview" className="w-full">
      <TabsList>
        <TabsTrigger value="overview">Overview</TabsTrigger>
        {enrich?.geoip ? (
          <TabsTrigger value="geoip">
            <MapPin size={14} className="mr-1" />
            GeoIP
          </TabsTrigger>
        ) : null}
        {enrich?.asn ? (
          <TabsTrigger value="asn">
            <Server size={14} className="mr-1" />
            ASN
          </TabsTrigger>
        ) : null}
        {enrich?.ja3 ? (
          <TabsTrigger value="ja3">
            <Fingerprint size={14} className="mr-1" />
            JA3
          </TabsTrigger>
        ) : null}
        {enrich?.threat_intel ? (
          <TabsTrigger value="intel">
            <AlertTriangle size={14} className="mr-1" />
            Threat Intel
          </TabsTrigger>
        ) : null}
        <TabsTrigger value="mitre">
          <Shield size={14} className="mr-1" />
          MITRE
        </TabsTrigger>
      </TabsList>

      <TabsContent value="overview">
        <div className="grid gap-2 text-sm rounded-lg border border-[hsl(var(--border))] p-4">
          <div className="flex justify-between">
            <span className="text-[hsl(var(--fg-muted))]">Source → Destination</span>
            <span className="font-mono">
              {alert.src_ip}:{alert.src_port ?? "—"} → {alert.dst_ip}:{alert.dst_port ?? "—"}
            </span>
          </div>
          <div className="flex justify-between">
            <span className="text-[hsl(var(--fg-muted))]">Rule</span>
            <span>{alert.rule_name ?? alert.rule_id ?? "—"}</span>
          </div>
          <div className="flex justify-between">
            <span className="text-[hsl(var(--fg-muted))]">Threat Score</span>
            <span className="font-semibold">{alert.threat_score}</span>
          </div>
        </div>
      </TabsContent>

      {enrich?.geoip ? (
        <TabsContent value="geoip">
          <div className="grid gap-4 sm:grid-cols-2 rounded-lg border border-[hsl(var(--border))] p-4 text-sm">
            <div>
              <div className="text-xs text-[hsl(var(--fg-muted))]">Source GeoIP</div>
              <div className="font-medium">
                {enrich.geoip.src.country} · {enrich.geoip.src.city}
              </div>
              <div className="text-xs font-mono text-[hsl(var(--fg-muted))]">
                {enrich.geoip.src.lat}, {enrich.geoip.src.lon}
              </div>
            </div>
            <div>
              <div className="text-xs text-[hsl(var(--fg-muted))]">Destination GeoIP</div>
              <div className="font-medium">
                {enrich.geoip.dst.country} · {enrich.geoip.dst.city}
              </div>
              <div className="text-xs font-mono text-[hsl(var(--fg-muted))]">
                {enrich.geoip.dst.lat}, {enrich.geoip.dst.lon}
              </div>
            </div>
          </div>
        </TabsContent>
      ) : null}

      {enrich?.asn ? (
        <TabsContent value="asn">
          <div className="grid gap-4 sm:grid-cols-2 rounded-lg border border-[hsl(var(--border))] p-4 text-sm">
            <div>
              <div className="text-xs text-[hsl(var(--fg-muted))]">Source ASN</div>
              <div className="font-medium">
                AS{enrich.asn.src.asn} · {enrich.asn.src.org}
              </div>
            </div>
            <div>
              <div className="text-xs text-[hsl(var(--fg-muted))]">Destination ASN</div>
              <div className="font-medium">
                AS{enrich.asn.dst.asn} · {enrich.asn.dst.org}
              </div>
            </div>
          </div>
        </TabsContent>
      ) : null}

      {enrich?.ja3 ? (
        <TabsContent value="ja3">
          <div className="rounded-lg border border-[hsl(var(--border))] p-4 text-sm space-y-2">
            <div className="flex justify-between">
              <span className="text-[hsl(var(--fg-muted))]">JA3</span>
              <span className="font-mono">{enrich.ja3.ja3 ?? "—"}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-[hsl(var(--fg-muted))]">Malware Family</span>
              <Badge variant={enrich.ja3.malicious ? "critical" : "default"}>
                {enrich.ja3.malware_family ?? "Unknown"}
              </Badge>
            </div>
          </div>
        </TabsContent>
      ) : null}

      {enrich?.threat_intel ? (
        <TabsContent value="intel">
          <div className="rounded-lg border border-[hsl(var(--border))] p-4 text-sm space-y-2">
            {Object.entries(enrich.threat_intel).length === 0 ? (
              <span className="text-[hsl(var(--fg-muted))]">No threat intel hits.</span>
            ) : (
              Object.entries(enrich.threat_intel).map(([feed, data]) => (
                <div key={feed} className="flex justify-between gap-4">
                  <span className="font-medium">{feed}</span>
                  <span className="font-mono text-xs truncate">{JSON.stringify(data)}</span>
                </div>
              ))
            )}
          </div>
        </TabsContent>
      ) : null}

      <TabsContent value="mitre">
        <div className="rounded-lg border border-[hsl(var(--border))] p-4 space-y-3">
          <div>
            <div className="text-xs text-[hsl(var(--fg-muted))] mb-1">Detected Techniques</div>
            <div className="flex flex-wrap gap-1">
              {alert.mitre_technique_ids.map((t) => (
                <Badge key={t} variant="default">
                  {t}
                </Badge>
              ))}
            </div>
          </div>
          {enrich?.mitre_inferred && enrich.mitre_inferred.length > 0 ? (
            <div>
              <div className="text-xs text-[hsl(var(--fg-muted))] mb-1">Inferred Techniques</div>
              <div className="flex flex-wrap gap-1">
                {enrich.mitre_inferred.map((t) => (
                  <Badge key={t} variant="medium">
                    {t}
                  </Badge>
                ))}
              </div>
            </div>
          ) : null}
        </div>
      </TabsContent>
    </Tabs>
  );
}
