import { Card, CardContent, CardHeader } from "@/components/common/Card";
import { MITREHeatmap } from "@/components/mitre/MITREHeatmap";

export function MitrePage() {
  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold">MITRE ATT&amp;CK Coverage</h1>
      <Card>
        <CardHeader>
          <h3 className="font-semibold">Detection Coverage Matrix</h3>
        </CardHeader>
        <CardContent>
          <MITREHeatmap />
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <h3 className="font-semibold">Technique Details</h3>
        </CardHeader>
        <CardContent>
          <div className="text-[hsl(var(--fg-muted))] text-sm">
            Click a cell in the heatmap to inspect technique detection coverage.
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
