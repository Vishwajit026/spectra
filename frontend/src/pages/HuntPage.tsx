import { useState } from "react";
import { Card, CardContent, CardHeader } from "@/components/common/Card";
import { HuntBuilder } from "@/components/hunt/HuntBuilder";

interface SavedHunt {
  name: string;
  sql: string;
  kql: string;
}

export function HuntPage() {
  const [savedHunts, setSavedHunts] = useState<SavedHunt[]>([]);

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold">Threat Hunt Builder</h1>
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="lg:col-span-2">
          <HuntBuilder onSaveHunt={(hunt) => setSavedHunts((prev) => [hunt, ...prev])} />
        </div>
        <Card className="h-fit">
          <CardHeader>
            <h3 className="font-semibold">Saved Hunts</h3>
          </CardHeader>
          <CardContent>
            {savedHunts.length === 0 ? (
              <div className="text-sm text-[hsl(var(--fg-muted))]">No saved hunts yet</div>
            ) : (
              <ul className="space-y-2 text-sm">
                {savedHunts.map((h, i) => (
                  <li
                    key={`${h.name}-${i}`}
                    className="p-2 rounded bg-[hsl(var(--bg-tertiary))] border border-[hsl(var(--border))]"
                  >
                    <p className="font-medium">{h.name}</p>
                    <p className="text-xs font-mono text-[hsl(var(--fg-muted))] truncate">
                      {h.sql}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
