import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import { ThreatScoreBadge } from "@/components/charts/ThreatScoreBadge";
import { fetchMitreCoverage, fetchMitreTechniques, qk } from "@/services/api";

const TACTICS = [
  "reconnaissance",
  "resource-development",
  "initial-access",
  "execution",
  "persistence",
  "privilege-escalation",
  "defense-evasion",
  "credential-access",
  "discovery",
  "lateral-movement",
  "collection",
  "command-and-control",
  "exfiltration",
  "impact",
] as const;

export function MITREHeatmap() {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [tacticFilter, setTacticFilter] = useState<string>("all");

  const { data: coverage } = useQuery({
    queryKey: qk.mitreCoverage(),
    queryFn: fetchMitreCoverage,
    refetchInterval: 30_000,
  });
  const { data: techniques } = useQuery({
    queryKey: qk.mitreTechniques(),
    queryFn: fetchMitreTechniques,
    refetchInterval: 30_000,
  });

  const cellSize = 32;
  const gap = 2;
  const tacticWidth = 200;
  const visibleTactics = useMemo(
    () => (tacticFilter === "all" ? [...TACTICS] : TACTICS.filter((t) => t === tacticFilter)),
    [tacticFilter],
  );
  const width = (cellSize + gap) * 14 + gap;
  const totalWidth = tacticWidth + width;
  const totalHeight = (cellSize + gap) * visibleTactics.length + gap + 30;

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    ctx.clearRect(0, 0, totalWidth, totalHeight);
    ctx.font = "11px system-ui";
    ctx.fillStyle = "hsl(215, 20%, 65%)";
    ctx.textAlign = "right";

    visibleTactics.forEach((tactic, ti) => {
      const y = 20 + gap + ti * (cellSize + gap) + cellSize / 2 + 4;
      ctx.fillText(tactic.toUpperCase().replace(/-/g, " "), tacticWidth - 8, y);

      for (let col = 0; col < 14; col++) {
        const x = tacticWidth + gap + col * (cellSize + gap);
        const cellY = 20 + gap + ti * (cellSize + gap);
        ctx.fillStyle = "hsl(224, 25%, 18%)";
        ctx.fillRect(x, cellY, cellSize, cellSize);
      }
    });

    (techniques ?? []).forEach((tech, i) => {
      const tacticIdx = visibleTactics.indexOf(tech.tactic as (typeof TACTICS)[number]);
      if (tacticIdx === -1) return;
      const techIdx = i % 14;
      const x = tacticWidth + gap + techIdx * (cellSize + gap);
      const y = 20 + gap + tacticIdx * (cellSize + gap);
      const cov = coverage?.cells.find((c) => c.technique_id === tech.id)?.coverage ?? 0;
      const color =
        cov >= 0.8
          ? "hsl(142, 76%, 36%)"
          : cov >= 0.4
            ? "hsl(38, 92%, 50%)"
            : cov > 0
              ? "hsl(15, 84%, 55%)"
              : "hsl(224, 25%, 18%)";
      ctx.fillStyle = color;
      ctx.fillRect(x, y, cellSize, cellSize);
      ctx.fillStyle = cov > 0.4 ? "#ffffff" : "hsl(210, 40%, 92%)";
      ctx.font = "9px monospace";
      ctx.textAlign = "center";
      ctx.fillText(tech.id, x + cellSize / 2, y + cellSize / 2 + 3);
    });

    ctx.fillStyle = "hsl(215, 20%, 55%)";
    ctx.font = "9px monospace";
    ctx.textAlign = "center";
    for (let i = 0; i < 14; i++) {
      ctx.fillText(`${i + 1}`, tacticWidth + gap + i * (cellSize + gap) + cellSize / 2, 14);
    }
  }, [coverage, techniques, visibleTactics, totalWidth, totalHeight]);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between flex-wrap gap-2">
        <label className="text-sm text-[hsl(var(--fg-muted))] flex items-center gap-2">
          <span>Tactic Filter:</span>
          <select
            aria-label="Filter by MITRE tactic"
            value={tacticFilter}
            onChange={(e) => setTacticFilter(e.target.value)}
            className="px-2 py-1 rounded bg-[hsl(var(--bg-tertiary))] border border-[hsl(var(--border))] text-sm text-[hsl(var(--fg-primary))]"
          >
            <option value="all">All 14 Tactics</option>
            {TACTICS.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
        </label>
      </div>
      <div className="overflow-auto">
        <canvas
          ref={canvasRef}
          width={totalWidth}
          height={totalHeight}
          className="block"
          aria-label="MITRE ATT&CK 14x14 Detection Coverage Heatmap"
        />
      </div>
      <div className="mt-4 flex flex-wrap gap-2">
        <ThreatScoreBadge score={100} showLabel label="Covered (Rule+ML)" />
        <ThreatScoreBadge score={60} showLabel label="Partial (One detects)" />
        <ThreatScoreBadge score={10} showLabel label="Blind" />
      </div>
    </div>
  );
}
