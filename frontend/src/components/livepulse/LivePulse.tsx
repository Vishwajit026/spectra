import { Circle, Line } from "@visx/shape";
import {
  type Simulation,
  type SimulationLinkDatum,
  type SimulationNodeDatum,
  forceCenter,
  forceCollide,
  forceLink,
  forceManyBody,
  forceSimulation,
  forceX,
  forceY,
} from "d3-force";
import { scaleOrdinal } from "d3-scale";
import { useEffect, useMemo, useRef, useState } from "react";
import { useRealtimeStore } from "@/stores/useRealtimeStore";
import { cn } from "@/utils/cn";
import { threatColor } from "@/utils/format";

export interface PulseNode extends SimulationNodeDatum {
  id: string;
  ip: string;
  score: number;
  alertCount: number;
  type: "internal" | "external";
}

export interface PulseLink extends SimulationLinkDatum<PulseNode> {
  source: string | PulseNode;
  target: string | PulseNode;
  count: number;
  maxScore: number;
}

export interface LivePulseProps {
  initialNodes?: PulseNode[];
  initialLinks?: PulseLink[];
  width: number;
  height: number;
}

export function LivePulse({
  initialNodes = [],
  initialLinks = [],
  width,
  height,
}: LivePulseProps) {
  const svgRef = useRef<SVGSVGElement>(null);
  const simRef = useRef<Simulation<PulseNode, PulseLink> | null>(null);
  const nodesRef = useRef<PulseNode[]>([...initialNodes]);
  const linksRef = useRef<PulseLink[]>([...initialLinks]);
  const frameRef = useRef<number | null>(null);
  const [nodePositions, setNodePositions] = useState<Map<string, { x: number; y: number }>>(
    new Map(),
  );

  const assetUpdates = useRealtimeStore((s) => s.assetUpdates);
  const alertBuffer = useRealtimeStore((s) => s.alertBuffer);

  const colorScale = useMemo(
    () =>
      scaleOrdinal<string>()
        .domain(["threat-critical", "threat-high", "threat-medium", "threat-low", "threat-info"])
        .range([
          "hsl(var(--threat-critical))",
          "hsl(var(--threat-high))",
          "hsl(var(--threat-medium))",
          "hsl(var(--threat-low))",
          "hsl(var(--threat-info))",
        ]),
    [],
  );

  useEffect(() => {
    assetUpdates.forEach((patch, ip) => {
      const node = nodesRef.current.find((n) => n.ip === ip);
      if (node && typeof patch.threat_score === "number") {
        node.score = patch.threat_score;
      }
    });
  }, [assetUpdates]);

  useEffect(() => {
    if (alertBuffer.length === 0) return;
    alertBuffer.forEach((alert) => {
      let srcNode = nodesRef.current.find((n) => n.ip === alert.src_ip);
      if (!srcNode) {
        srcNode = {
          id: `node-${alert.src_ip}`,
          ip: alert.src_ip,
          score: alert.threat_score,
          alertCount: 1,
          type: "internal",
        };
        nodesRef.current.push(srcNode);
      } else {
        srcNode.score = Math.max(srcNode.score, alert.threat_score);
        srcNode.alertCount += 1;
      }

      let dstNode = nodesRef.current.find((n) => n.ip === alert.dst_ip);
      if (!dstNode) {
        dstNode = {
          id: `node-${alert.dst_ip}`,
          ip: alert.dst_ip,
          score: alert.threat_score,
          alertCount: 1,
          type: "external",
        };
        nodesRef.current.push(dstNode);
      } else {
        dstNode.score = Math.max(dstNode.score, alert.threat_score);
        dstNode.alertCount += 1;
      }

      const srcId = srcNode.id;
      const dstId = dstNode.id;
      const existingLink = linksRef.current.find((l) => {
        const lSrc = typeof l.source === "string" ? l.source : l.source.id;
        const lTgt = typeof l.target === "string" ? l.target : l.target.id;
        return lSrc === srcId && lTgt === dstId;
      });
      if (!existingLink) {
        linksRef.current.push({
          source: srcId,
          target: dstId,
          count: 1,
          maxScore: alert.threat_score,
        });
      } else {
        existingLink.count += 1;
        existingLink.maxScore = Math.max(existingLink.maxScore, alert.threat_score);
      }
    });

    const sim = simRef.current;
    if (sim) {
      sim.nodes(nodesRef.current);
      const linkForce = sim.force("link") as
        | ReturnType<typeof forceLink<PulseNode, PulseLink>>
        | undefined;
      linkForce?.links(linksRef.current);
      sim.alpha(0.3).restart();
    }
    setNodePositions((prev) => new Map(prev));
  }, [alertBuffer]);

  useEffect(() => {
    const sim = forceSimulation<PulseNode>(nodesRef.current)
      .force(
        "link",
        forceLink<PulseNode, PulseLink>(linksRef.current)
          .id((d) => d.id)
          .distance(100)
          .strength(0.4),
      )
      .force("charge", forceManyBody().strength(-400))
      .force("center", forceCenter(width / 2, height / 2))
      .force(
        "collide",
        forceCollide<PulseNode>()
          .radius((d) => Math.max(10, Math.min(50, 10 + d.alertCount * 4)))
          .strength(0.9),
      )
      .force("x", forceX(width / 2).strength(0.05))
      .force("y", forceY(height / 2).strength(0.05))
      .alphaDecay(0.01)
      .velocityDecay(0.4);

    simRef.current = sim;

    const updatePositions = (): void => {
      const next = new Map<string, { x: number; y: number }>();
      nodesRef.current.forEach((n) => {
        if (n.x !== undefined && n.y !== undefined) {
          next.set(n.id, { x: n.x, y: n.y });
        }
      });
      setNodePositions(next);
      frameRef.current = requestAnimationFrame(updatePositions);
    };

    frameRef.current = requestAnimationFrame(updatePositions);

    return () => {
      if (frameRef.current !== null) {
        cancelAnimationFrame(frameRef.current);
      }
      sim.stop();
      simRef.current = null;
    };
  }, [width, height]);

  return (
    <svg
      ref={svgRef}
      viewBox={`0 0 ${width} ${height}`}
      className={cn("w-full h-auto overflow-visible")}
      style={{ background: "hsl(var(--bg-secondary))", borderRadius: "0.75rem" }}
      role="img"
      aria-label="Live network threat graph"
    >
      <defs>
        <filter id="glow" x="-50%" y="-50%" width="200%" height="200%">
          <feGaussianBlur stdDeviation="4" result="coloredBlur" />
          <feMerge>
            <feMergeNode in="coloredBlur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
        <marker id="arrowhead" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto">
          <polygon points="0 0, 10 3.5, 0 7" fill="currentColor" />
        </marker>
      </defs>
      <g strokeLinecap="round">
        {linksRef.current.map((link, idx) => {
          const srcId = typeof link.source === "string" ? link.source : link.source.id;
          const tgtId = typeof link.target === "string" ? link.target : link.target.id;
          const srcPos = nodePositions.get(srcId);
          const tgtPos = nodePositions.get(tgtId);
          return (
            <Line
              key={idx}
              from={{ x: srcPos?.x ?? width / 2, y: srcPos?.y ?? height / 2 }}
              to={{ x: tgtPos?.x ?? width / 2, y: tgtPos?.y ?? height / 2 }}
              stroke={colorScale(threatColor(link.maxScore))}
              strokeWidth={Math.max(1, Math.min(8, link.count / 5))}
              strokeOpacity={0.5}
              markerEnd="url(#arrowhead)"
              filter={link.maxScore >= 70 ? "url(#glow)" : undefined}
            />
          );
        })}
      </g>
      <g>
        {nodesRef.current.map((node) => {
          const pos = nodePositions.get(node.id);
          return (
            <Circle
              key={node.id}
              cx={pos?.x ?? node.x ?? width / 2}
              cy={pos?.y ?? node.y ?? height / 2}
              r={Math.max(10, Math.min(50, 10 + node.alertCount * 4))}
              fill={colorScale(threatColor(node.score))}
              stroke="white"
              strokeWidth={2}
              filter={node.score >= 70 ? "url(#glow)" : undefined}
            />
          );
        })}
      </g>
    </svg>
  );
}
