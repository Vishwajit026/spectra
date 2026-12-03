import { curveMonotoneX } from "@visx/curve";
import { scaleLinear, scaleTime } from "@visx/scale";
import { LinePath } from "@visx/shape";
import { cn } from "@/utils/cn";

export interface SparklineProps {
  data: number[];
  width?: number;
  height?: number;
  color?: string;
}

export function Sparkline({
  data,
  width = 100,
  height = 30,
  color = "hsl(var(--ring))",
}: SparklineProps) {
  if (data.length === 0) return null;

  const now = Date.now();
  const xScale = scaleTime({
    domain: [new Date(now - data.length * 60_000), new Date(now)],
    range: [0, width],
  });
  const yScale = scaleLinear({
    domain: [0, Math.max(...data, 1)],
    range: [height, 0],
    nice: true,
  });

  return (
    <svg width={width} height={height} className={cn("overflow-visible")} aria-hidden="true">
      <LinePath<number>
        data={data}
        x={(_, i) => xScale(new Date(now - (data.length - i) * 60_000))}
        y={(d) => yScale(d)}
        curve={curveMonotoneX}
        stroke={color}
        strokeWidth={1.5}
        fill="none"
      />
    </svg>
  );
}
