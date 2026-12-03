import { Calendar, Download, Filter } from "lucide-react";
import { Button } from "@/components/common/Button";
import { Card, CardContent } from "@/components/common/Card";
import { Timeline } from "@/components/timeline/Timeline";
import { useAppStore } from "@/stores/useAppStore";

export function TimelinePage() {
  const { timeRange } = useAppStore();
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between flex-wrap gap-2">
        <h1 className="text-2xl font-semibold">Threat Timeline</h1>
        <div className="flex items-center gap-2">
          <Button variant="ghost" size="sm">
            <Calendar size={16} className="mr-1" />
            {timeRange.from
              ? `${timeRange.from.toLocaleDateString()} - ${timeRange.to?.toLocaleDateString() ?? "Now"}`
              : "All time"}
          </Button>
          <Button variant="ghost" size="sm">
            <Filter size={16} className="mr-1" />
            Filters
          </Button>
          <Button variant="ghost" size="sm">
            <Download size={16} className="mr-1" />
            Export
          </Button>
        </div>
      </div>
      <Card className="h-[calc(100vh-14rem)] flex flex-col">
        <CardContent className="flex-1 p-0">
          <Timeline />
        </CardContent>
      </Card>
    </div>
  );
}
