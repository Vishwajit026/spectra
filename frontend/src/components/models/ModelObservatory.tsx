import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, ExternalLink, type LucideIcon, RefreshCw, TrendingUp } from "lucide-react";
import { useEffect } from "react";
import { Sparkline } from "@/components/charts/Sparkline";
import { ThreatScoreBadge } from "@/components/charts/ThreatScoreBadge";
import { Button } from "@/components/common/Button";
import { Card, CardContent, CardHeader } from "@/components/common/Card";
import { Loader } from "@/components/common/Loader";
import { fetchModels, qk, triggerRetrain } from "@/services/api";
import { useRealtimeStore } from "@/stores/useRealtimeStore";
import type { ModelPerformance } from "@/types/api";

export function ModelObservatory() {
  const queryClient = useQueryClient();
  const modelMetrics = useRealtimeStore((s) => s.modelMetrics);

  const {
    data: models,
    isLoading,
    refetch,
  } = useQuery({
    queryKey: qk.models(),
    queryFn: fetchModels,
    refetchInterval: 30_000,
  });

  useEffect(() => {
    if (modelMetrics.size === 0) return;
    queryClient.setQueryData<ModelPerformance[]>(qk.models(), (old) => {
      if (!old) return old;
      return old.map((m) => {
        const live = modelMetrics.get(m.model_name);
        if (!live) return m;
        const nextHistory = live.history
          ?.map((h) => h.f1)
          .filter((v): v is number => typeof v === "number");
        return {
          ...m,
          f1: live.f1 ?? m.f1,
          false_positives_per_day: live.fp_per_day ?? m.false_positives_per_day,
          feature_drift_js: live.drift_js ?? m.feature_drift_js,
          f1_history: nextHistory && nextHistory.length > 0 ? nextHistory : m.f1_history,
        };
      });
    });
  }, [modelMetrics, queryClient]);

  if (isLoading) {
    return (
      <div className="flex h-64 items-center justify-center">
        <Loader size="lg" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h2 className="text-2xl font-semibold">Model Observatory</h2>
        <Button variant="secondary" size="sm" onClick={() => void refetch()}>
          <RefreshCw size={14} className="mr-1" />
          Refresh All
        </Button>
      </div>
      {models && models.length > 0 ? (
        <div className="grid gap-6 sm:grid-cols-2 lg:grid-cols-3">
          {models.map((model) => (
            <ModelCard key={model.model_name} model={model} />
          ))}
        </div>
      ) : (
        <Card>
          <CardContent className="py-10 text-center text-sm text-[hsl(var(--fg-muted))]">
            No model metrics recorded yet.
          </CardContent>
        </Card>
      )}
    </div>
  );
}

function ModelCard({ model }: { model: ModelPerformance }) {
  const retrainMutation = useMutation({
    mutationFn: () => triggerRetrain(model.model_name),
  });

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between">
        <div>
          <h3 className="font-semibold">{model.model_name}</h3>
          <p className="text-xs text-[hsl(var(--fg-muted))]">v{model.model_version}</p>
        </div>
        <ThreatScoreBadge score={(model.f1 ?? 0) * 100} showLabel={false} size="sm" />
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid grid-cols-2 gap-4 text-sm">
          <Metric
            label="Precision"
            value={model.precision !== undefined ? `${(model.precision * 100).toFixed(1)}%` : "—"}
          />
          <Metric
            label="Recall"
            value={model.recall !== undefined ? `${(model.recall * 100).toFixed(1)}%` : "—"}
          />
          <Metric
            label="F1"
            value={model.f1 !== undefined ? `${(model.f1 * 100).toFixed(1)}%` : "—"}
            icon={
              model.f1 !== undefined && model.f1 > 0.8
                ? TrendingUp
                : model.f1 !== undefined && model.f1 < 0.6
                  ? AlertTriangle
                  : undefined
            }
          />
          <Metric
            label="AUC-PR"
            value={model.auc_pr !== undefined ? model.auc_pr.toFixed(3) : "—"}
          />
          <Metric
            label="FP/Day"
            value={
              model.false_positives_per_day !== undefined
                ? model.false_positives_per_day.toFixed(1)
                : "—"
            }
            icon={
              model.false_positives_per_day !== undefined && model.false_positives_per_day > 10
                ? AlertTriangle
                : undefined
            }
          />
          <Metric
            label="Feature Drift (JS)"
            value={model.feature_drift_js !== undefined ? model.feature_drift_js.toFixed(3) : "—"}
            icon={
              model.feature_drift_js !== undefined && model.feature_drift_js > 0.3
                ? AlertTriangle
                : undefined
            }
          />
          <Metric
            label="Prediction Drift (KS)"
            value={
              model.prediction_drift_ks !== undefined ? model.prediction_drift_ks.toFixed(3) : "—"
            }
          />
        </div>
        <div>
          <label className="text-xs text-[hsl(var(--fg-muted))] block mb-1">F1 Trend (30d)</label>
          <Sparkline data={model.f1_history ?? []} width={200} height={40} color="hsl(var(--ring))" />
        </div>
        <div className="flex gap-2 pt-2 border-t border-[hsl(var(--border))]">
          <Button
            variant="secondary"
            size="sm"
            className="flex-1"
            disabled={retrainMutation.isPending}
            onClick={() => retrainMutation.mutate()}
          >
            <RefreshCw size={14} className="mr-1" />
            {retrainMutation.isSuccess ? "Queued" : "Retrain"}
          </Button>
          <Button variant="ghost" size="sm" className="flex-1">
            <ExternalLink size={14} className="mr-1" />
            MLflow
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

interface MetricProps {
  label: string;
  value: string;
  icon?: LucideIcon;
}

function Metric({ label, value, icon: Icon }: MetricProps) {
  return (
    <div className="space-y-1">
      <p className="text-xs text-[hsl(var(--fg-muted))] flex items-center gap-1">
        {label}
        {Icon ? <Icon size={10} className="text-[hsl(var(--threat-high))]" /> : null}
      </p>
      <p className="font-mono text-lg">{value}</p>
    </div>
  );
}
