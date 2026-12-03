import { QueryClient } from "@tanstack/react-query";
import axios from "axios";
import type {
  Alert,
  Asset,
  CoverageMatrix,
  ModelPerformance,
  RuleCreatePayload,
  RuleDeployResult,
  RuleRead,
  RuleTestRequest,
  RuleTestResult,
  RuleVersion,
  Technique,
} from "@/types/api";

export const api = axios.create({
  baseURL: "/api/v1",
  timeout: 15_000,
  headers: { "Content-Type": "application/json" },
});

api.interceptors.request.use((config) => {
  const key = import.meta.env.VITE_API_KEY;
  if (typeof key === "string" && key.length > 0) {
    config.headers["X-API-Key"] = key;
  }
  return config;
});

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 30_000,
      refetchOnWindowFocus: false,
      retry: 1,
      throwOnError: false,
    },
  },
});

export const qk = {
  alerts: (params?: Record<string, unknown>) => ["alerts", params] as const,
  alert: (id: number) => ["alert", id] as const,
  assets: (params?: Record<string, unknown>) => ["assets", params] as const,
  asset: (ip: string) => ["asset", ip] as const,
  flows: (params?: Record<string, unknown>) => ["flows", params] as const,
  models: () => ["models"] as const,
  model: (name: string) => ["model", name] as const,
  rules: () => ["rules"] as const,
  mitreCoverage: () => ["mitre", "coverage"] as const,
  mitreTechniques: () => ["mitre", "techniques"] as const,
  retrainModel: (name: string) => ["model", name, "retrain"] as const,
  health: () => ["health"] as const,
};

export const fetchAlerts = async (
  params: Record<string, unknown>,
): Promise<{ items: Alert[]; total: number }> => {
  const { data } = await api.get<{ items: Alert[]; total: number }>("/alerts", { params });
  return data;
};

export const fetchAlert = async (id: number): Promise<Alert> => {
  const { data } = await api.get<Alert>(`/alerts/${id}`);
  return data;
};

export const fetchAssets = async (
  params: Record<string, unknown>,
): Promise<{ items: Asset[]; total: number }> => {
  const { data } = await api.get<{ items: Asset[]; total: number }>("/assets", { params });
  return data;
};

export const fetchAsset = async (ip: string): Promise<Asset> => {
  const { data } = await api.get<Asset>(`/assets/${ip}`);
  return data;
};

export const updateAlertStatus = async (
  id: number,
  payload: { status: string; assignee?: string; notes?: string },
): Promise<Alert> => {
  const { data } = await api.patch<Alert>(`/alerts/${id}/status`, payload);
  return data;
};

export const fetchModels = async (): Promise<ModelPerformance[]> => {
  const { data } = await api.get<ModelPerformance[]>("/models");
  return data;
};

export const triggerRetrain = async (
  modelName: string,
): Promise<{ status: string; model: string }> => {
  const { data } = await api.post<{ status: string; model: string }>(
    `/models/${modelName}/retrain`,
  );
  return data;
};

export const fetchMitreCoverage = async (): Promise<CoverageMatrix> => {
  const { data } = await api.get<CoverageMatrix>("/mitre/coverage");
  return data;
};

export const fetchMitreTechniques = async (): Promise<Technique[]> => {
  const { data } = await api.get<Technique[]>("/mitre/techniques");
  return data;
};

export const fetchRules = async (): Promise<RuleRead[]> => {
  const { data } = await api.get<RuleRead[]>("/rules");
  return data;
};

export const testRule = async (payload: RuleTestRequest): Promise<RuleTestResult> => {
  const { data } = await api.post<RuleTestResult>("/rules/test", payload);
  return data;
};

export const saveRule = async (payload: {
  id: string | null;
  rule_text: string;
  name?: string;
}): Promise<RuleRead> => {
  if (payload.id) {
    const { data } = await api.patch<RuleRead>(`/rules/${payload.id}`, {
      rule_text: payload.rule_text,
      name: payload.name,
    });
    return data;
  }
  const generatedId = `custom-${Date.now()}`;
  const body: RuleCreatePayload = {
    id: generatedId,
    name: payload.name ?? `Custom Rule ${generatedId}`,
    source: "suricata",
    rule_text: payload.rule_text,
    enabled: true,
    severity: "medium",
  };
  const { data } = await api.post<RuleRead>("/rules", body);
  return data;
};

export const deployRule = async (payload: {
  rule_id: string;
  targets: string[];
}): Promise<RuleDeployResult> => {
  const { data } = await api.post<RuleDeployResult>(`/rules/${payload.rule_id}/deploy`, {
    targets: payload.targets,
  });
  return data;
};

export const fetchRuleHistory = async (ruleId: string): Promise<RuleVersion[]> => {
  const { data } = await api.get<RuleVersion[]>(`/rules/${ruleId}/history`);
  return data;
};
