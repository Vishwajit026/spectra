export interface Pagination {
  limit: number;
  offset: number;
  total: number;
}

export interface TimeRange {
  from?: string;
  to?: string;
}

export interface Flow {
  id: number;
  ts: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  proto: string;
  packets: number;
  bytes: number;
  duration: number;
  service?: string;
  conn_state?: string;
  ja3?: string;
  sni?: string;
  threat_score: number;
  anomaly_score: number;
}

export interface Alert {
  id: number;
  ts: string;
  flow_id?: number;
  src_ip: string;
  dst_ip: string;
  src_port?: number;
  dst_port?: number;
  proto: string;
  source: "suricata" | "supervised" | "unsupervised" | "graph" | "fusion";
  rule_id?: string;
  rule_name?: string;
  threat_score: number;
  confidence: number;
  severity: "critical" | "high" | "medium" | "low" | "info";
  mitre_tactic_ids: string[];
  mitre_technique_ids: string[];
  explanation: Record<string, unknown>;
  status: "new" | "ack" | "resolved" | "false_positive";
  assignee?: string;
  notes?: string;
}

export interface Asset {
  ip: string;
  first_seen: string;
  last_seen: string;
  hostname?: string;
  mac?: string;
  os?: string;
  asset_type?: string;
  criticality: number;
  tags: string[];
  avg_daily_connections: number;
  avg_daily_bytes: number;
  common_ports: number[];
  common_protocols: string[];
  threat_score: number;
  is_malicious: boolean;
  intel_sources: string[];
}

export interface ModelPerformance {
  model_name: string;
  model_version: string;
  precision?: number;
  recall?: number;
  f1?: number;
  auc_roc?: number;
  auc_pr?: number;
  false_positives_per_day?: number;
  feature_drift_js?: number;
  prediction_drift_ks?: number;
  f1_history?: number[];
}

export interface Technique {
  id: string;
  name: string;
  tactic: string;
  description: string;
  detection_coverage: number;
  last_detected?: string;
}

export interface Tactic {
  tactic_id: string;
  name: string;
}

export interface CoverageCell {
  technique_id: string;
  tactic_id: string;
  coverage: number;
  alert_count: number;
  rule_count: number;
}

export interface CoverageMatrix {
  tactics: Tactic[];
  cells: CoverageCell[];
}

export interface RuleRead {
  id: string;
  name: string;
  source: string;
  rule_text: string;
  compiled: boolean;
  enabled: boolean;
  severity: string;
  mitre_technique_ids: string[];
  description?: string;
  created_at: string;
  updated_at: string;
  created_by: string;
}

export interface RuleTestRequest {
  rule_text: string;
  pcap_path?: string;
  pcap_base64?: string;
}

export interface RuleTestResult {
  passed: boolean;
  matched_count: number;
  errors: string[];
  matches?: string[];
  alerts?: Record<string, unknown>[];
  stats?: {
    packets_processed: number;
  };
}

export interface RuleCreatePayload {
  id: string;
  name: string;
  source: string;
  rule_text: string;
  enabled?: boolean;
  severity?: string;
  mitre_technique_ids?: string[];
  description?: string;
}

export interface RuleDeployResult {
  job_id: string;
  status: string;
  targets: string[];
}

export interface RuleVersion {
  commit_hash: string;
  author: string;
  timestamp: string;
  message: string;
}

export interface GeoIPEndpoint {
  country: string;
  city: string;
  lat: number;
  lon: number;
  is_private?: boolean;
}

export interface ASNEndpoint {
  asn: number;
  org: string;
}

export interface JA3Info {
  ja3?: string;
  ja3s?: string | null;
  malicious?: boolean;
  malware_family?: string | null;
}

export interface EnrichmentData {
  geoip?: { src: GeoIPEndpoint; dst: GeoIPEndpoint };
  asn?: { src: ASNEndpoint; dst: ASNEndpoint };
  ja3?: JA3Info;
  threat_intel?: Record<string, unknown>;
  mitre_inferred?: string[];
}
