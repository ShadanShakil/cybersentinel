export type AccessTier = "Free" | "Premium" | "Admin";

export interface UserProfile {
  email: string;
  name: string;
  role: "Admin" | "User";
  tier: "Free" | "Premium";
  status: "Active" | "Suspended";
  created_at?: string;
}

export interface DemoCredential {
  email: string;
  password: string;
  name: string;
  role: string;
  tier: string;
}

export interface DemoScenario {
  id: string;
  label: string;
  short_label: string;
  badge: string;
  mode: "url" | "file";
  target_display: string;
  description: string;
}

export interface Finding {
  id: string;
  rule_id?: string;
  title: string;
  category?: string;
  severity: "Critical" | "High" | "Medium" | "Low" | "Info";
  owasp_id: string;
  owasp_name: string;
  tier: "basic" | "premium";
  line_number?: number | null;
  masked_match?: string | null;
  evidence: string;
  description: string;
  remediation_key?: string;
}

export interface LockedPreviewItem {
  severity: string;
  owasp_id: string;
  title: string;
}

export interface PassedCheck {
  check: string;
  owasp_id: string;
  detail: string;
}

export interface OwaspMatrixItem {
  id: string;
  name: string;
  short_name: string;
  status: "Pass" | "Warning" | "Fail" | "N/A (Passive)";
  score: number;
  issue_count: number;
  scope_note: string;
}

export interface FeatureImportanceItem {
  feature: string;
  label: string;
  importance_pct: number;
  observed: number;
}

export interface PredictionData {
  risk_tier: "Low" | "Medium" | "High";
  health_score: number;
  confidence: number;
  class_probabilities: Record<string, number>;
  feature_vector: Record<string, number>;
  feature_importances: FeatureImportanceItem[];
  decision_rules: string[];
  model_accuracy: number;
  dataset_size: number;
}

export interface TraceStep {
  stage: string;
  timestamp_ms: number;
  thought: string;
  action: string;
  observation: string;
  status: "ok" | "error";
}

export interface PlaybookItem {
  key: string;
  title: string;
  owasp: string;
  priority: "Critical" | "High" | "Medium" | "Low";
  summary: string;
  snippets: Record<string, string>;
}

export interface AuditReport {
  success: boolean;
  error: string | null;
  target_display: string;
  scan_type: "url" | "file" | "hybrid" | "none";
  tier: AccessTier;
  is_premium: boolean;
  timestamp: string;
  elapsed_ms: number;
  demo_scenario?: string | null;
  total_findings_count?: number;
  locked_findings_count?: number;
  locked_preview?: LockedPreviewItem[];
  visible_findings?: Finding[];
  passed_checks?: PassedCheck[];
  raw_headers?: Record<string, string>;
  file_summary?: {
    filename: string;
    lines_scanned: number;
    secrets_found: number;
    pii_found: number;
    static_owasp_found: number;
  } | null;
  http_summary?: {
    url: string;
    status_code: number;
    is_https: boolean;
    missing_headers: number;
  } | null;
  severity_counts?: Record<string, number>;
  owasp_matrix?: OwaspMatrixItem[];
  owasp_affected?: string[];
  playbooks?: PlaybookItem[];
  prediction?: PredictionData;
  reasoning_trace: TraceStep[];
  full_trace_count?: number;
}

export interface HistoryItem {
  id: string;
  timestamp: string;
  target: string;
  mode: string;
  tier: AccessTier;
  riskTier: string;
  healthScore: string;
  findings: number;
  elapsedMs: number;
  report: AuditReport;
}
