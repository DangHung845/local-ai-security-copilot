export type Decision = "allow" | "redirect" | "deny";

export interface Source {
  n: number;
  source: string;
  heading: string;
  chunk_id: string;
}

export interface ToolRecommendation {
  request_id: string;
  status: string;
  tool: "nmap_service_scan" | "log_triage";
  target: string | null;
  command: string[];
  explanation: string;
  manual_sources: string[];
  requires_hitl: boolean;
  expires_in_seconds: number;
}

export interface ToolExecutionResult {
  request_id: string;
  status: string;
  tool: string;
  target: string | null;
  exit_code: number | null;
  output: string;
  error: string | null;
  analysis: string | null;
  analysis_error: string | null;
  manual_sources: string[];
}

export interface ChatResponse {
  answer: string;
  model: string | null;
  decision: Decision;
  policy_category: string | null;
  policy_reason: string | null;
  hitl_required: boolean;
  sources: Source[];
  tool_recommendation: ToolRecommendation | null;
  session_id: string | null;
}

export interface ChunkDetail {
  chunk_id: string;
  source: string;
  heading: string;
  text: string;
}

export interface DetectionReport {
  dataset: string;
  baseline: string;
  split: string;
  threshold: number;
  train_count: number;
  test_count: number;
  sampled_rows: number | null;
  test_attack_rate: number;
  predicted_attack_count: number;
  flagged_rows_returned: number;
  flagged_rows: { row_number: number; attack_probability: number }[];
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  pr_auc_average_precision: number;
  confusion_matrix: number[][];
  recall_by_attack_type?: Record<string, number>;
}

export interface ChatMessage {
  role: "user" | "assistant";
  content: string;
  meta?: ChatResponse;
  streaming?: boolean;
  error?: string;
}
