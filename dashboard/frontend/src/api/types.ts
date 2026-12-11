// Maintained against shared/schemas and FastAPI response models.
export type TraceSession = {
  session_id: string; host_id: string; environment: string; start_time_utc: string;
  end_time_utc?: string | null; total_events: number; leak_count: number; status: string;
};
export type TraceEvent = {
  event_id: string; session_id: string; sequence_number: number; timestamp_utc: string;
  timestamp_us: number; monotonic_ns: number; pid: number; tid: number; event_type: string;
  environment: string; host_id: string; payload: Record<string, unknown>;
};
export type CallTreeNode = {
  function: string; file: string; line: number; call_depth: number; entry_timestamp_us: number;
  duration_us: number; timeout_threshold_ms: number; timeout_exceeded: boolean;
  children: CallTreeNode[]; errors: Array<Record<string, unknown>>; memory_events: Array<Record<string, unknown>>;
};
export type MemoryStats = {
  total_allocated_count: number; total_freed_count: number; unmatched_leak_count: number;
  outstanding_bytes?: number; peak_bytes?: number; leaks: Array<Record<string, unknown>>;
  double_frees: Array<Record<string, unknown>>; invalid_frees: Array<Record<string, unknown>>;
  lifecycles?: Array<Record<string, unknown>>;
};
export type Investigation = {
  investigation_id: string; session_id: string; timestamp_utc: string; analysis_mode: string;
  model_name?: string | null; incident_summary: string; severity: string; suspected_root_causes: string[];
  supporting_event_ids: string[]; evidence_items: Array<{event_id: string; event_type: string; description: string; timestamp_utc: string; verified: boolean}>;
  affected_functions: string[]; alternative_explanations: string[]; recommended_remediations: string[];
  uncertainty_and_limitations: string; metadata: Record<string, unknown>;
};
export type TraceReport = { rca_investigation: Investigation; event_count: number; session?: TraceSession };
export type NetwatchSession = {
  session_id: string; host_id: string; environment: string; source_scope: 'LIVE' | 'CISCO_REPLAY' | 'DEMO';
  status: string; config: Record<string, unknown>; start_time_utc?: string; created_at?: string;
};
export type MetricSample = {
  sample_id: string; session_id: string; timestamp_utc: string; metric_name: string; value: number;
  unit: string; source_scope: string; metric_category: string; environment: string; host_id: string; labels: Record<string, unknown>;
};
export type Anomaly = {
  anomaly_id: string; session_id: string; timestamp_utc: string; anomaly_type: string; metric_name?: string | null;
  source_scope: string; observed_value?: number | null; expected_value?: number | null; detection_method: string;
  severity: string; score: number; description: string; supporting_event_ids: string[]; supporting_sample_ids: string[];
  host_id: string; environment: string; labels: Record<string, unknown>;
};
export type SecurityFinding = {
  finding_id: string; scanner_name: string; rule_id: string; repository: string; commit_sha?: string | null;
  file_path?: string | null; line_number?: number | null; category: string; cve_id?: string | null; cwe_id?: string | null;
  severity: string; title: string; description: string; evidence: string; remediation?: string | null;
  status: string; first_detected_utc?: string | null; last_detected_utc?: string | null;
};
export type AgentRun = {
  run_id: string; repository: string; commit_sha?: string | null; mode: string; current_state: string;
  state_history: Array<{from_state: string; to_state: string; timestamp_utc: string; reason: string}>;
  findings_count: number; resolved_count: number; started_at_utc: string; completed_at_utc?: string | null;
  error_message?: string | null; token_usage: number; tool_call_count: number; pr_url?: string | null;
};
export type Proposal = {
  proposal_id: string; finding_id: string; target_file: string; diff_patch: string; explanation: string;
  status: string; risk_level: string; requires_approval: boolean; approval_timestamp_utc?: string | null;
  approver?: string | null; created_at_utc: string; run_id?: string;
};
export type SecurityOverview = {
  status: string; total_findings: number; by_severity: Record<string, number>; by_status: Record<string, number>;
  by_category: Record<string, number>; by_scanner: Record<string, number>; timestamp_utc: string;
};
