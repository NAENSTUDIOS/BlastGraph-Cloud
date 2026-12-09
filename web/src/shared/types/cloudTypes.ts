export type AnalysisMode = "OFFLINE" | "SIMULATED";
export type CloudOperatingMode = "OFFLINE" | "AWS_CONNECTED";
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type Confidence = "HIGH" | "MEDIUM" | "LOW";
export type Classification = "CONFIRMED_IN_MODEL" | "POTENTIAL" | "INDETERMINATE";
export type SolverStatus = "OPTIMAL" | "APPROXIMATE" | "INCOMPLETE";
export type DetectionStatus = "COVERED" | "PARTIAL" | "NOT_COVERED" | "INDETERMINATE" | "NOT_EVALUATED";
export type EngineExecutionStatus = "EVALUATED" | "NOT_APPLICABLE" | "NOT_EVALUATED" | "FAILED";
export type OperatorRole = "ADMIN" | "ANALYST" | "AUDITOR";

export interface EngineStatusEntry {
  engine: string;
  status: EngineExecutionStatus;
  reason: string;
  evaluated_items_count: number;
}

export interface ProvenanceData {
  resource_address: string;
  json_pointer: string;
  source_fixture: string;
}

export interface GraphNodeData {
  id: string;
  label: string;
  node_type: string;
  resource_address: string;
  resource_type: string;
  vpc_id: string | null;
  subnet_id: string | null;
  is_critical: boolean;
  is_entry: boolean;
  sensitive: boolean;
  unknown: boolean;
}

export interface GraphEdgeData {
  id: string;
  source_id: string;
  target_id: string;
  relation_type: string;
  decision: string;
  classification: Classification;
  confidence: Confidence;
  provenance: ProvenanceData;
  evidence_summary: string;
  rule_trace: string[];
  assumptions: string[];
  protocol: string | null;
  port: number | null;
  action: string | null;
  sensitive: boolean;
  unknown: boolean;
}

export interface SimulatedBlockedEdgeData {
  id: string;
  source_id: string;
  target_id: string;
  relation_type: string;
  original_decision: string;
  simulated_decision: string;
  decision: string;
  classification: Classification;
  confidence: Confidence;
  applied_control_id: string;
  applied_control_ids: string[];
  provenance: ProvenanceData;
  supporting_evidence: Record<string, unknown>;
  protocol: string | null;
  port: number | null;
  action: string | null;
}

export interface GraphContainerData {
  id: string;
  address: string;
  kind: "vpc" | "subnet";
  label: string;
  cidr: string | null;
  parent_id: string | null;
}

export interface AttackPathData {
  path_id: string;
  node_ids: string[];
  edge_ids: string[];
  classification: Classification;
  confidence: Confidence;
  entry_node_id: string;
  target_node_id: string;
  summary: string;
  assumptions: string[];
}

export interface FindingData {
  finding_id: string;
  engine: string;
  rule_id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  classification: Classification;
  explanation: string;
  recommendation: string;
  evidence: Record<string, unknown>;
  provenance: ProvenanceData;
  affected_addresses: string[];
  sensitive: boolean;
  unknown: boolean;
}

export interface RemediationCandidateData {
  control_id: string;
  title: string;
  control_type: string;
  target_resource: string;
  cost_weight: number;
  covered_path_ids: string[];
  target_edge_ids: string[];
  simulated_patch: Record<string, unknown>;
  rationale: string;
  json_pointer: string;
}

export interface RemediationPlanData {
  status: SolverStatus;
  status_reason: string;
  total_cost: number;
  selected_control_ids: string[];
  candidates: RemediationCandidateData[];
  broken_path_ids: string[];
  residual_path_ids: string[];
  re_simulation_verified: boolean;
  limitations: string[];
  optimization_scope?: string;
  targeted_paths_before?: string[];
  residual_targeted_paths?: string[];
  residual_indeterminate_paths?: string[];
  simulated_graph: {
    edges: GraphEdgeData[];
    simulated_blocked_edges?: SimulatedBlockedEdgeData[];
    paths: AttackPathData[];
    confirmed_path_count?: number;
    potential_path_count?: number;
    indeterminate_path_count?: number;
  };
}

export interface DetectionMatrixRowData {
  edge_id: string;
  relation_type: string;
  action_or_protocol: string;
  management_event_status: DetectionStatus;
  data_event_status: DetectionStatus;
  required_fields_status: DetectionStatus;
  rule_status: DetectionStatus;
  overall_status: DetectionStatus;
  matched_rules: string[];
  notes: string;
}

export interface DiagnosticData {
  code: string;
  engine: string;
  message: string;
  json_pointer: string | null;
}

export interface ReportDocument {
  schema_version: string;
  core_version: string;
  metadata: {
    mode: AnalysisMode;
    rule_registry_version?: string;
    terraform_format_version: string;
    terraform_version: string;
    input_sha256: string;
    determinism_boundary?: string;
    non_exhaustive_redaction_notice: string;
    engine_timings_ms?: Record<string, number>;
    timings_ms?: Record<string, number>;
  };
  engine_statuses?: Record<string, EngineStatusEntry>;
  resource_summary: {
    total_resource_changes: number;
    assets_count: number;
    identities_count: number;
    network_nodes_count: number;
    redacted_count: number;
    unknown_count: number;
    redacted_paths: string[];
    unknown_paths: string[];
  };
  iam_governance: {
    supported_semantic_subset?: Record<string, unknown>;
    non_human_identities?: string[];
    [key: string]: unknown;
  };
  graph: {
    nodes: GraphNodeData[];
    edges: GraphEdgeData[];
    blocked_edges: GraphEdgeData[];
    containers: GraphContainerData[];
    paths: AttackPathData[];
    confirmed_path_count?: number;
    potential_path_count?: number;
    indeterminate_path_count?: number;
    critical_asset_ids: string[];
  };
  findings: FindingData[];
  remediation: RemediationPlanData;
  detection_matrix: {
    status?: EngineExecutionStatus;
    status_reason?: string;
    evaluated: boolean;
    rows: DetectionMatrixRowData[];
  };
  diagnostics: DiagnosticData[];
}

export interface ManifestDocument {
  schema_version: string;
  core_version: string;
  report_schema_version: string;
  input_sha256: string;
  report_sha256: string;
  serialized_report_sha256?: string;
  canonicalization: string;
  hashed_payload_excludes?: string[];
  timestamp: string;
  checksum_scope: string;
  runtime_diagnostics?: {
    engine_timings_ms: Record<string, number>;
    hashed: boolean;
  };
}

export interface ReportSummaryDocument {
  schema_version: string;
  core_version: string;
  mode: AnalysisMode;
  status: string;
  input_sha256: string;
  report_sha256: string;
  severity_counts: Record<Severity, number>;
  classification_counts: Record<Classification, number>;
  confirmed_high_critical_count: number;
  total_findings: number;
  attack_path_count: number;
  confirmed_path_count?: number;
  potential_path_count?: number;
  indeterminate_path_count?: number;
  confirmed_attack_path_count: number;
  remediation_status: SolverStatus;
  detection_evaluated: boolean;
  engine_statuses?: Record<string, EngineExecutionStatus>;
  safe_resource_addresses: string[];
}

export interface AnalysisBundle {
  report: ReportDocument;
  manifest: ManifestDocument;
  summary: ReportSummaryDocument;
  runtime_diagnostics?: {
    engine_timings_ms: Record<string, number>;
    hashed: boolean;
  };
}

export interface JobStageEvent {
  stageId: string;
  order: number;
  label: string;
  status: "PENDING" | "RUNNING" | "COMPLETED" | "FAILED";
  startedAtIso?: string;
  finishedAtIso?: string;
  durationMs?: number;
  summary?: string;
  error?: string;
  metrics?: Record<string, number | string>;
}

export interface CloudJobRecord {
  upload_id: string;
  filename: string;
  mode: CloudOperatingMode;
  operator_id: string | null;
  state: "PENDING" | "PROCESSING" | "COMPLETED" | "REJECTED" | "FAILED_TRANSIENT" | "FAILED_PERMANENT";
  error_code: string | null;
  safe_reason: string | null;
  input_sha256: string | null;
  report_sha256: string | null;
  report_prefix: string | null;
  summary: ReportSummaryDocument | null;
  stages: JobStageEvent[];
  created_at: number;
  updated_at: number;
  last_event_time_ms: number;
  expires_at: number;
}

export interface CloudHealthResponse {
  status: string;
  mode: CloudOperatingMode;
  aws_connected: boolean;
  core_version: string;
  core_wheel_sha256: string;
  auth_mode: "LOCAL_RBAC_ENFORCED" | "LOCAL_OPTIONAL";
  storage: {
    sqlite_path: string;
    recovered_from_corruption: boolean;
    recovered_stale_jobs: number;
  };
}

export interface CloudOperatorSession {
  operator_id: string;
  role: OperatorRole;
  auth_method?: string;
  mode: CloudOperatingMode;
}

export interface CloudDashboardMetrics {
  total_jobs: number;
  completed_jobs: number;
  active_jobs: number;
  failed_or_rejected_jobs: number;
  total_findings: number;
  severity_totals: Record<Severity, number>;
  confirmed_attack_paths: number;
  potential_attack_paths: number;
  indeterminate_attack_paths: number;
  quota: {
    month_pk: string;
    used: number;
    limit: number;
    remaining: number;
  };
  recovered_from_corruption: boolean;
}

export interface PreflightResult {
  valid: boolean;
  format_version: string;
  terraform_version: string;
  input_sha256: string;
  size_bytes: number;
  resource_changes_count: number;
  assets_count: number;
  identities_count: number;
  network_nodes_count: number;
  redacted_count: number;
  unknown_count: number;
  redacted_paths: string[];
  unknown_paths: string[];
  secret_detection_notice: string;
}

export interface AuditEventRecord {
  id: number;
  timestamp_utc: string;
  operator_id: string;
  action: string;
  resource: string;
  outcome: string;
  detail: string;
}
