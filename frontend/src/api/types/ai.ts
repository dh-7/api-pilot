import type { CaseType, CoverageLevel, FlowMode } from './common';
import type { LoadProfile, TestCaseRead, TestCaseSpec } from './case';

export interface DroppedCaseInfo {
  index: number;
  case_code: string | null;
  errors: string[];
}

export interface QualityWarningInfo {
  rule: string;
  case_code: string;
  case_name: string;
  message: string;
  auto_fixed?: boolean;
}

export interface ProbeObservationInfo {
  endpoint_id: number;
  method: string;
  path: string;
  status: 'ok' | 'skipped' | 'error';
  reason?: string | null;
  status_code?: number | null;
  skeleton_keys_count?: number;
  schema_conformance?: boolean | null;
}

export interface GenerateCasesRequest {
  strategies?: CaseType[];
  available_vars?: string[];
  coverage_level?: CoverageLevel;
  max_cases?: number | null;
  use_ddt_matrix?: boolean;
  load_profile?: LoadProfile | null;
  business_rules?: string[];
  role_matrix?: string[];
  env_id?: number | null;
  probe?: boolean;
  probe_unsafe_methods?: boolean;
  llm_config_id?: number | null;
  save?: boolean;
}

export interface CategoryCoverageRead {
  category: string;
  total: number;
  covered: number;
  rate: number;
  executed?: number;
  passed?: number;
  failed?: number;
  indeterminate?: number;
  verified_pass_rate?: number;
}

export type CoveragePointStatus =
  | 'planned'
  | 'generated'
  | 'passed'
  | 'failed'
  | 'uncovered'
  | 'indeterminate';

export interface CoveragePointRead {
  key: string;
  category: string;
  title: string;
  description: string;
  source?: 'contract' | 'heuristic' | 'advisory';
  expected_statuses: number[];
  covered: boolean;
  executed?: boolean;
  status?: CoveragePointStatus;
  matched_cases: string[];
  passed_cases?: string[];
  failed_cases?: string[];
  indeterminate_reason?: string | null;
}

export interface EndpointCoverageReport {
  endpoint_id: number;
  method: string;
  path: string;
  total_points: number;
  covered_points: number;
  coverage_rate: number;
  design_coverage_rate?: number;
  verified_pass_rate?: number;
  executed_points?: number;
  passed_points?: number;
  failed_points?: number;
  indeterminate_points?: number;
  status_counts?: Record<string, number>;
  linked_case_count: number;
  categories: CategoryCoverageRead[];
  points: CoveragePointRead[];
  missing_points: CoveragePointRead[];
  advisory_points?: CoveragePointRead[];
}

export interface ProjectCoverageReport {
  project_id: number;
  endpoint_count: number;
  total_cases: number;
  total_points: number;
  covered_points: number;
  coverage_rate: number;
  design_coverage_rate?: number;
  verified_pass_rate?: number;
  executed_points?: number;
  passed_points?: number;
  failed_points?: number;
  indeterminate_points?: number;
  status_counts?: Record<string, number>;
  categories: CategoryCoverageRead[];
  endpoints: EndpointCoverageReport[];
}

export interface GenerateCasesResponse {
  endpoint_id: number;
  project_id: number;
  saved: boolean;
  total: number;
  retries: number;
  llm_mode: string;
  llm_provider: string;
  llm_model: string;
  data_files_created?: string[];
  coverage_summary?: {
    total_points: number;
    covered_points: number;
    coverage_rate: number;
    categories: CategoryCoverageRead[];
  } | null;
  dropped_cases?: DroppedCaseInfo[];
  quality_warnings?: QualityWarningInfo[];
  probe_observations?: ProbeObservationInfo[];
  cases: Array<TestCaseRead | TestCaseSpec>;
}

export interface GenerateFlowRequest {
  endpoint_ids: number[];
  scenario?: string | null;
  flow_mode?: FlowMode;
  auto_order?: boolean;
  include_defect_probes?: boolean;
  max_cases?: number | null;
  business_rules?: string[];
  role_matrix?: string[];
  env_id?: number | null;
  probe?: boolean;
  probe_unsafe_methods?: boolean;
  llm_config_id?: number | null;
  save?: boolean;
  create_suite?: boolean;
  suite_name?: string | null;
}

export interface GenerateFlowResponse {
  project_id: number;
  saved: boolean;
  suite_id: number | null;
  total: number;
  retries: number;
  llm_mode: string;
  llm_provider: string;
  llm_model: string;
  ordered_endpoint_ids?: number[];
  dropped_cases?: DroppedCaseInfo[];
  quality_warnings?: QualityWarningInfo[];
  probe_observations?: ProbeObservationInfo[];
  cases: Array<TestCaseRead | TestCaseSpec>;
}


export type AiJobType = 'endpoint' | 'flow' | 'batch_endpoints' | 'diagnose_run';
export type AiJobStatus =
  | 'pending'
  | 'running'
  | 'completed'
  | 'partial_completed'
  | 'failed'
  | 'cancelled'
  | 'interrupted';
export type AiJobStage =
  | 'queued'
  | 'probing'
  | 'generating'
  | 'validating'
  | 'hygiene_and_saving'
  | 'diagnosing'
  | 'done';

export interface AiGenerationJobItemSummary {
  endpoint_id: number;
  method: string;
  path: string;
  status: 'completed' | 'failed' | 'cancelled';
  cases_count: number;
  saved_case_ids: number[];
  dropped_count: number;
  warnings_count: number;
  error_msg?: string | null;
}

export interface AiGenerationJobResultSummary {
  run_id?: number;
  diagnosed_count?: number;
  failed_count?: number;
  total_targets?: number;
  total_cases?: number;
  saved_case_ids?: number[];
  suite_id?: number | null;
  data_files_created?: string[];
  ordered_endpoint_ids?: number[];
  retries?: number;
  llm_mode?: string | null;
  llm_provider?: string | null;
  llm_model?: string | null;
  dropped_cases?: DroppedCaseInfo[];
  quality_warnings?: QualityWarningInfo[];
  probe_observations?: ProbeObservationInfo[];
  items?: AiGenerationJobItemSummary[];
  preview_specs?: TestCaseSpec[];
  coverage_summary?: {
    total_points: number;
    covered_points: number;
    coverage_rate: number;
    categories: CategoryCoverageRead[];
  } | null;
}

export interface AiGenerationJobRead {
  id: number;
  project_id: number;
  created_by?: number | null;
  job_type: AiJobType;
  title: string;
  status: AiJobStatus;
  current_stage: AiJobStage;
  stage_message: string;
  progress_completed: number;
  progress_total: number;
  request_payload: Record<string, unknown>;
  result_summary: AiGenerationJobResultSummary;
  error_msg?: string | null;
  worker_id?: string | null;
  claimed_at?: string | null;
  heartbeat_at?: string | null;
  lease_expires_at?: string | null;
  cancel_requested_at?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  created_at: string;
  updated_at: string;
}

export interface BatchGenerateEndpointsRequest {
  endpoint_ids: number[];
  strategies?: CaseType[];
  available_vars?: string[];
  coverage_level?: CoverageLevel;
  max_cases?: number | null;
  use_ddt_matrix?: boolean;
  load_profile?: LoadProfile | null;
  business_rules?: string[];
  role_matrix?: string[];
  env_id?: number | null;
  probe?: boolean;
  probe_unsafe_methods?: boolean;
  llm_config_id?: number | null;
  save?: boolean;
  concurrency?: number | null;
  create_suite?: boolean;
  suite_name?: string | null;
}
