import type { AssertionType, CaseResultStatus, TestRunStatus } from './common';

export interface TestSuiteCreate {
  name: string;
  case_ids?: number[];
  setup_suite_id?: number | null;
  persist_cookies?: boolean;
  parallelism?: number;
  timeout_seconds?: number | null;
}

export interface TestSuiteUpdate {
  name?: string | null;
  case_ids?: number[] | null;
  setup_suite_id?: number | null;
  persist_cookies?: boolean | null;
  parallelism?: number | null;
  timeout_seconds?: number | null;
}

export interface TestSuiteRead {
  id: number;
  project_id: number;
  name: string;
  case_ids: number[];
  setup_suite_id?: number | null;
  persist_cookies?: boolean;
  parallelism?: number;
  timeout_seconds?: number | null;
  created_at: string;
}

export interface TestSuiteYamlImportResult {
  project_id: number;
  created: number;
  updated: number;
  total: number;
  suites: TestSuiteRead[];
}

export interface TestSuiteRunRequest {
  env_id: number;
  include_draft?: boolean;
}

export interface TestSuiteRunResponse {
  run_id: number;
  suite_id: number;
  env_id: number;
  status: TestRunStatus;
}

export interface AssertionResultItem {
  type: AssertionType | string;
  target: string;
  expected: unknown;
  actual: unknown;
  passed: boolean;
  error: string | null;
}

export interface CaseResultRead {
  id: number;
  run_id: number;
  case_id: number | null;
  case_name: string;
  status: CaseResultStatus;
  duration_ms: number;
  actual_request: Record<string, unknown>;
  actual_response: Record<string, unknown>;
  assertion_results: AssertionResultItem[];
  coverage_points?: string[];
  attempts?: number;
  dataset_row_index?: number | null;
  error_msg: string | null;
  ai_diagnosis: string | null;
  diagnosis_category?: string | null;
  has_payload?: boolean;
}

export type DiagnosisCategory =
  | 'real_bug'
  | 'outdated_case'
  | 'invalid_test_data'
  | 'env_issue'
  | 'network_error'
  | 'contract_change'
  | 'indeterminate';

export type RepairProposalStatus =
  | 'draft'
  | 'verified'
  | 'verification_failed'
  | 'applied'
  | 'rejected';

export interface RepairProposalRead {
  id: number;
  case_result_id: number;
  case_id: number;
  diagnosis_category: string;
  status: RepairProposalStatus;
  target_scope: 'case_spec' | 'data_file';
  dataset_row_index: number | null;
  summary: string;
  patch_json: Record<string, unknown>;
  unified_diff: string;
  verification_result: Record<string, unknown> | null;
  audit_log: Array<Record<string, unknown>>;
  created_at: string;
  updated_at: string;
}

export interface CaseRevisionRead {
  id: number;
  case_id: number;
  version: number;
  snapshot_json: Record<string, unknown>;
  change_summary: string;
  source: string;
  created_at: string;
}

export interface RollbackCaseResponse {
  case_id: number;
  restored_from_version: number;
  new_version: number;
  revision: CaseRevisionRead;
}

export interface ScheduleCreate {
  name: string;
  suite_id: number;
  env_id: number;
  cron_expr: string;
  timezone?: string;
  enabled?: boolean;
  notify_webhook_url?: string | null;
}

export interface ScheduleUpdate {
  name?: string | null;
  suite_id?: number | null;
  env_id?: number | null;
  cron_expr?: string | null;
  timezone?: string | null;
  enabled?: boolean | null;
  notify_webhook_url?: string | null;
}

export interface ScheduleNotifyTestRequest {
  webhook_url?: string | null;
  schedule_id?: number | null;
}

export interface ScheduleNotifyTestResponse {
  ok: boolean;
  channel: string;
  http_status?: number | null;
  provider_code?: string | null;
  error_summary?: string | null;
}

export interface ScheduleRead {
  id: number;
  project_id: number;
  suite_id: number;
  env_id: number;
  name: string;
  cron_expr: string;
  timezone?: string;
  enabled: boolean;
  notify_webhook_url: string | null;
  last_run_id: number | null;
  last_triggered_at: string | null;
  next_run_at: string | null;
  created_at: string;
}

export interface TrendPointRead {
  run_id: number;
  suite_id: number;
  suite_name: string;
  status: string;
  trigger_source: string;
  total: number;
  passed: number;
  failed: number;
  skipped: number;
  pass_rate: number;
  duration_ms: number;
  started_at: string | null;
}

export interface DailyTrendBucket {
  date: string;
  run_count: number;
  total_cases: number;
  passed_cases: number;
  failed_cases: number;
  skipped_cases: number;
  pass_rate: number;
  avg_duration_ms: number;
}

export interface ProjectTrendsReport {
  project_id: number;
  days: number;
  total_runs: number;
  overall_pass_rate: number;
  avg_duration_ms: number;
  daily: DailyTrendBucket[];
  recent_runs: TrendPointRead[];
}

export interface FlakyCaseItem {
  case_id: number | null;
  case_name: string;
  executions: number;
  passed: number;
  failed: number;
  skipped: number;
  transitions: number;
  flip_rate: number;
  fail_rate: number;
  retry_recovered_count: number;
  retry_recovered_rate: number;
  flaky_score: number;
  stability: 'stable' | 'watch' | 'flaky' | string;
  recent_statuses: string[];
}

export interface ProjectFlakyReport {
  project_id: number;
  analyzed_cases: number;
  flaky_count: number;
  watch_count: number;
  cases: FlakyCaseItem[];
}

export interface DiagnoseRequest {
  llm_config_id?: number | null;
}

export interface DiagnoseFailedRequest {
  llm_config_id?: number | null;
  force?: boolean;
}

export interface RunBatchDiagnoseResponse {
  run_id: number;
  total_failed: number;
  diagnosed: number;
  skipped: number;
  failed_diagnoses: Array<{
    case_result_id: number;
    case_name: string;
    error: string;
  }>;
  case_results: CaseResultRead[];
}

export interface TestRunRead {
  id: number;
  suite_id: number;
  env_id: number | null;
  status: TestRunStatus;
  total: number;
  passed: number;
  failed: number;
  skipped?: number;
  duration_ms: number;
  worker_id?: string | null;
  timeout_seconds?: number;
  allow_draft?: boolean;
  parent_run_id?: number | null;
  started_at: string | null;
  finished_at: string | null;
}

export interface TestRunDetailRead extends TestRunRead {
  case_results: CaseResultRead[];
}

export interface RunComparisonItem {
  case_id: number | null;
  case_name: string;
  dataset_row_index?: number | null;
  previous_status?: string | null;
  current_status: string;
}

export interface RunComparisonRead {
  current_run_id: number;
  base_run_id: number | null;
  duration_delta_ms: number;
  regressed_count: number;
  fixed_count: number;
  persistent_failure_count: number;
  new_case_count: number;
  regressed: RunComparisonItem[];
  fixed: RunComparisonItem[];
  persistent_failures: RunComparisonItem[];
  new_cases: RunComparisonItem[];
}

// Phase 6: Auth, Project RBAC, CI API Tokens, Audit, LLM Usage & Admin Ops
