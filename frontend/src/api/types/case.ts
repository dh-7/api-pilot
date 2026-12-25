import type {
  AssertionType,
  CasePhase,
  CasePriority,
  CaseReviewStatus,
  CaseType,
  HttpMethod,
} from './common';
import type { AssertionResultItem } from './run';

export interface LoadProfile {
  concurrency: number;
  total_requests: number;
  timeout_seconds?: number;
}

export interface RetryPolicy {
  max_retries?: number;
  backoff_ms?: number;
  backoff_multiplier?: number;
  retry_on_network_error?: boolean;
  retry_on_status_codes?: number[];
  allow_non_idempotent?: boolean;
}

export interface PollConfig {
  interval_ms?: number;
  timeout_ms?: number;
  until_assertions: AssertionRule[];
}

export interface RequestSpec {
  method: HttpMethod | string;
  path: string;
  headers: Record<string, unknown>;
  cookies?: Record<string, unknown>;
  query: Record<string, unknown>;
  json_body: unknown;
  form_body?: Record<string, unknown> | null;
  multipart_body?: Record<string, unknown> | null;
  raw_body?: string | null;
  timeout_ms?: number | null;
  repeat?: number;
  repeat_rerender?: boolean;
  delay_before_ms?: number | null;
  retry?: RetryPolicy | null;
  poll_until?: PollConfig | null;
}

export type ExtractSource = 'json' | 'header' | 'cookie' | 'regex' | 'text' | 'binary';
export type ExtractMatchMode = 'first' | 'all' | 'count' | 'last';

export interface ExtractRule {
  var_name: string;
  source?: ExtractSource;
  expression?: string;
  jsonpath?: string;
  match_mode?: ExtractMatchMode;
  required?: boolean;
  default?: unknown;
  sensitive?: boolean;
}

export interface SkipCondition {
  left: string;
  operator?: 'eq' | 'ne' | 'empty' | 'not_empty' | 'contains' | 'not_contains';
  right?: unknown;
  reason?: string | null;
}

export interface ForEachSpec {
  items_var: string;
  item_alias?: string;
  index_alias?: string;
  max_iterations?: number;
}

export interface DataCheckRule {
  name: string;
  source: string;
  sql?: string | null;
  params?: Record<string, unknown>;
  redis_cmd?:
    | 'GET'
    | 'MGET'
    | 'HGET'
    | 'HGETALL'
    | 'EXISTS'
    | 'TTL'
    | 'LLEN'
    | 'SCARD'
    | 'ZSCORE'
    | null;
  redis_args?: string[];
  extract?: ExtractRule[];
  assertions?: AssertionRule[];
}

export interface AssertionRule {
  type: AssertionType;
  target: string;
  expected: unknown;
}

export interface TestCaseSpec {
  case_code: string;
  module: string;
  name: string;
  case_type: CaseType;
  priority: CasePriority | null;
  phase?: CasePhase;
  preconditions: string[];
  steps: string[];
  test_data: Record<string, unknown>;
  expected_result: string;
  parameters: Array<Record<string, unknown>>;
  data_file: string | null;
  load_profile?: LoadProfile | null;
  skip_if?: SkipCondition | null;
  for_each?: ForEachSpec | null;
  coverage_points?: string[];
  depends_on?: string[];
  auth_profile?: string | null;
  data_checks?: DataCheckRule[];
  request: RequestSpec;
  extract: ExtractRule[];
  assertions: AssertionRule[];
}

export interface TestCaseCreate extends Omit<TestCaseSpec, 'case_code' | 'module' | 'priority' | 'preconditions' | 'steps' | 'test_data' | 'expected_result' | 'parameters' | 'data_file' | 'extract' | 'assertions'> {
  case_code?: string;
  module?: string;
  priority?: CasePriority | null;
  preconditions?: string[];
  steps?: string[];
  test_data?: Record<string, unknown>;
  expected_result?: string;
  parameters?: Array<Record<string, unknown>>;
  data_file?: string | null;
  extract?: ExtractRule[];
  assertions?: AssertionRule[];
  endpoint_id?: number | null;
  is_ai_generated?: boolean;
  review_status?: CaseReviewStatus;
  acknowledge_high_risk?: boolean;
}

export interface TestCaseUpdate {
  endpoint_id?: number | null;
  case_code?: string | null;
  module?: string | null;
  name?: string | null;
  case_type?: CaseType | null;
  priority?: CasePriority | null;
  phase?: CasePhase | null;
  preconditions?: string[] | null;
  steps?: string[] | null;
  test_data?: Record<string, unknown> | null;
  expected_result?: string | null;
  parameters?: Array<Record<string, unknown>> | null;
  data_file?: string | null;
  load_profile?: LoadProfile | null;
  skip_if?: SkipCondition | null;
  for_each?: ForEachSpec | null;
  coverage_points?: string[] | null;
  depends_on?: string[] | null;
  auth_profile?: string | null;
  data_checks?: DataCheckRule[] | null;
  request?: RequestSpec | null;
  extract?: ExtractRule[] | null;
  assertions?: AssertionRule[] | null;
  is_ai_generated?: boolean | null;
  review_status?: CaseReviewStatus | null;
  acknowledge_high_risk?: boolean;
}

export interface TestCaseRead {
  id: number;
  project_id: number;
  endpoint_id: number | null;
  case_code: string;
  module: string;
  name: string;
  case_type: CaseType;
  priority: CasePriority;
  phase?: CasePhase;
  preconditions: string[];
  steps: string[];
  test_data: Record<string, unknown>;
  expected_result: string;
  parameters: Array<Record<string, unknown>>;
  data_file: string | null;
  load_profile?: LoadProfile | null;
  skip_if?: SkipCondition | null;
  for_each?: ForEachSpec | null;
  coverage_points?: string[];
  depends_on?: string[];
  auth_profile?: string | null;
  data_checks?: DataCheckRule[];
  yaml_path: string | null;
  request: RequestSpec;
  extract: ExtractRule[];
  assertions: AssertionRule[];
  is_ai_generated: boolean;
  review_status?: CaseReviewStatus;
  reviewed_by?: number | null;
  reviewed_at?: string | null;
  updated_at: string;
  risk_level?: 'none' | 'high';
  risk_reasons?: string[];
}

export interface TestCaseBatchReviewRequest {
  case_ids: number[];
  review_status: CaseReviewStatus;
  comment?: string | null;
  acknowledge_high_risk?: boolean;
}

export interface TestCaseBatchReviewResponse {
  updated: number;
  review_status: CaseReviewStatus;
  case_ids: number[];
}

export interface TestCaseYamlImportResult {
  project_id: number;
  total: number;
  cases: TestCaseRead[];
}

export interface DataFileUpsert {
  rows: Array<Record<string, unknown>>;
}

export interface DataFileSummary {
  filename: string;
  data_file: string;
  row_count: number;
}

export interface DataFileRead extends DataFileSummary {
  rows: Array<Record<string, unknown>>;
}


export interface CaseDebugDraft {
  name?: string;
  endpoint_id?: number | null;
  request: RequestSpec;
  extract?: ExtractRule[];
  assertions?: AssertionRule[];
  skip_if?: SkipCondition | null;
  for_each?: ForEachSpec | null;
  parameters?: Array<Record<string, unknown>>;
  data_file?: string | null;
  load_profile?: LoadProfile | null;
  auth_profile?: string | null;
  data_checks?: DataCheckRule[];
}

export interface CaseDebugRequest {
  env_id: number;
  case_id?: number | null;
  draft_case?: CaseDebugDraft | null;
  override_vars?: Record<string, unknown>;
  prerequisite_case_ids?: number[];
  persist_cookies?: boolean;
  dataset_row_index?: number;
  run_data_checks?: boolean;
}

export interface ExtractedVarPreview {
  value: unknown;
  masked: boolean;
  source: string;
  length: number;
}

export interface PrerequisiteDebugSummary {
  case_id: number | null;
  case_name: string;
  status: string;
  duration_ms: number;
  error_msg?: string | null;
  extracted_vars: Record<string, ExtractedVarPreview>;
}

export interface CaseDebugResponse {
  status: string;
  duration_ms: number;
  attempts: number;
  error_msg?: string | null;
  actual_request: Record<string, unknown>;
  actual_response: Record<string, unknown>;
  assertion_results: AssertionResultItem[];
  extracted_vars: Record<string, ExtractedVarPreview>;
  prerequisite_results: PrerequisiteDebugSummary[];
  curl_command: string;
  dataset_total_rows: number;
  executed_row_index?: number | null;
}

export interface CaseModuleSummary {
  module: string;
  count: number;
  draft_count: number;
  approved_count: number;
  rejected_count: number;
}

export interface TestCaseBatchDeleteRequest {
  case_ids: number[];
}

export interface TestCaseBatchDeleteResponse {
  deleted: number;
  case_ids: number[];
  suites_updated: number;
}

export interface TestCaseBatchUpdateRequest {
  case_ids: number[];
  module?: string | null;
  priority?: CasePriority | null;
  auth_profile?: string | null;
  add_headers?: Record<string, string>;
  remove_header_keys?: string[];
  acknowledge_high_risk?: boolean;
}

export interface TestCaseBatchUpdateResponse {
  updated: number;
  case_ids: number[];
}

export interface ExportPytestCasesRequest {
  case_ids: number[];
  env_id?: number | null;
}
