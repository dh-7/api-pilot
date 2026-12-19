export type LLMMode = 'mock' | 'openai_compatible';
export type CaseType =
  | 'positive'
  | 'boundary'
  | 'negative'
  | 'security'
  | 'performance'
  | 'idempotency';
export type CasePriority = 'P0' | 'P1' | 'P2' | 'P3';
export type CasePhase = 'setup' | 'main' | 'teardown';
export type CoverageLevel = 'fast' | 'standard' | 'exhaustive';
export type ReasoningEffort = 'none' | 'low' | 'medium' | 'high';
export type FlowMode = 'functional' | 'security_idor' | 'resilience';
export type AssertionType =
  | 'status_code'
  | 'jsonpath_eq'
  | 'jsonpath_ne'
  | 'jsonpath_contains'
  | 'jsonpath_exists'
  | 'jsonpath_all_eq'
  | 'jsonpath_any_eq'
  | 'jsonpath_len_eq'
  | 'jsonpath_len_gte'
  | 'jsonpath_len_lte'
  | 'jsonpath_regex'
  | 'jsonpath_type'
  | 'response_time_lt'
  | 'json_schema'
  | 'header_eq'
  | 'header_exists'
  | 'header_contains'
  | 'body_contains'
  | 'body_not_contains'
  | 'binary_sha256_eq'
  | 'binary_size_gte'
  | 'jsonpath_gt'
  | 'jsonpath_gte'
  | 'jsonpath_lt'
  | 'jsonpath_lte'
  | 'p95_latency_lt'
  | 'p99_latency_lt'
  | 'error_rate_lt'
  | 'rps_gt'
  | 'success_count_lte'
  | 'repeat_statuses_eq'
  | 'repeat_consistent_jsonpath';
export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH' | 'HEAD' | 'OPTIONS';
export type TestRunStatus =
  | 'pending'
  | 'running'
  | 'completed'
  | 'failed'
  | 'cancelled'
  | 'timed_out'
  | 'interrupted';
export type CaseResultStatus = 'passed' | 'failed' | 'error' | 'skipped';
export type CaseReviewStatus = 'draft' | 'approved' | 'rejected';

export interface HealthResponse {
  status: string;
  app: string;
  env: string;
  llm_mode: LLMMode;
}

export interface DeleteResponse {
  deleted: boolean;
  id: number;
}

export interface ProjectCreate {
  name: string;
  description?: string | null;
  auto_approve_on_trial_pass?: boolean;
}

export interface ProjectUpdate {
  name?: string | null;
  description?: string | null;
  auto_approve_on_trial_pass?: boolean | null;
}

export interface ProjectRead {
  id: number;
  name: string;
  description: string | null;
  auto_approve_on_trial_pass?: boolean;
  created_at: string;
}

export interface ProjectBundleImportResult {
  project_id: number;
  project_name: string;
  contracts_imported?: number;
  environments_imported: number;
  data_files_imported: number;
  cases_imported: number;
  suites_imported: number;
}

export interface OAuth2ClientCredentialsAuthConfig {
  type: 'oauth2_client_credentials';
  token_url: string;
  client_id: string;
  client_secret_key: string;
  scope?: string | null;
  audience?: string | null;
  inject_header?: string;
  token_prefix?: string;
  export_var?: string;
  refresh_on_401?: boolean;
}

export interface HttpLoginAuthConfig {
  type: 'http_login';
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH';
  path_or_url: string;
  headers?: Record<string, unknown>;
  json_body?: unknown;
  form_body?: Record<string, unknown> | null;
  extract_source?: 'json' | 'header' | 'cookie';
  extract_expr: string;
  export_var?: string;
  inject_header?: string;
  token_prefix?: string;
  refresh_on_401?: boolean;
}

export type EnvironmentAuthConfig = OAuth2ClientCredentialsAuthConfig | HttpLoginAuthConfig;

export interface EnvironmentCreate {
  name: string;
  base_url: string;
  global_vars?: Record<string, unknown>;
  secret_vars?: Record<string, string>;
  default_headers?: Record<string, string>;
  verify_tls?: boolean;
  service_urls?: Record<string, string>;
  auth_config?: EnvironmentAuthConfig | null;
}

export interface EnvironmentUpdate {
  name?: string | null;
  base_url?: string | null;
  global_vars?: Record<string, unknown> | null;
  secret_vars?: Record<string, string> | null;
  default_headers?: Record<string, string> | null;
  verify_tls?: boolean | null;
  service_urls?: Record<string, string> | null;
  auth_config?: EnvironmentAuthConfig | null;
}

export interface EnvironmentRead {
  id: number;
  project_id: number;
  name: string;
  base_url: string;
  global_vars: Record<string, unknown>;
  secret_vars_masked?: Record<string, string>;
  secret_keys?: string[];
  default_headers?: Record<string, string>;
  verify_tls?: boolean;
  service_urls?: Record<string, string>;
  auth_config?: EnvironmentAuthConfig | null;
  created_at: string;
}

export interface EnvironmentYamlImportResult {
  project_id: number;
  created: number;
  updated: number;
  total: number;
  environments: EnvironmentRead[];
}

export interface LLMConfigCreate {
  name: string;
  provider: string;
  base_url: string;
  api_key: string;
  model: string;
  is_default?: boolean;
  timeout_seconds?: number | null;
  reasoning_effort?: ReasoningEffort | null;
  max_tokens?: number | null;
  temperature?: number | null;
}

export interface LLMConfigUpdate {
  name?: string | null;
  provider?: string | null;
  base_url?: string | null;
  api_key?: string | null;
  model?: string | null;
  is_default?: boolean | null;
  timeout_seconds?: number | null;
  reasoning_effort?: ReasoningEffort | null;
  max_tokens?: number | null;
  temperature?: number | null;
}

export interface LLMConfigRead {
  id: number;
  name: string;
  provider: string;
  base_url: string;
  api_key_masked: string;
  model: string;
  is_default: boolean;
  timeout_seconds?: number | null;
  reasoning_effort?: ReasoningEffort | null;
  max_tokens?: number | null;
  temperature?: number | null;
  created_at: string;
}

export interface LLMConfigTestResult {
  ok: boolean;
  mode: string;
  provider: string;
  model: string;
  message: string;
}

export interface EndpointRead {
  id: number;
  project_id: number;
  method: string;
  path: string;
  summary: string | null;
  description?: string | null;
  tags: string[];
  request_schema: Record<string, unknown>;
  response_schema: Record<string, unknown>;
  is_deprecated?: boolean;
  created_at: string;
}

export interface OpenAPIImportResult {
  project_id: number;
  total: number;
  created: number;
  updated: number;
  deprecated?: number;
  removed?: number;
  endpoints: EndpointRead[];
}

export interface OpenAPIUrlImportRequest {
  url: string;
  headers?: Record<string, string>;
  timeout_seconds?: number;
  sync_deprecated?: boolean;
  remove_deprecated?: boolean;
}

export interface OpenAPIUrlDiffRequest {
  url: string;
  headers?: Record<string, string>;
  timeout_seconds?: number;
}

export interface EndpointDiffItem {
  method: string;
  path: string;
  summary: string | null;
  description?: string | null;
  tags: string[];
  endpoint_id: number | null;
  changed_fields: string[];
  linked_case_count: number;
}

export interface ContractChangeDetail {
  change_type: string;
  location: string;
  field_path: string;
  before?: unknown;
  after?: unknown;
  breaking: boolean;
  summary: string;
}

export interface ImpactedCaseItem {
  case_id: number;
  case_code: string;
  case_name: string;
  endpoint_id: number | null;
  impact_reasons: string[];
  breaking: boolean;
}

export interface EndpointImpactReport {
  endpoint_id: number | null;
  method: string;
  path: string;
  breaking_changes: number;
  changes: ContractChangeDetail[];
  impacted_cases: ImpactedCaseItem[];
}

export interface ContractImpactSummary {
  total_changes: number;
  breaking_changes: number;
  impacted_case_count: number;
  endpoints: EndpointImpactReport[];
}

export interface OpenAPIDiffResult {
  project_id: number;
  total_incoming: number;
  added: EndpointDiffItem[];
  changed: EndpointDiffItem[];
  deprecated: EndpointDiffItem[];
  unchanged_count: number;
  impact_analysis?: ContractImpactSummary | null;
}

export interface CurlImportRequest {
  command: string;
  case_name?: string | null;
  module?: string | null;
  create_endpoint?: boolean;
}

export interface CurlImportResponse {
  project_id: number;
  endpoint: EndpointRead | null;
  case: TestCaseRead;
}

export interface PostmanImportResponse {
  project_id: number;
  collection_name: string;
  endpoints_created: number;
  endpoints_updated: number;
  cases_created: number;
  suite: TestSuiteRead | null;
  cases: TestCaseRead[];
}

export interface HarImportResponse {
  project_id: number;
  archive_title: string;
  endpoints_created: number;
  endpoints_updated: number;
  cases_created: number;
  suite: TestSuiteRead | null;
  cases: TestCaseRead[];
}

export interface MockStubCreate {
  endpoint_id?: number | null;
  name: string;
  method?: string;
  path_pattern: string;
  status_code?: number;
  delay_ms?: number;
  enabled?: boolean;
  match_query?: Record<string, string>;
  match_headers?: Record<string, string>;
  response_headers?: Record<string, string>;
  response_body?: unknown;
}

export interface MockStubUpdate {
  endpoint_id?: number | null;
  name?: string | null;
  method?: string | null;
  path_pattern?: string | null;
  status_code?: number | null;
  delay_ms?: number | null;
  enabled?: boolean | null;
  match_query?: Record<string, string> | null;
  match_headers?: Record<string, string> | null;
  response_headers?: Record<string, string> | null;
  response_body?: unknown;
}

export interface MockStubRead {
  id: number;
  project_id: number;
  endpoint_id?: number | null;
  name: string;
  method: string;
  path_pattern: string;
  status_code: number;
  delay_ms: number;
  enabled: boolean;
  match_query: Record<string, string>;
  match_headers: Record<string, string>;
  response_headers: Record<string, string>;
  response_body?: unknown;
  hit_count: number;
  created_at: string;
  updated_at: string;
}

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
  request?: RequestSpec | null;
  extract?: ExtractRule[] | null;
  assertions?: AssertionRule[] | null;
  is_ai_generated?: boolean | null;
  review_status?: CaseReviewStatus | null;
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
  yaml_path: string | null;
  request: RequestSpec;
  extract: ExtractRule[];
  assertions: AssertionRule[];
  is_ai_generated: boolean;
  review_status?: CaseReviewStatus;
  reviewed_by?: number | null;
  reviewed_at?: string | null;
  updated_at: string;
}

export interface TestCaseBatchReviewRequest {
  case_ids: number[];
  review_status: CaseReviewStatus;
  comment?: string | null;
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
export type ProjectRole = 'admin' | 'maintainer' | 'viewer';

export interface UserRead {
  id: number;
  username: string;
  email: string | null;
  is_superadmin: boolean;
  is_active: boolean;
  must_change_password?: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface AuthStatusResponse {
  auth_enabled: boolean;
  authenticated: boolean;
  user: UserRead | null;
  oidc_enabled?: boolean;
  oidc_provider_name?: string;
}

export interface LoginResponse {
  access_token: string;
  token_type: string;
  expires_in_seconds: number;
  user: UserRead;
}

export interface ProjectMemberRead {
  id: number;
  project_id: number;
  user_id: number;
  username: string;
  email: string | null;
  is_superadmin: boolean;
  role: ProjectRole;
  created_at: string;
}

export interface ApiTokenRead {
  id: number;
  project_id: number | null;
  user_id: number;
  name: string;
  token_prefix: string;
  role: ProjectRole;
  expires_at: string | null;
  last_used_at: string | null;
  created_at: string;
}

export interface ApiTokenIssuedResponse extends ApiTokenRead {
  raw_token: string;
}

export interface AuditLogRead {
  id: number;
  project_id: number | null;
  actor_user_id: number | null;
  actor_username: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  detail: Record<string, unknown>;
  ip_address: string | null;
  request_id: string | null;
  created_at: string;
}

export interface LLMUsageLogRead {
  id: number;
  project_id: number | null;
  user_id: number | null;
  llm_config_id: number | null;
  provider: string;
  model: string;
  operation_type: string;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  latency_ms: number;
  status: string;
  error_msg: string | null;
  created_at: string;
}

export interface LLMUsageOperationBreakdown {
  operation_type: string;
  call_count: number;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  avg_latency_ms: number;
}

export interface ProjectLLMUsageSummary {
  project_id: number | null;
  total_calls: number;
  success_calls: number;
  error_calls: number;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  today_tokens: number;
  daily_token_quota: number;
  quota_remaining: number | null;
  avg_latency_ms: number;
  by_operation: LLMUsageOperationBreakdown[];
  recent_logs: LLMUsageLogRead[];
}

export interface BackupRecordRead {
  filename: string;
  size_bytes: number;
  created_at: string;
}

export interface RetentionCleanupResponse {
  deleted_runs: number;
  deleted_run_dirs: number;
  deleted_audit_logs?: number;
  deleted_llm_usage_logs?: number;
  deleted_ai_jobs?: number;
  max_days: number;
  max_runs_per_suite: number;
}

export type AiJobType = 'endpoint' | 'flow' | 'batch_endpoints';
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

export interface PaginatedResult<T> {
  items: T[];
  total: number;
}

export interface MigrationStatusResponse {
  head_version: string;
  current_version: string | null;
  up_to_date: boolean;
  total_migrations: number;
  applied_count: number;
  applied: Array<{
    version: string;
    name: string;
    checksum: string;
    applied_at: string;
  }>;
}

export interface MockTokenRead {
  project_id: number;
  mock_token: string;
  header_name: string;
  anonymous_allowed: boolean;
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
}

export interface CaseDebugRequest {
  env_id: number;
  case_id?: number | null;
  draft_case?: CaseDebugDraft | null;
  override_vars?: Record<string, unknown>;
  prerequisite_case_ids?: number[];
  persist_cookies?: boolean;
  dataset_row_index?: number;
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

export interface EnvironmentAuthTestRequest {
  env_id?: number | null;
  base_url?: string | null;
  verify_tls?: boolean | null;
  service_urls?: Record<string, string> | null;
  global_vars?: Record<string, unknown> | null;
  secret_vars?: Record<string, string> | null;
  auth_config?: EnvironmentAuthConfig | null;
}

export interface EnvironmentAuthTestResponse {
  ok: boolean;
  auth_type?: string | null;
  status_code?: number | null;
  duration_ms: number;
  inject_header?: string | null;
  export_var?: string | null;
  token_preview?: string | null;
  error_msg?: string | null;
}
