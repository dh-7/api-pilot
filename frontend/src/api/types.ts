export type LLMMode = 'mock' | 'openai_compatible';
export type CaseType = 'positive' | 'boundary' | 'negative' | 'security';
export type CasePriority = 'P0' | 'P1' | 'P2' | 'P3';
export type CasePhase = 'setup' | 'main' | 'teardown';
export type CoverageLevel = 'standard' | 'exhaustive';
export type FlowMode = 'functional' | 'security_idor' | 'resilience';
export type AssertionType =
  | 'status_code'
  | 'jsonpath_eq'
  | 'jsonpath_contains'
  | 'jsonpath_exists'
  | 'response_time_lt'
  | 'json_schema'
  | 'header_eq'
  | 'jsonpath_gt'
  | 'jsonpath_gte'
  | 'jsonpath_lt'
  | 'jsonpath_lte'
  | 'p95_latency_lt'
  | 'p99_latency_lt'
  | 'error_rate_lt'
  | 'rps_gt'
  | 'success_count_lte';
export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH' | 'HEAD' | 'OPTIONS';
export type TestRunStatus = 'pending' | 'running' | 'completed' | 'failed' | 'cancelled';
export type CaseResultStatus = 'passed' | 'failed' | 'error';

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
}

export interface ProjectUpdate {
  name?: string | null;
  description?: string | null;
}

export interface ProjectRead {
  id: number;
  name: string;
  description: string | null;
  created_at: string;
}

export interface ProjectBundleImportResult {
  project_id: number;
  project_name: string;
  environments_imported: number;
  data_files_imported: number;
  cases_imported: number;
  suites_imported: number;
}

export interface EnvironmentCreate {
  name: string;
  base_url: string;
  global_vars?: Record<string, unknown>;
}

export interface EnvironmentUpdate {
  name?: string | null;
  base_url?: string | null;
  global_vars?: Record<string, unknown> | null;
}

export interface EnvironmentRead {
  id: number;
  project_id: number;
  name: string;
  base_url: string;
  global_vars: Record<string, unknown>;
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
}

export interface LLMConfigUpdate {
  name?: string | null;
  provider?: string | null;
  base_url?: string | null;
  api_key?: string | null;
  model?: string | null;
  is_default?: boolean | null;
}

export interface LLMConfigRead {
  id: number;
  name: string;
  provider: string;
  base_url: string;
  api_key_masked: string;
  model: string;
  is_default: boolean;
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
  tags: string[];
  endpoint_id: number | null;
  changed_fields: string[];
  linked_case_count: number;
}

export interface OpenAPIDiffResult {
  project_id: number;
  total_incoming: number;
  added: EndpointDiffItem[];
  changed: EndpointDiffItem[];
  deprecated: EndpointDiffItem[];
  unchanged_count: number;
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

export interface LoadProfile {
  concurrency: number;
  total_requests: number;
  timeout_seconds?: number;
}

export interface RequestSpec {
  method: HttpMethod | string;
  path: string;
  headers: Record<string, unknown>;
  query: Record<string, unknown>;
  json_body: unknown;
  form_body?: Record<string, unknown> | null;
  multipart_body?: Record<string, unknown> | null;
  timeout_ms?: number | null;
  repeat?: number;
  delay_before_ms?: number | null;
}

export interface ExtractRule {
  var_name: string;
  jsonpath: string;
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
  request?: RequestSpec | null;
  extract?: ExtractRule[] | null;
  assertions?: AssertionRule[] | null;
  is_ai_generated?: boolean | null;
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
  yaml_path: string | null;
  request: RequestSpec;
  extract: ExtractRule[];
  assertions: AssertionRule[];
  is_ai_generated: boolean;
  updated_at: string;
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

export interface GenerateCasesRequest {
  strategies?: CaseType[];
  available_vars?: string[];
  coverage_level?: CoverageLevel;
  use_ddt_matrix?: boolean;
  llm_config_id?: number | null;
  save?: boolean;
}

export interface CategoryCoverageRead {
  category: string;
  total: number;
  covered: number;
  rate: number;
}

export interface CoveragePointRead {
  key: string;
  category: string;
  title: string;
  description: string;
  expected_statuses: number[];
  covered: boolean;
  matched_cases: string[];
}

export interface EndpointCoverageReport {
  endpoint_id: number;
  method: string;
  path: string;
  total_points: number;
  covered_points: number;
  coverage_rate: number;
  linked_case_count: number;
  categories: CategoryCoverageRead[];
  points: CoveragePointRead[];
  missing_points: CoveragePointRead[];
}

export interface ProjectCoverageReport {
  project_id: number;
  endpoint_count: number;
  total_cases: number;
  total_points: number;
  covered_points: number;
  coverage_rate: number;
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
  cases: Array<TestCaseRead | TestCaseSpec>;
}

export interface GenerateFlowRequest {
  endpoint_ids: number[];
  scenario?: string | null;
  flow_mode?: FlowMode;
  auto_order?: boolean;
  include_defect_probes?: boolean;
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
  cases: Array<TestCaseRead | TestCaseSpec>;
}

export interface TestSuiteCreate {
  name: string;
  case_ids?: number[];
}

export interface TestSuiteUpdate {
  name?: string | null;
  case_ids?: number[] | null;
}

export interface TestSuiteRead {
  id: number;
  project_id: number;
  name: string;
  case_ids: number[];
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
  error_msg: string | null;
  ai_diagnosis: string | null;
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
  duration_ms: number;
  started_at: string | null;
  finished_at: string | null;
}

export interface TestRunDetailRead extends TestRunRead {
  case_results: CaseResultRead[];
}
