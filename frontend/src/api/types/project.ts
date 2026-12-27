import type { SkipCondition } from './case';
import type { ReasoningEffort } from './common';

export interface DomainStateMachine {
  entity: string;
  states: string[];
  transitions: string[];
  forbidden_transitions: string[];
  notes?: string | null;
}

export interface DomainErrorCode {
  code: string;
  http_status?: number | null;
  meaning: string;
  when?: string | null;
}

export interface DomainContextSpec {
  business_rules: string[];
  state_machines: DomainStateMachine[];
  error_codes: DomainErrorCode[];
  role_matrix: string[];
  code_summary?: string | null;
}

export interface DomainContextStats {
  business_rules_count: number;
  state_machines_count: number;
  error_codes_count: number;
  role_matrix_count: number;
  has_code_summary: boolean;
  total_chars: number;
  max_total_chars: number;
}

export interface DomainContextBudgetPreview {
  generate_chars: number;
  generate_budget: number;
  generate_truncated: boolean;
  diagnose_chars: number;
  diagnose_budget: number;
  diagnose_truncated: boolean;
  repair_chars: number;
  repair_budget: number;
  repair_truncated: boolean;
}

export interface ProjectDomainContextRead {
  project_id: number;
  domain_context: DomainContextSpec;
  stats: DomainContextStats;
}

export interface EndpointDomainContextRead {
  endpoint_id: number;
  project_id: number;
  domain_context: DomainContextSpec;
  stats: DomainContextStats;
  budget_preview: DomainContextBudgetPreview;
}

export interface ProjectCreate {
  name: string;
  description?: string | null;
  auto_approve_on_trial_pass?: boolean;
  domain_context?: DomainContextSpec | null;
}

export interface ProjectUpdate {
  name?: string | null;
  description?: string | null;
  auto_approve_on_trial_pass?: boolean | null;
  domain_context?: DomainContextSpec | null;
}

export interface ProjectRead {
  id: number;
  name: string;
  description: string | null;
  auto_approve_on_trial_pass?: boolean;
  domain_context?: DomainContextSpec;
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

export interface DataSourceConfig {
  type: 'postgresql' | 'sqlite' | 'redis';
  dsn: string;
  timeout_seconds?: number;
}

export type HelperExtractSource = 'json' | 'header' | 'cookie' | 'regex' | 'text';
export type HelperExtractMatchMode = 'first' | 'all' | 'count' | 'last';

export interface HelperExtractRule {
  var_name: string;
  source?: HelperExtractSource;
  expression?: string;
  jsonpath?: string;
  match_mode?: HelperExtractMatchMode;
  required?: boolean;
  default?: unknown;
  sensitive?: boolean;
}

export interface PreVarExprStep {
  kind?: 'expr';
  name: string;
  expr: string;
  sensitive?: boolean;
  /** 可选步骤执行条件：条件不满足时跳过该步骤（pre_vars 与 post_vars 共用）。 */
  when?: SkipCondition | null;
}

export interface PreVarPresetStep {
  kind: 'preset';
  preset: string;
  when?: SkipCondition | null;
}

export interface PreVarHelperStep {
  kind: 'helper';
  helper: string;
  path?: string | null;
  query?: Record<string, unknown>;
  json_body?: unknown;
  extract: HelperExtractRule[];
  sensitive?: boolean;
  when?: SkipCondition | null;
}

export type PreVarStep = PreVarExprStep | PreVarPresetStep | PreVarHelperStep;

export interface PreVarPresetConfig {
  description?: string | null;
  auto_apply?: boolean;
  steps: PreVarStep[];
}

export interface HelperHookConfig {
  url: string;
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  secret_headers?: Record<string, string>;
  timeout_seconds?: number;
  max_response_bytes?: number;
  verify_tls?: boolean | null;
  description?: string | null;
}

export interface HelperHookRead {
  url: string;
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  secret_headers_masked?: Record<string, string>;
  secret_header_keys?: string[];
  timeout_seconds?: number;
  max_response_bytes?: number;
  verify_tls?: boolean | null;
  description?: string | null;
}

export interface EnvironmentCreate {
  name: string;
  base_url: string;
  global_vars?: Record<string, unknown>;
  secret_vars?: Record<string, string>;
  default_headers?: Record<string, string>;
  verify_tls?: boolean;
  service_urls?: Record<string, string>;
  auth_config?: EnvironmentAuthConfig | null;
  auth_profiles?: Record<string, EnvironmentAuthConfig>;
  data_sources?: Record<string, DataSourceConfig>;
  pre_var_presets?: Record<string, PreVarPresetConfig>;
  helper_hooks?: Record<string, HelperHookConfig>;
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
  auth_profiles?: Record<string, EnvironmentAuthConfig>;
  data_sources?: Record<string, DataSourceConfig>;
  pre_var_presets?: Record<string, PreVarPresetConfig>;
  helper_hooks?: Record<string, HelperHookConfig>;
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
  auth_profiles?: Record<string, EnvironmentAuthConfig>;
  data_sources?: Record<string, DataSourceConfig>;
  pre_var_presets?: Record<string, PreVarPresetConfig>;
  helper_hooks?: Record<string, HelperHookRead>;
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

export type LLMTaskType =
  | 'generate_fast'
  | 'generate_standard'
  | 'generate_flow'
  | 'diagnose'
  | 'repair';

export interface LLMTaskRouteItemUpdate {
  task_type: LLMTaskType;
  llm_config_id?: number | null;
  timeout_seconds?: number | null;
  reasoning_effort?: ReasoningEffort | null;
  max_tokens?: number | null;
  temperature?: number | null;
}

export interface LLMTaskRoutesUpdateRequest {
  routes: LLMTaskRouteItemUpdate[];
}

export interface LLMTaskRouteRead {
  task_type: LLMTaskType;
  label: string;
  llm_config_id: number | null;
  timeout_seconds: number | null;
  reasoning_effort: ReasoningEffort | null;
  max_tokens: number | null;
  temperature: number | null;
  effective_config_id: number | null;
  effective_config_name: string;
  effective_provider: string;
  effective_model: string;
  effective_source: 'task_route' | 'db_default' | 'env_fallback';
  effective_timeout_seconds: number;
  effective_reasoning_effort: ReasoningEffort | null;
  effective_max_tokens: number | null;
  effective_temperature: number | null;
  updated_at: string | null;
}


export interface EnvironmentAuthTestRequest {
  env_id?: number | null;
  base_url?: string | null;
  verify_tls?: boolean | null;
  service_urls?: Record<string, string> | null;
  global_vars?: Record<string, unknown> | null;
  secret_vars?: Record<string, string> | null;
  auth_config?: EnvironmentAuthConfig | null;
  auth_profiles?: Record<string, EnvironmentAuthConfig>;
  data_sources?: Record<string, DataSourceConfig>;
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

export interface EnvironmentHelperTestRequest {
  env_id?: number | null;
  helper_name: string;
  helper_config?: HelperHookConfig | null;
  verify_tls?: boolean | null;
  global_vars?: Record<string, unknown> | null;
  secret_vars?: Record<string, string> | null;
  path?: string | null;
  query?: Record<string, unknown>;
  json_body?: unknown;
  extract?: HelperExtractRule[];
}

export interface EnvironmentHelperTestResponse {
  ok: boolean;
  helper_name: string;
  status_code?: number | null;
  duration_ms: number;
  response_bytes: number;
  extracted_vars: Record<string, { value: unknown; masked: boolean; source: string; length: number }>;
  error_msg?: string | null;
}
