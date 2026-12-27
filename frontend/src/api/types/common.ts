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
  | 'jsonpath_in'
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
  | 'repeat_consistent_jsonpath'
  | 'ttfb_lt'
  | 'sse_event_count_gte'
  | 'sse_any_data_contains'
  | 'sse_concat_contains'
  | 'sse_last_jsonpath_eq'
  | 'ws_message_count_gte'
  | 'ws_any_message_contains'
  | 'ws_last_jsonpath_eq'
  | 'ws_close_code_eq'
  | 'var_eq'
  | 'var_contains'
  | 'var_jsonpath_eq';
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


export interface PaginatedResult<T> {
  items: T[];
  total: number;
}
