import type { TestCaseRead } from './case';
import type { DomainContextSpec } from './project';
import type { TestSuiteRead } from './run';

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
  domain_context?: DomainContextSpec;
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

export interface GraphQLTextImportRequest {
  schema_text: string;
  endpoint_path?: string;
  sync_deprecated?: boolean;
  remove_deprecated?: boolean;
}

export interface GraphQLTextDiffRequest {
  schema_text: string;
  endpoint_path?: string;
}

export interface GraphQLUrlImportRequest {
  url: string;
  endpoint_path?: string | null;
  headers?: Record<string, string>;
  timeout_seconds?: number;
  sync_deprecated?: boolean;
  remove_deprecated?: boolean;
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


export interface MockTokenRead {
  project_id: number;
  has_active_token: boolean;
  token_prefix: string | null;
  created_at: string | null;
  last_used_at: string | null;
  header_name: string;
  anonymous_allowed: boolean;
}

export interface MockTokenRotateResponse {
  project_id: number;
  mock_token: string;
  token_prefix: string;
  created_at: string;
  header_name: string;
  anonymous_allowed: boolean;
}
