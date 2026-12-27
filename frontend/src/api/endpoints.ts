import { getJson, getPaged, postJson, postUpload, putJson } from './client';
import type {
  CurlImportRequest,
  CurlImportResponse,
  DomainContextSpec,
  EndpointCoverageReport,
  EndpointDomainContextRead,
  EndpointRead,
  GraphQLTextDiffRequest,
  GraphQLTextImportRequest,
  GraphQLUrlImportRequest,
  HarImportResponse,
  OpenAPIDiffResult,
  OpenAPIImportResult,
  OpenAPIUrlDiffRequest,
  OpenAPIUrlImportRequest,
  PostmanImportResponse,
  ProjectCoverageReport,
} from './types';

export interface ListEndpointsParams {
  method?: string;
  tag?: string;
  keyword?: string;
}

const buildEndpointQuery = (params: ListEndpointsParams = {}, extra?: Record<string, unknown>) => {
  const query: Record<string, unknown> = { ...extra };
  if (params.method?.trim()) query.method = params.method.trim();
  if (params.tag?.trim()) query.tag = params.tag.trim();
  if (params.keyword?.trim()) query.keyword = params.keyword.trim();
  return query;
};

export const importOpenApi = (
  pid: number,
  file: File,
  options: { sync_deprecated?: boolean; remove_deprecated?: boolean } = {},
) => postUpload<OpenAPIImportResult>(`/api/v1/projects/${pid}/openapi/import`, file, { params: options });

export const importOpenApiUrl = (pid: number, payload: OpenAPIUrlImportRequest) =>
  postJson<OpenAPIImportResult>(`/api/v1/projects/${pid}/openapi/import-url`, payload);

export const diffOpenApiUrl = (pid: number, payload: OpenAPIUrlDiffRequest) =>
  postJson<OpenAPIDiffResult>(`/api/v1/projects/${pid}/openapi/diff-url`, payload);

export const importGraphQLFile = (
  pid: number,
  file: File,
  options: { endpoint_path?: string; sync_deprecated?: boolean; remove_deprecated?: boolean } = {},
) => postUpload<OpenAPIImportResult>(`/api/v1/projects/${pid}/graphql/import`, file, { params: options });

export const importGraphQLText = (pid: number, payload: GraphQLTextImportRequest) =>
  postJson<OpenAPIImportResult>(`/api/v1/projects/${pid}/graphql/import-text`, payload);

export const importGraphQLUrl = (pid: number, payload: GraphQLUrlImportRequest) =>
  postJson<OpenAPIImportResult>(`/api/v1/projects/${pid}/graphql/import-url`, payload);

export const diffGraphQLFile = (
  pid: number,
  file: File,
  options: { endpoint_path?: string } = {},
) => postUpload<OpenAPIDiffResult>(`/api/v1/projects/${pid}/graphql/diff`, file, { params: options });

export const diffGraphQLText = (pid: number, payload: GraphQLTextDiffRequest) =>
  postJson<OpenAPIDiffResult>(`/api/v1/projects/${pid}/graphql/diff-text`, payload);

export const importCurlCommand = (pid: number, payload: CurlImportRequest) =>
  postJson<CurlImportResponse>(`/api/v1/projects/${pid}/import/curl`, payload);

export const importPostmanCollection = (
  pid: number,
  file: File,
  options: { create_endpoints?: boolean; create_suite?: boolean; suite_name?: string } = {},
) =>
  postUpload<PostmanImportResponse>(`/api/v1/projects/${pid}/import/postman`, file, {
    params: options,
  });

export const importHarArchive = (
  pid: number,
  file: File,
  options: {
    host_filter?: string;
    path_prefix?: string;
    create_endpoints?: boolean;
    create_suite?: boolean;
    suite_name?: string;
    max_entries?: number;
  } = {},
) =>
  postUpload<HarImportResponse>(`/api/v1/projects/${pid}/import/har`, file, { params: options });

export const listEndpoints = (pid: number, params: ListEndpointsParams = {}) =>
  getJson<EndpointRead[]>(`/api/v1/projects/${pid}/endpoints`, {
    params: buildEndpointQuery(params),
  });

export const listEndpointsPaged = (
  pid: number,
  params: ListEndpointsParams & { limit: number; offset: number },
) =>
  getPaged<EndpointRead>(
    `/api/v1/projects/${pid}/endpoints`,
    buildEndpointQuery(params, { limit: params.limit, offset: params.offset }),
  );

export const getProjectCoverage = (pid: number) =>
  getJson<ProjectCoverageReport>(`/api/v1/projects/${pid}/coverage`);

export const getEndpointCoveragePreview = (eid: number) =>
  getJson<EndpointCoverageReport>(`/api/v1/endpoints/${eid}/coverage-preview`);

export const getEndpointDomainContext = (eid: number) =>
  getJson<EndpointDomainContextRead>(`/api/v1/endpoints/${eid}/domain-context`);

export const updateEndpointDomainContext = (eid: number, payload: DomainContextSpec) =>
  putJson<EndpointDomainContextRead>(`/api/v1/endpoints/${eid}/domain-context`, payload);
