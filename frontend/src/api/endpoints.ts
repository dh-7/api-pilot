import { apiClient, parseTotalCountHeader } from './client';
import type {
  CurlImportRequest,
  CurlImportResponse,
  EndpointCoverageReport,
  EndpointRead,
  GenerateCasesRequest,
  GenerateCasesResponse,
  GenerateFlowRequest,
  GenerateFlowResponse,
  HarImportResponse,
  OpenAPIDiffResult,
  OpenAPIImportResult,
  OpenAPIUrlDiffRequest,
  OpenAPIUrlImportRequest,
  PaginatedResult,
  PostmanImportResponse,
  ProjectCoverageReport,
} from './types';

export interface ListEndpointsParams {
  method?: string;
  tag?: string;
  keyword?: string;
}

export async function importOpenApi(
  pid: number,
  file: File,
  options: { sync_deprecated?: boolean; remove_deprecated?: boolean } = {},
): Promise<OpenAPIImportResult> {
  const formData = new FormData();
  formData.append('file', file);
  const { data } = await apiClient.post<OpenAPIImportResult>(
    `/api/v1/projects/${pid}/openapi/import`,
    formData,
    { params: options },
  );
  return data;
}

export async function importOpenApiUrl(
  pid: number,
  payload: OpenAPIUrlImportRequest,
): Promise<OpenAPIImportResult> {
  const { data } = await apiClient.post<OpenAPIImportResult>(
    `/api/v1/projects/${pid}/openapi/import-url`,
    payload,
  );
  return data;
}

export async function diffOpenApiFile(pid: number, file: File): Promise<OpenAPIDiffResult> {
  const formData = new FormData();
  formData.append('file', file);
  const { data } = await apiClient.post<OpenAPIDiffResult>(
    `/api/v1/projects/${pid}/openapi/diff`,
    formData,
  );
  return data;
}

export async function diffOpenApiUrl(
  pid: number,
  payload: OpenAPIUrlDiffRequest,
): Promise<OpenAPIDiffResult> {
  const { data } = await apiClient.post<OpenAPIDiffResult>(
    `/api/v1/projects/${pid}/openapi/diff-url`,
    payload,
  );
  return data;
}

export async function importCurlCommand(
  pid: number,
  payload: CurlImportRequest,
): Promise<CurlImportResponse> {
  const { data } = await apiClient.post<CurlImportResponse>(
    `/api/v1/projects/${pid}/import/curl`,
    payload,
  );
  return data;
}

export async function importPostmanCollection(
  pid: number,
  file: File,
  options: { create_endpoints?: boolean; create_suite?: boolean; suite_name?: string } = {},
): Promise<PostmanImportResponse> {
  const formData = new FormData();
  formData.append('file', file);
  const { data } = await apiClient.post<PostmanImportResponse>(
    `/api/v1/projects/${pid}/import/postman`,
    formData,
    { params: options },
  );
  return data;
}

export async function importHarArchive(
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
): Promise<HarImportResponse> {
  const formData = new FormData();
  formData.append('file', file);
  const { data } = await apiClient.post<HarImportResponse>(
    `/api/v1/projects/${pid}/import/har`,
    formData,
    { params: options },
  );
  return data;
}

export async function listEndpoints(
  pid: number,
  params: ListEndpointsParams = {},
): Promise<EndpointRead[]> {
  const query: Record<string, string> = {};
  if (params.method?.trim()) {
    query.method = params.method.trim();
  }
  if (params.tag?.trim()) {
    query.tag = params.tag.trim();
  }
  if (params.keyword?.trim()) {
    query.keyword = params.keyword.trim();
  }
  const { data } = await apiClient.get<EndpointRead[]>(`/api/v1/projects/${pid}/endpoints`, {
    params: query,
  });
  return data;
}

export async function listEndpointsPaged(
  pid: number,
  params: ListEndpointsParams & { limit: number; offset: number },
): Promise<PaginatedResult<EndpointRead>> {
  const query: Record<string, unknown> = {
    limit: params.limit,
    offset: params.offset,
  };
  if (params.method?.trim()) {
    query.method = params.method.trim();
  }
  if (params.tag?.trim()) {
    query.tag = params.tag.trim();
  }
  if (params.keyword?.trim()) {
    query.keyword = params.keyword.trim();
  }
  const resp = await apiClient.get<EndpointRead[]>(`/api/v1/projects/${pid}/endpoints`, {
    params: query,
  });
  return {
    items: resp.data,
    total: parseTotalCountHeader(resp.headers, resp.data.length),
  };
}

export async function generateCasesForEndpoint(
  eid: number,
  payload: GenerateCasesRequest,
): Promise<GenerateCasesResponse> {
  const { data } = await apiClient.post<GenerateCasesResponse>(
    `/api/v1/endpoints/${eid}/generate-cases`,
    payload,
    { timeout: 120000 },
  );
  return data;
}

export async function generateFlowForProject(
  pid: number,
  payload: GenerateFlowRequest,
): Promise<GenerateFlowResponse> {
  const { data } = await apiClient.post<GenerateFlowResponse>(
    `/api/v1/projects/${pid}/generate-flow`,
    payload,
    { timeout: 180000 },
  );
  return data;
}

export async function getProjectCoverage(pid: number): Promise<ProjectCoverageReport> {
  const { data } = await apiClient.get<ProjectCoverageReport>(`/api/v1/projects/${pid}/coverage`);
  return data;
}

export async function getEndpointCoveragePreview(eid: number): Promise<EndpointCoverageReport> {
  const { data } = await apiClient.get<EndpointCoverageReport>(
    `/api/v1/endpoints/${eid}/coverage-preview`,
  );
  return data;
}
