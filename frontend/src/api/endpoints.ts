import { apiClient } from './client';
import type {
  EndpointRead,
  GenerateCasesRequest,
  GenerateCasesResponse,
  GenerateFlowRequest,
  GenerateFlowResponse,
  OpenAPIImportResult,
} from './types';

export interface ListEndpointsParams {
  method?: string;
  tag?: string;
  keyword?: string;
}

export async function importOpenApi(pid: number, file: File): Promise<OpenAPIImportResult> {
  const formData = new FormData();
  formData.append('file', file);
  const { data } = await apiClient.post<OpenAPIImportResult>(
    `/api/v1/projects/${pid}/openapi/import`,
    formData,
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
