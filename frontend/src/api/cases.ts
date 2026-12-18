import { apiClient, parseTotalCountHeader } from './client';
import type {
  CaseDebugRequest,
  CaseDebugResponse,
  CaseModuleSummary,
  CaseReviewStatus,
  CaseType,
  DeleteResponse,
  PaginatedResult,
  TestCaseBatchReviewRequest,
  TestCaseBatchReviewResponse,
  TestCaseCreate,
  TestCaseRead,
  TestCaseUpdate,
  TestCaseYamlImportResult,
} from './types';

export interface ListCasesPagedParams {
  endpointId?: number | null;
  module?: string | null;
  caseType?: CaseType | string | null;
  reviewStatus?: CaseReviewStatus | null;
  keyword?: string | null;
  limit: number;
  offset: number;
  hydrateYaml?: boolean;
}

export async function listCasesPaged(
  pid: number,
  options: ListCasesPagedParams,
): Promise<PaginatedResult<TestCaseRead>> {
  const params: Record<string, unknown> = {
    limit: options.limit,
    offset: options.offset,
    hydrate_yaml: options.hydrateYaml ?? false,
  };
  if (options.endpointId) {
    params.endpoint_id = options.endpointId;
  }
  if (options.module?.trim()) {
    params.module = options.module.trim();
  }
  if (options.caseType) {
    params.case_type = options.caseType;
  }
  if (options.reviewStatus) {
    params.review_status = options.reviewStatus;
  }
  if (options.keyword?.trim()) {
    params.keyword = options.keyword.trim();
  }
  const resp = await apiClient.get<TestCaseRead[]>(`/api/v1/projects/${pid}/cases`, { params });
  return {
    items: resp.data,
    total: parseTotalCountHeader(resp.headers, resp.data.length),
  };
}

export async function listCases(
  pid: number,
  endpointId?: number | null,
  reviewStatus?: CaseReviewStatus | null,
): Promise<TestCaseRead[]> {
  const params: Record<string, unknown> = {};
  if (endpointId) {
    params.endpoint_id = endpointId;
  }
  if (reviewStatus) {
    params.review_status = reviewStatus;
  }
  const { data } = await apiClient.get<TestCaseRead[]>(`/api/v1/projects/${pid}/cases`, {
    params: Object.keys(params).length > 0 ? params : undefined,
  });
  return data;
}

export async function batchReviewCases(
  pid: number,
  payload: TestCaseBatchReviewRequest,
): Promise<TestCaseBatchReviewResponse> {
  const { data } = await apiClient.post<TestCaseBatchReviewResponse>(
    `/api/v1/projects/${pid}/cases/batch-review`,
    payload,
  );
  return data;
}

export async function getCase(cid: number): Promise<TestCaseRead> {
  const { data } = await apiClient.get<TestCaseRead>(`/api/v1/cases/${cid}`);
  return data;
}

export async function createCase(pid: number, payload: TestCaseCreate): Promise<TestCaseRead> {
  const { data } = await apiClient.post<TestCaseRead>(`/api/v1/projects/${pid}/cases`, payload);
  return data;
}

export async function updateCase(cid: number, payload: TestCaseUpdate): Promise<TestCaseRead> {
  const { data } = await apiClient.put<TestCaseRead>(`/api/v1/cases/${cid}`, payload);
  return data;
}

export async function deleteCase(cid: number): Promise<DeleteResponse> {
  const { data } = await apiClient.delete<DeleteResponse>(`/api/v1/cases/${cid}`);
  return data;
}

export async function getCaseYaml(cid: number): Promise<string> {
  const { data } = await apiClient.get<string>(`/api/v1/cases/${cid}/yaml`, {
    responseType: 'text',
  });
  return data;
}

export async function exportProjectCasesYaml(pid: number): Promise<string> {
  const { data } = await apiClient.get<string>(`/api/v1/projects/${pid}/cases/export-yaml`, {
    responseType: 'text',
  });
  return data;
}

export async function importProjectCasesYaml(
  pid: number,
  file: File,
): Promise<TestCaseYamlImportResult> {
  const formData = new FormData();
  formData.append('file', file);
  const { data } = await apiClient.post<TestCaseYamlImportResult>(
    `/api/v1/projects/${pid}/cases/import-yaml`,
    formData,
  );
  return data;
}

export async function listCaseModules(pid: number): Promise<CaseModuleSummary[]> {
  const { data } = await apiClient.get<CaseModuleSummary[]>(
    `/api/v1/projects/${pid}/cases/modules`,
  );
  return data;
}

export async function cloneCase(cid: number): Promise<TestCaseRead> {
  const { data } = await apiClient.post<TestCaseRead>(`/api/v1/cases/${cid}/clone`);
  return data;
}

export async function debugCase(
  pid: number,
  payload: CaseDebugRequest,
): Promise<CaseDebugResponse> {
  const { data } = await apiClient.post<CaseDebugResponse>(
    `/api/v1/projects/${pid}/cases/debug`,
    payload,
    { timeout: 65000 },
  );
  return data;
}
