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
  modulePrefix?: boolean;
  ids?: number[];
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
  if (options.modulePrefix) {
    params.module_prefix = true;
  }
  if (options.ids && options.ids.length > 0) {
    params.ids = options.ids.join(',');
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

const MAX_CASE_IDS_BATCH = 200;

export async function listCasesByIds(pid: number, ids: number[]): Promise<TestCaseRead[]> {
  const uniqueIds = Array.from(
    new Set(ids.filter((id) => Number.isInteger(id) && id >= 1 && id <= 2_147_483_647)),
  );
  if (uniqueIds.length === 0) {
    return [];
  }
  const chunks: number[][] = [];
  for (let i = 0; i < uniqueIds.length; i += MAX_CASE_IDS_BATCH) {
    chunks.push(uniqueIds.slice(i, i + MAX_CASE_IDS_BATCH));
  }
  const results = await Promise.all(
    chunks.map((chunk) =>
      listCasesPaged(pid, {
        ids: chunk,
        limit: chunk.length,
        offset: 0,
        hydrateYaml: false,
      }),
    ),
  );
  return results.flatMap((res) => res.items);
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
