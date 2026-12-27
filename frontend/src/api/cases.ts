import { deleteJson, getJson, getPaged, postJson, postUpload, putJson } from './client';
import type {
  CaseDebugRequest,
  CaseDebugResponse,
  CaseModuleSummary,
  CaseReviewStatus,
  CaseType,
  DeleteResponse,
  DraftTriageRequest,
  DraftTriageResponse,
  ExportPytestCasesRequest,
  PaginatedResult,
  TestCaseBatchDeleteRequest,
  TestCaseBatchDeleteResponse,
  TestCaseBatchReviewRequest,
  TestCaseBatchReviewResponse,
  TestCaseBatchUpdateRequest,
  TestCaseBatchUpdateResponse,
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
}

export function listCasesPaged(
  pid: number,
  options: ListCasesPagedParams,
): Promise<PaginatedResult<TestCaseRead>> {
  const params: Record<string, unknown> = { limit: options.limit, offset: options.offset };
  if (options.endpointId) params.endpoint_id = options.endpointId;
  if (options.module?.trim()) params.module = options.module.trim();
  if (options.modulePrefix) params.module_prefix = true;
  if (options.ids && options.ids.length > 0) params.ids = options.ids.join(',');
  if (options.caseType) params.case_type = options.caseType;
  if (options.reviewStatus) params.review_status = options.reviewStatus;
  if (options.keyword?.trim()) params.keyword = options.keyword.trim();
  return getPaged<TestCaseRead>(`/api/v1/projects/${pid}/cases`, params);
}

const MAX_CASE_IDS_BATCH = 200;

export async function listCasesByIds(pid: number, ids: number[]): Promise<TestCaseRead[]> {
  const uniqueIds = Array.from(
    new Set(ids.filter((id) => Number.isInteger(id) && id >= 1 && id <= 2_147_483_647)),
  );
  if (uniqueIds.length === 0) return [];
  const chunks: number[][] = [];
  for (let i = 0; i < uniqueIds.length; i += MAX_CASE_IDS_BATCH) {
    chunks.push(uniqueIds.slice(i, i + MAX_CASE_IDS_BATCH));
  }
  const results = await Promise.all(
    chunks.map((chunk) => listCasesPaged(pid, { ids: chunk, limit: chunk.length, offset: 0 })),
  );
  return results.flatMap((res) => res.items);
}

export const batchReviewCases = (pid: number, payload: TestCaseBatchReviewRequest) =>
  postJson<TestCaseBatchReviewResponse>(`/api/v1/projects/${pid}/cases/batch-review`, payload);

export const createCase = (pid: number, payload: TestCaseCreate) =>
  postJson<TestCaseRead>(`/api/v1/projects/${pid}/cases`, payload);

export const updateCase = (cid: number, payload: TestCaseUpdate) =>
  putJson<TestCaseRead>(`/api/v1/cases/${cid}`, payload);

export const deleteCase = (cid: number) => deleteJson<DeleteResponse>(`/api/v1/cases/${cid}`);

export const getCaseYaml = (cid: number) =>
  getJson<string>(`/api/v1/cases/${cid}/yaml`, { responseType: 'text' });

export const exportProjectCasesYaml = (pid: number) =>
  getJson<string>(`/api/v1/projects/${pid}/cases/export-yaml`, { responseType: 'text' });

export const importProjectCasesYaml = (pid: number, file: File) =>
  postUpload<TestCaseYamlImportResult>(`/api/v1/projects/${pid}/cases/import-yaml`, file);

export const listCaseModules = (pid: number) =>
  getJson<CaseModuleSummary[]>(`/api/v1/projects/${pid}/cases/modules`);

export const cloneCase = (cid: number) => postJson<TestCaseRead>(`/api/v1/cases/${cid}/clone`);

export const debugCase = (pid: number, payload: CaseDebugRequest) =>
  postJson<CaseDebugResponse>(`/api/v1/projects/${pid}/cases/debug`, payload, { timeout: 65000 });

export const batchDeleteCases = (pid: number, payload: TestCaseBatchDeleteRequest) =>
  postJson<TestCaseBatchDeleteResponse>(`/api/v1/projects/${pid}/cases/batch-delete`, payload);

export const batchUpdateCases = (pid: number, payload: TestCaseBatchUpdateRequest) =>
  postJson<TestCaseBatchUpdateResponse>(`/api/v1/projects/${pid}/cases/batch-update`, payload);

export const exportCasesPytest = (pid: number, payload: ExportPytestCasesRequest) =>
  postJson<Blob>(`/api/v1/projects/${pid}/cases/export-pytest`, payload, { responseType: 'blob' });

export const triageDraftCases = (pid: number, payload: DraftTriageRequest) =>
  postJson<DraftTriageResponse>(`/api/v1/projects/${pid}/cases/triage-trial`, payload, {
    timeout: 130000,
  });
