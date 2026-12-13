import { apiClient } from './client';
import type {
  CaseReviewStatus,
  DeleteResponse,
  TestCaseBatchReviewRequest,
  TestCaseBatchReviewResponse,
  TestCaseCreate,
  TestCaseRead,
  TestCaseUpdate,
  TestCaseYamlImportResult,
} from './types';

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
