import { apiClient } from './client';
import type { CaseResultRead, DiagnoseRequest, TestRunDetailRead, TestRunRead } from './types';

export async function listProjectRuns(pid: number): Promise<TestRunRead[]> {
  const { data } = await apiClient.get<TestRunRead[]>(`/api/v1/projects/${pid}/runs`);
  return data;
}

export async function getRunDetail(rid: number): Promise<TestRunDetailRead> {
  const { data } = await apiClient.get<TestRunDetailRead>(`/api/v1/runs/${rid}`);
  return data;
}

export async function diagnoseCaseResult(
  crid: number,
  payload: DiagnoseRequest = {},
): Promise<CaseResultRead> {
  const { data } = await apiClient.post<CaseResultRead>(
    `/api/v1/case-results/${crid}/diagnose`,
    payload,
    { timeout: 120000 },
  );
  return data;
}
