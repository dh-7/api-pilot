import { apiClient } from './client';
import type {
  CaseResultRead,
  DiagnoseFailedRequest,
  DiagnoseRequest,
  RunBatchDiagnoseResponse,
  RunComparisonRead,
  TestRunDetailRead,
  TestRunRead,
  TestSuiteRunResponse,
} from './types';

export async function listProjectRuns(pid: number): Promise<TestRunRead[]> {
  const { data } = await apiClient.get<TestRunRead[]>(`/api/v1/projects/${pid}/runs`);
  return data;
}

export async function getRunDetail(rid: number): Promise<TestRunDetailRead> {
  const { data } = await apiClient.get<TestRunDetailRead>(`/api/v1/runs/${rid}`);
  return data;
}

export async function cancelRun(rid: number): Promise<TestRunRead> {
  const { data } = await apiClient.post<TestRunRead>(`/api/v1/runs/${rid}/cancel`);
  return data;
}

export async function rerunIncompleteRun(rid: number): Promise<TestSuiteRunResponse> {
  const { data } = await apiClient.post<TestSuiteRunResponse>(
    `/api/v1/runs/${rid}/rerun-incomplete`,
  );
  return data;
}

export async function compareRun(rid: number, baseRunId?: number): Promise<RunComparisonRead> {
  const params = baseRunId ? { base_run_id: baseRunId } : undefined;
  const { data } = await apiClient.get<RunComparisonRead>(`/api/v1/runs/${rid}/compare`, {
    params,
  });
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

export async function diagnoseRunFailedCases(
  rid: number,
  payload: DiagnoseFailedRequest = {},
): Promise<RunBatchDiagnoseResponse> {
  const { data } = await apiClient.post<RunBatchDiagnoseResponse>(
    `/api/v1/runs/${rid}/diagnose-failed`,
    payload,
    { timeout: 180000 },
  );
  return data;
}

export async function fetchRunJunitXml(rid: number): Promise<string> {
  const { data } = await apiClient.get<string>(`/api/v1/runs/${rid}/report/junit`, {
    responseType: 'text',
  });
  return data;
}

export async function fetchRunHtmlReport(rid: number): Promise<string> {
  const { data } = await apiClient.get<string>(`/api/v1/runs/${rid}/report/html`, {
    params: { download: true },
    responseType: 'text',
  });
  return data;
}
