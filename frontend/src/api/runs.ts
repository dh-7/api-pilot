import { apiClient, parseTotalCountHeader } from './client';
import type {
  AiGenerationJobRead,
  CaseResultRead,
  DiagnoseFailedRequest,
  DiagnoseRequest,
  PaginatedResult,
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

export async function listProjectRunsPaged(
  pid: number,
  options: { limit: number; offset: number },
): Promise<PaginatedResult<TestRunRead>> {
  const resp = await apiClient.get<TestRunRead[]>(`/api/v1/projects/${pid}/runs`, {
    params: { limit: options.limit, offset: options.offset },
  });
  return {
    items: resp.data,
    total: parseTotalCountHeader(resp.headers, resp.data.length),
  };
}

export async function getRunDetail(
  rid: number,
  options: { includeResults?: boolean } = {},
): Promise<TestRunDetailRead> {
  const params =
    options.includeResults === undefined
      ? undefined
      : { include_results: options.includeResults };
  const { data } = await apiClient.get<TestRunDetailRead>(`/api/v1/runs/${rid}`, { params });
  return data;
}

export async function listRunCaseResults(
  rid: number,
  options: {
    status?: string;
    diagnosisCategory?: string;
    keyword?: string;
    includePayload?: boolean;
    limit?: number;
    offset?: number;
  } = {},
): Promise<PaginatedResult<CaseResultRead>> {
  const resp = await apiClient.get<CaseResultRead[]>(`/api/v1/runs/${rid}/case-results`, {
    params: {
      status: options.status || undefined,
      diagnosis_category: options.diagnosisCategory || undefined,
      keyword: options.keyword || undefined,
      include_payload: options.includePayload ?? false,
      limit: options.limit ?? 50,
      offset: options.offset ?? 0,
    },
  });
  return {
    items: resp.data,
    total: parseTotalCountHeader(resp.headers, resp.data.length),
  };
}

export async function getCaseResultDetail(crid: number): Promise<CaseResultRead> {
  const { data } = await apiClient.get<CaseResultRead>(`/api/v1/case-results/${crid}`);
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

export async function diagnoseRunFailedCasesAsync(
  rid: number,
  payload: DiagnoseFailedRequest = {},
): Promise<AiGenerationJobRead> {
  const { data } = await apiClient.post<AiGenerationJobRead>(
    `/api/v1/runs/${rid}/diagnose-failed/async`,
    payload,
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
