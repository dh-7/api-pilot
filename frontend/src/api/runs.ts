import { getJson, getPaged, postJson } from './client';
import type {
  AiGenerationJobRead,
  CaseResultRead,
  DiagnoseFailedRequest,
  DiagnoseRequest,
  RunComparisonRead,
  TestRunDetailRead,
  TestRunRead,
  TestSuiteRunResponse,
} from './types';

export const listProjectRunsPaged = (pid: number, options: { limit: number; offset: number }) =>
  getPaged<TestRunRead>(`/api/v1/projects/${pid}/runs`, {
    limit: options.limit,
    offset: options.offset,
  });

export const getRunDetail = (rid: number, options: { includeResults?: boolean } = {}) =>
  getJson<TestRunDetailRead>(`/api/v1/runs/${rid}`, {
    params:
      options.includeResults === undefined
        ? undefined
        : { include_results: options.includeResults },
  });

export const listRunCaseResults = (
  rid: number,
  options: {
    status?: string;
    diagnosisCategory?: string;
    keyword?: string;
    includePayload?: boolean;
    limit?: number;
    offset?: number;
  } = {},
) =>
  getPaged<CaseResultRead>(`/api/v1/runs/${rid}/case-results`, {
    status: options.status || undefined,
    diagnosis_category: options.diagnosisCategory || undefined,
    keyword: options.keyword || undefined,
    include_payload: options.includePayload ?? false,
    limit: options.limit ?? 50,
    offset: options.offset ?? 0,
  });

export const getCaseResultDetail = (crid: number) =>
  getJson<CaseResultRead>(`/api/v1/case-results/${crid}`);

export const cancelRun = (rid: number) => postJson<TestRunRead>(`/api/v1/runs/${rid}/cancel`);

export const rerunIncompleteRun = (rid: number) =>
  postJson<TestSuiteRunResponse>(`/api/v1/runs/${rid}/rerun-incomplete`);

export const compareRun = (rid: number, baseRunId?: number) =>
  getJson<RunComparisonRead>(`/api/v1/runs/${rid}/compare`, {
    params: baseRunId ? { base_run_id: baseRunId } : undefined,
  });

export const diagnoseCaseResult = (crid: number, payload: DiagnoseRequest = {}) =>
  postJson<CaseResultRead>(`/api/v1/case-results/${crid}/diagnose`, payload, { timeout: 120000 });

export const diagnoseRunFailedCasesAsync = (rid: number, payload: DiagnoseFailedRequest = {}) =>
  postJson<AiGenerationJobRead>(`/api/v1/runs/${rid}/diagnose-failed/async`, payload);

export const fetchRunJunitXml = (rid: number) =>
  getJson<string>(`/api/v1/runs/${rid}/report/junit`, { responseType: 'text' });

export const fetchRunHtmlReport = (rid: number) =>
  getJson<string>(`/api/v1/runs/${rid}/report/html`, {
    params: { download: true },
    responseType: 'text',
  });
