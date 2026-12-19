import { apiClient, parseTotalCountHeader } from './client';
import type {
  DeleteResponse,
  PaginatedResult,
  TestSuiteCreate,
  TestSuiteRead,
  TestSuiteRunRequest,
  TestSuiteRunResponse,
  TestSuiteUpdate,
  TestSuiteYamlImportResult,
} from './types';

export async function listSuites(pid: number): Promise<TestSuiteRead[]> {
  const { data } = await apiClient.get<TestSuiteRead[]>(`/api/v1/projects/${pid}/suites`);
  return data;
}

export async function listSuitesPaged(
  pid: number,
  options: { limit: number; offset: number },
): Promise<PaginatedResult<TestSuiteRead>> {
  const resp = await apiClient.get<TestSuiteRead[]>(`/api/v1/projects/${pid}/suites`, {
    params: { limit: options.limit, offset: options.offset },
  });
  return {
    items: resp.data,
    total: parseTotalCountHeader(resp.headers, resp.data.length),
  };
}

export async function getSuite(sid: number): Promise<TestSuiteRead> {
  const { data } = await apiClient.get<TestSuiteRead>(`/api/v1/suites/${sid}`);
  return data;
}

export async function createSuite(pid: number, payload: TestSuiteCreate): Promise<TestSuiteRead> {
  const { data } = await apiClient.post<TestSuiteRead>(`/api/v1/projects/${pid}/suites`, payload);
  return data;
}

export async function updateSuite(sid: number, payload: TestSuiteUpdate): Promise<TestSuiteRead> {
  const { data } = await apiClient.put<TestSuiteRead>(`/api/v1/suites/${sid}`, payload);
  return data;
}

export async function deleteSuite(sid: number): Promise<DeleteResponse> {
  const { data } = await apiClient.delete<DeleteResponse>(`/api/v1/suites/${sid}`);
  return data;
}

export async function exportSuitesYaml(pid: number): Promise<string> {
  const { data } = await apiClient.get<string>(`/api/v1/projects/${pid}/suites/export-yaml`, {
    responseType: 'text',
  });
  return data;
}

export async function importSuitesYaml(
  pid: number,
  file: File,
): Promise<TestSuiteYamlImportResult> {
  const formData = new FormData();
  formData.append('file', file);
  const { data } = await apiClient.post<TestSuiteYamlImportResult>(
    `/api/v1/projects/${pid}/suites/import-yaml`,
    formData,
  );
  return data;
}

export async function runSuite(
  sid: number,
  payload: TestSuiteRunRequest,
): Promise<TestSuiteRunResponse> {
  const { data } = await apiClient.post<TestSuiteRunResponse>(`/api/v1/suites/${sid}/run`, payload);
  return data;
}

export async function exportSuitePytest(sid: number, envId?: number | null): Promise<Blob> {
  const { data } = await apiClient.get<Blob>(`/api/v1/suites/${sid}/export-pytest`, {
    params: envId ? { env_id: envId } : undefined,
    responseType: 'blob',
  });
  return data;
}
