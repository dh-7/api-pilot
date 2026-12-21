import { deleteJson, getJson, getPaged, postJson, postUpload, putJson } from './client';
import type {
  DeleteResponse,
  TestSuiteCreate,
  TestSuiteRead,
  TestSuiteRunRequest,
  TestSuiteRunResponse,
  TestSuiteUpdate,
  TestSuiteYamlImportResult,
} from './types';

export const listSuitesPaged = (pid: number, options: { limit: number; offset: number }) =>
  getPaged<TestSuiteRead>(`/api/v1/projects/${pid}/suites`, {
    limit: options.limit,
    offset: options.offset,
  });

export const getSuite = (sid: number) => getJson<TestSuiteRead>(`/api/v1/suites/${sid}`);

export const createSuite = (pid: number, payload: TestSuiteCreate) =>
  postJson<TestSuiteRead>(`/api/v1/projects/${pid}/suites`, payload);

export const updateSuite = (sid: number, payload: TestSuiteUpdate) =>
  putJson<TestSuiteRead>(`/api/v1/suites/${sid}`, payload);

export const deleteSuite = (sid: number) => deleteJson<DeleteResponse>(`/api/v1/suites/${sid}`);

export const exportSuitesYaml = (pid: number) =>
  getJson<string>(`/api/v1/projects/${pid}/suites/export-yaml`, { responseType: 'text' });

export const importSuitesYaml = (pid: number, file: File) =>
  postUpload<TestSuiteYamlImportResult>(`/api/v1/projects/${pid}/suites/import-yaml`, file);

export const runSuite = (sid: number, payload: TestSuiteRunRequest) =>
  postJson<TestSuiteRunResponse>(`/api/v1/suites/${sid}/run`, payload);

export const exportSuitePytest = (sid: number, envId?: number | null) =>
  getJson<Blob>(`/api/v1/suites/${sid}/export-pytest`, {
    params: envId ? { env_id: envId } : undefined,
    responseType: 'blob',
  });
