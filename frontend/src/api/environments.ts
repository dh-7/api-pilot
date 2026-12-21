import { deleteJson, getJson, postJson, postUpload, putJson } from './client';
import type {
  DeleteResponse,
  EnvironmentAuthTestRequest,
  EnvironmentAuthTestResponse,
  EnvironmentCreate,
  EnvironmentRead,
  EnvironmentUpdate,
  EnvironmentYamlImportResult,
} from './types';

export const listEnvironments = (pid: number) =>
  getJson<EnvironmentRead[]>(`/api/v1/projects/${pid}/environments`);

export const createEnvironment = (pid: number, payload: EnvironmentCreate) =>
  postJson<EnvironmentRead>(`/api/v1/projects/${pid}/environments`, payload);

export const updateEnvironment = (pid: number, eid: number, payload: EnvironmentUpdate) =>
  putJson<EnvironmentRead>(`/api/v1/projects/${pid}/environments/${eid}`, payload);

export const deleteEnvironment = (pid: number, eid: number) =>
  deleteJson<DeleteResponse>(`/api/v1/projects/${pid}/environments/${eid}`);

export const exportEnvironmentsYaml = (pid: number, maskSecrets = false) =>
  getJson<string>(`/api/v1/projects/${pid}/environments/export-yaml`, {
    params: { mask_secrets: maskSecrets },
    responseType: 'text',
  });

export const importEnvironmentsYaml = (pid: number, file: File) =>
  postUpload<EnvironmentYamlImportResult>(`/api/v1/projects/${pid}/environments/import-yaml`, file);

export const testEnvironmentAuth = (pid: number, payload: EnvironmentAuthTestRequest) =>
  postJson<EnvironmentAuthTestResponse>(`/api/v1/projects/${pid}/environments/test-auth`, payload, {
    timeout: 65000,
  });
