import { apiClient } from './client';
import type {
  DeleteResponse,
  EnvironmentAuthTestRequest,
  EnvironmentAuthTestResponse,
  EnvironmentCreate,
  EnvironmentRead,
  EnvironmentUpdate,
  EnvironmentYamlImportResult,
} from './types';

export async function listEnvironments(pid: number): Promise<EnvironmentRead[]> {
  const { data } = await apiClient.get<EnvironmentRead[]>(`/api/v1/projects/${pid}/environments`);
  return data;
}

export async function createEnvironment(
  pid: number,
  payload: EnvironmentCreate,
): Promise<EnvironmentRead> {
  const { data } = await apiClient.post<EnvironmentRead>(
    `/api/v1/projects/${pid}/environments`,
    payload,
  );
  return data;
}

export async function updateEnvironment(
  pid: number,
  eid: number,
  payload: EnvironmentUpdate,
): Promise<EnvironmentRead> {
  const { data } = await apiClient.put<EnvironmentRead>(
    `/api/v1/projects/${pid}/environments/${eid}`,
    payload,
  );
  return data;
}

export async function deleteEnvironment(pid: number, eid: number): Promise<DeleteResponse> {
  const { data } = await apiClient.delete<DeleteResponse>(
    `/api/v1/projects/${pid}/environments/${eid}`,
  );
  return data;
}

export async function exportEnvironmentsYaml(pid: number, maskSecrets = false): Promise<string> {
  const { data } = await apiClient.get<string>(
    `/api/v1/projects/${pid}/environments/export-yaml`,
    {
      params: { mask_secrets: maskSecrets },
      responseType: 'text',
    },
  );
  return data;
}

export async function importEnvironmentsYaml(
  pid: number,
  file: File,
): Promise<EnvironmentYamlImportResult> {
  const formData = new FormData();
  formData.append('file', file);
  const { data } = await apiClient.post<EnvironmentYamlImportResult>(
    `/api/v1/projects/${pid}/environments/import-yaml`,
    formData,
  );
  return data;
}

export async function testEnvironmentAuth(
  pid: number,
  payload: EnvironmentAuthTestRequest,
): Promise<EnvironmentAuthTestResponse> {
  const { data } = await apiClient.post<EnvironmentAuthTestResponse>(
    `/api/v1/projects/${pid}/environments/test-auth`,
    payload,
    { timeout: 65000 },
  );
  return data;
}
