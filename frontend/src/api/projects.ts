import { apiClient } from './client';
import type {
  DeleteResponse,
  ProjectBundleImportResult,
  ProjectCreate,
  ProjectRead,
  ProjectUpdate,
} from './types';

export async function listProjects(): Promise<ProjectRead[]> {
  const { data } = await apiClient.get<ProjectRead[]>('/api/v1/projects');
  return data;
}

export async function getProject(pid: number): Promise<ProjectRead> {
  const { data } = await apiClient.get<ProjectRead>(`/api/v1/projects/${pid}`);
  return data;
}

export async function createProject(payload: ProjectCreate): Promise<ProjectRead> {
  const { data } = await apiClient.post<ProjectRead>('/api/v1/projects', payload);
  return data;
}

export async function updateProject(pid: number, payload: ProjectUpdate): Promise<ProjectRead> {
  const { data } = await apiClient.put<ProjectRead>(`/api/v1/projects/${pid}`, payload);
  return data;
}

export async function deleteProject(pid: number): Promise<DeleteResponse> {
  const { data } = await apiClient.delete<DeleteResponse>(`/api/v1/projects/${pid}`);
  return data;
}

export async function exportProjectBundle(pid: number, maskSecrets = false): Promise<string> {
  const { data } = await apiClient.get<string>(`/api/v1/projects/${pid}/export-bundle`, {
    params: { mask_secrets: maskSecrets },
    responseType: 'text',
  });
  return data;
}

export async function importProjectBundle(file: File): Promise<ProjectBundleImportResult> {
  const formData = new FormData();
  formData.append('file', file);
  const { data } = await apiClient.post<ProjectBundleImportResult>(
    '/api/v1/projects/import-bundle',
    formData,
  );
  return data;
}
