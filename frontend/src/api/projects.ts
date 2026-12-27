import { deleteJson, getJson, postJson, postUpload, putJson } from './client';
import type {
  DeleteResponse,
  DomainContextSpec,
  ProjectBundleImportResult,
  ProjectCreate,
  ProjectDomainContextRead,
  ProjectRead,
  ProjectUpdate,
} from './types';

export const listProjects = () => getJson<ProjectRead[]>('/api/v1/projects');

export const getProject = (pid: number) => getJson<ProjectRead>(`/api/v1/projects/${pid}`);

export const createProject = (payload: ProjectCreate) =>
  postJson<ProjectRead>('/api/v1/projects', payload);

export const updateProject = (pid: number, payload: ProjectUpdate) =>
  putJson<ProjectRead>(`/api/v1/projects/${pid}`, payload);

export const getProjectDomainContext = (pid: number) =>
  getJson<ProjectDomainContextRead>(`/api/v1/projects/${pid}/domain-context`);

export const updateProjectDomainContext = (pid: number, payload: DomainContextSpec) =>
  putJson<ProjectDomainContextRead>(`/api/v1/projects/${pid}/domain-context`, payload);

export const deleteProject = (pid: number) =>
  deleteJson<DeleteResponse>(`/api/v1/projects/${pid}`);

export const exportProjectBundle = (pid: number, maskSecrets = true) =>
  getJson<string>(`/api/v1/projects/${pid}/export-bundle`, {
    params: { mask_secrets: maskSecrets },
    responseType: 'text',
  });

export const importProjectBundle = (file: File) =>
  postUpload<ProjectBundleImportResult>('/api/v1/projects/import-bundle', file);
