import { apiClient, deleteJson, getJson, postJson, putJson } from '@/api/client';
import type {
  ApiTokenIssuedResponse,
  ApiTokenRead,
  AuditLogRead,
  AuthStatusResponse,
  DeleteResponse,
  LoginResponse,
  ProjectLLMUsageSummary,
  ProjectMemberRead,
  ProjectRole,
  UserRead,
} from '@/api/types';

export const fetchAuthStatus = () => getJson<AuthStatusResponse>('/api/v1/auth/status');

export const getOidcAuthorizeUrl = () => '/api/v1/auth/oidc/authorize?redirect=true';

export const exchangeOidcCode = (code: string) =>
  postJson<LoginResponse>('/api/v1/auth/oidc/exchange', { code });

export const loginWithPassword = (username: string, password: string) =>
  postJson<LoginResponse>('/api/v1/auth/login', { username, password });

export const fetchCurrentUser = () => getJson<UserRead>('/api/v1/auth/me');

export interface ChangePasswordResponse {
  updated: boolean;
  username: string;
  access_token?: string;
  expires_in_seconds?: number;
}

export const changeOwnPassword = (currentPassword: string, newPassword: string) =>
  postJson<ChangePasswordResponse>('/api/v1/auth/change-password', {
    current_password: currentPassword,
    new_password: newPassword,
  });

export async function logoutSession(): Promise<void> {
  await apiClient.post('/api/v1/auth/logout');
}

export const listProjectMembers = (pid: number) =>
  getJson<ProjectMemberRead[]>(`/api/v1/projects/${pid}/members`);

export const upsertProjectMember = (
  pid: number,
  payload: { username?: string; user_id?: number; role: ProjectRole },
) => postJson<ProjectMemberRead>(`/api/v1/projects/${pid}/members`, payload);

export const updateProjectMemberRole = (pid: number, uid: number, role: ProjectRole) =>
  putJson<ProjectMemberRead>(`/api/v1/projects/${pid}/members/${uid}`, { role });

export const removeProjectMember = (pid: number, uid: number) =>
  deleteJson<DeleteResponse>(`/api/v1/projects/${pid}/members/${uid}`);

export const listProjectTokens = (pid: number) =>
  getJson<ApiTokenRead[]>(`/api/v1/projects/${pid}/tokens`);

export const createProjectToken = (
  pid: number,
  payload: { name: string; role: ProjectRole; expires_in_days?: number | null },
) => postJson<ApiTokenIssuedResponse>(`/api/v1/projects/${pid}/tokens`, payload);

export const revokeProjectToken = (pid: number, tid: number) =>
  deleteJson<DeleteResponse>(`/api/v1/projects/${pid}/tokens/${tid}`);

export const listProjectAuditLogs = (pid: number, limit = 100) =>
  getJson<AuditLogRead[]>(`/api/v1/projects/${pid}/audit-logs`, { params: { limit } });

export const fetchProjectLlmUsage = (pid: number, days = 30) =>
  getJson<ProjectLLMUsageSummary>(`/api/v1/projects/${pid}/llm-usage`, { params: { days } });
