import { apiClient } from '@/api/client';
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

export async function fetchAuthStatus(): Promise<AuthStatusResponse> {
  const { data } = await apiClient.get<AuthStatusResponse>('/api/v1/auth/status');
  return data;
}

export function getOidcAuthorizeUrl(): string {
  return '/api/v1/auth/oidc/authorize?redirect=true';
}

export async function exchangeOidcCode(code: string): Promise<LoginResponse> {
  const { data } = await apiClient.post<LoginResponse>('/api/v1/auth/oidc/exchange', { code });
  return data;
}

export async function loginWithPassword(
  username: string,
  password: string,
): Promise<LoginResponse> {
  const { data } = await apiClient.post<LoginResponse>('/api/v1/auth/login', {
    username,
    password,
  });
  return data;
}

export async function fetchCurrentUser(): Promise<UserRead> {
  const { data } = await apiClient.get<UserRead>('/api/v1/auth/me');
  return data;
}

export interface ChangePasswordResponse {
  updated: boolean;
  username: string;
  access_token?: string;
  expires_in_seconds?: number;
}

export async function changeOwnPassword(
  currentPassword: string,
  newPassword: string,
): Promise<ChangePasswordResponse> {
  const { data } = await apiClient.post<ChangePasswordResponse>('/api/v1/auth/change-password', {
    current_password: currentPassword,
    new_password: newPassword,
  });
  return data;
}

export async function logoutSession(): Promise<void> {
  await apiClient.post('/api/v1/auth/logout');
}

export async function listProjectMembers(pid: number): Promise<ProjectMemberRead[]> {
  const { data } = await apiClient.get<ProjectMemberRead[]>(`/api/v1/projects/${pid}/members`);
  return data;
}

export async function upsertProjectMember(
  pid: number,
  payload: { username?: string; user_id?: number; role: ProjectRole },
): Promise<ProjectMemberRead> {
  const { data } = await apiClient.post<ProjectMemberRead>(
    `/api/v1/projects/${pid}/members`,
    payload,
  );
  return data;
}

export async function updateProjectMemberRole(
  pid: number,
  uid: number,
  role: ProjectRole,
): Promise<ProjectMemberRead> {
  const { data } = await apiClient.put<ProjectMemberRead>(
    `/api/v1/projects/${pid}/members/${uid}`,
    { role },
  );
  return data;
}

export async function removeProjectMember(pid: number, uid: number): Promise<DeleteResponse> {
  const { data } = await apiClient.delete<DeleteResponse>(
    `/api/v1/projects/${pid}/members/${uid}`,
  );
  return data;
}

export async function listProjectTokens(pid: number): Promise<ApiTokenRead[]> {
  const { data } = await apiClient.get<ApiTokenRead[]>(`/api/v1/projects/${pid}/tokens`);
  return data;
}

export async function createProjectToken(
  pid: number,
  payload: { name: string; role: ProjectRole; expires_in_days?: number | null },
): Promise<ApiTokenIssuedResponse> {
  const { data } = await apiClient.post<ApiTokenIssuedResponse>(
    `/api/v1/projects/${pid}/tokens`,
    payload,
  );
  return data;
}

export async function revokeProjectToken(pid: number, tid: number): Promise<DeleteResponse> {
  const { data } = await apiClient.delete<DeleteResponse>(
    `/api/v1/projects/${pid}/tokens/${tid}`,
  );
  return data;
}

export async function listProjectAuditLogs(
  pid: number,
  limit = 100,
): Promise<AuditLogRead[]> {
  const { data } = await apiClient.get<AuditLogRead[]>(`/api/v1/projects/${pid}/audit-logs`, {
    params: { limit },
  });
  return data;
}

export async function fetchProjectLlmUsage(
  pid: number,
  days = 30,
): Promise<ProjectLLMUsageSummary> {
  const { data } = await apiClient.get<ProjectLLMUsageSummary>(
    `/api/v1/projects/${pid}/llm-usage`,
    { params: { days } },
  );
  return data;
}