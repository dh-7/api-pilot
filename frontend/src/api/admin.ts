import { apiClient } from '@/api/client';
import type {
  AuditLogRead,
  BackupRecordRead,
  DeleteResponse,
  MigrationStatusResponse,
  ProjectLLMUsageSummary,
  RetentionCleanupResponse,
  UserRead,
} from '@/api/types';

export async function listUsers(): Promise<UserRead[]> {
  const { data } = await apiClient.get<UserRead[]>('/api/v1/users');
  return data;
}

export async function createUser(payload: {
  username: string;
  email?: string | null;
  password: string;
  is_superadmin?: boolean;
  is_active?: boolean;
}): Promise<UserRead> {
  const { data } = await apiClient.post<UserRead>('/api/v1/users', payload);
  return data;
}

export async function updateUser(
  uid: number,
  payload: {
    email?: string | null;
    password?: string | null;
    is_superadmin?: boolean;
    is_active?: boolean;
  },
): Promise<UserRead> {
  const { data } = await apiClient.put<UserRead>(`/api/v1/users/${uid}`, payload);
  return data;
}

export async function deleteUser(uid: number): Promise<DeleteResponse> {
  const { data } = await apiClient.delete<DeleteResponse>(`/api/v1/users/${uid}`);
  return data;
}

export async function fetchMigrationStatus(): Promise<MigrationStatusResponse> {
  const { data } = await apiClient.get<MigrationStatusResponse>('/api/v1/admin/migrations');
  return data;
}

export async function listBackups(): Promise<BackupRecordRead[]> {
  const { data } = await apiClient.get<BackupRecordRead[]>('/api/v1/admin/backups');
  return data;
}

export async function createBackup(): Promise<BackupRecordRead> {
  const { data } = await apiClient.post<BackupRecordRead>('/api/v1/admin/backups');
  return data;
}

export async function downloadBackupBlob(filename: string): Promise<Blob> {
  const { data } = await apiClient.get<Blob>(
    `/api/v1/admin/backups/${encodeURIComponent(filename)}`,
    { responseType: 'blob' },
  );
  return data;
}

export async function runRetentionCleanup(payload?: {
  max_days?: number;
  max_runs_per_suite?: number;
}): Promise<RetentionCleanupResponse> {
  const { data } = await apiClient.post<RetentionCleanupResponse>(
    '/api/v1/admin/retention/cleanup',
    payload ?? {},
  );
  return data;
}

export async function listPlatformAuditLogs(limit = 100): Promise<AuditLogRead[]> {
  const { data } = await apiClient.get<AuditLogRead[]>('/api/v1/admin/audit-logs', {
    params: { limit },
  });
  return data;
}

export async function fetchPlatformLlmUsage(days = 30): Promise<ProjectLLMUsageSummary> {
  const { data } = await apiClient.get<ProjectLLMUsageSummary>('/api/v1/admin/llm-usage', {
    params: { days },
  });
  return data;
}