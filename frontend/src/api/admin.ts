import { deleteJson, getJson, postJson, putJson } from '@/api/client';
import type {
  AuditLogRead,
  BackupRecordRead,
  DeleteResponse,
  MigrationStatusResponse,
  ProjectLLMUsageSummary,
  RetentionCleanupResponse,
  UserRead,
} from '@/api/types';

export const listUsers = () => getJson<UserRead[]>('/api/v1/users');

export const createUser = (payload: {
  username: string;
  email?: string | null;
  password: string;
  is_superadmin?: boolean;
  is_active?: boolean;
}) => postJson<UserRead>('/api/v1/users', payload);

export const updateUser = (
  uid: number,
  payload: {
    email?: string | null;
    password?: string | null;
    is_superadmin?: boolean;
    is_active?: boolean;
  },
) => putJson<UserRead>(`/api/v1/users/${uid}`, payload);

export const deleteUser = (uid: number) => deleteJson<DeleteResponse>(`/api/v1/users/${uid}`);

export const fetchMigrationStatus = () => getJson<MigrationStatusResponse>('/api/v1/admin/migrations');

export const listBackups = () => getJson<BackupRecordRead[]>('/api/v1/admin/backups');

export const createBackup = () => postJson<BackupRecordRead>('/api/v1/admin/backups');

export const downloadBackupBlob = (filename: string) =>
  getJson<Blob>(`/api/v1/admin/backups/${encodeURIComponent(filename)}`, { responseType: 'blob' });

export const runRetentionCleanup = (payload?: { max_days?: number; max_runs_per_suite?: number }) =>
  postJson<RetentionCleanupResponse>('/api/v1/admin/retention/cleanup', payload ?? {});

export const listPlatformAuditLogs = (limit = 100) =>
  getJson<AuditLogRead[]>('/api/v1/admin/audit-logs', { params: { limit } });

export const fetchPlatformLlmUsage = (days = 30) =>
  getJson<ProjectLLMUsageSummary>('/api/v1/admin/llm-usage', { params: { days } });
