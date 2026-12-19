import { apiClient } from './client';
import type { DataFileRead, DataFileSummary, DataFileUpsert } from './types';

export async function listDataFiles(pid: number): Promise<DataFileSummary[]> {
  const { data } = await apiClient.get<DataFileSummary[]>(`/api/v1/projects/${pid}/data-files`);
  return data;
}

export async function getDataFile(pid: number, filename: string): Promise<DataFileRead> {
  const { data } = await apiClient.get<DataFileRead>(
    `/api/v1/projects/${pid}/data-files/${encodeURIComponent(filename)}`,
  );
  return data;
}

export async function upsertDataFile(
  pid: number,
  filename: string,
  payload: DataFileUpsert,
): Promise<DataFileRead> {
  const { data } = await apiClient.put<DataFileRead>(
    `/api/v1/projects/${pid}/data-files/${encodeURIComponent(filename)}`,
    payload,
  );
  return data;
}

export async function deleteDataFile(
  pid: number,
  filename: string,
): Promise<{ deleted: boolean; filename: string }> {
  const { data } = await apiClient.delete<{ deleted: boolean; filename: string }>(
    `/api/v1/projects/${pid}/data-files/${encodeURIComponent(filename)}`,
  );
  return data;
}

export async function importDataFile(
  pid: number,
  file: File,
  options?: { targetFilename?: string; sheetName?: string },
): Promise<DataFileRead> {
  const formData = new FormData();
  formData.append('file', file);
  const params: Record<string, string> = {};
  if (options?.targetFilename?.trim()) {
    params.target_filename = options.targetFilename.trim();
  }
  if (options?.sheetName?.trim()) {
    params.sheet_name = options.sheetName.trim();
  }
  const { data } = await apiClient.post<DataFileRead>(
    `/api/v1/projects/${pid}/data-files/import`,
    formData,
    { params: Object.keys(params).length > 0 ? params : undefined },
  );
  return data;
}

export async function exportDataFile(
  pid: number,
  filename: string,
  format: 'yaml' | 'csv' | 'xlsx',
): Promise<Blob> {
  const { data } = await apiClient.get<Blob>(
    `/api/v1/projects/${pid}/data-files/${encodeURIComponent(filename)}/export`,
    { params: { format }, responseType: 'blob' },
  );
  return data;
}
