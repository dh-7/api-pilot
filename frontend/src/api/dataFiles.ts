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
