import { deleteJson, getJson, postUpload, putJson } from './client';
import type { DataFileRead, DataFileSummary, DataFileUpsert } from './types';

export const listDataFiles = (pid: number) =>
  getJson<DataFileSummary[]>(`/api/v1/projects/${pid}/data-files`);

export const getDataFile = (pid: number, filename: string) =>
  getJson<DataFileRead>(`/api/v1/projects/${pid}/data-files/${encodeURIComponent(filename)}`);

export const upsertDataFile = (pid: number, filename: string, payload: DataFileUpsert) =>
  putJson<DataFileRead>(
    `/api/v1/projects/${pid}/data-files/${encodeURIComponent(filename)}`,
    payload,
  );

export const deleteDataFile = (pid: number, filename: string) =>
  deleteJson<{ deleted: boolean; filename: string }>(
    `/api/v1/projects/${pid}/data-files/${encodeURIComponent(filename)}`,
  );

export function importDataFile(
  pid: number,
  file: File,
  options?: { targetFilename?: string; sheetName?: string },
): Promise<DataFileRead> {
  const params: Record<string, string> = {};
  if (options?.targetFilename?.trim()) params.target_filename = options.targetFilename.trim();
  if (options?.sheetName?.trim()) params.sheet_name = options.sheetName.trim();
  return postUpload<DataFileRead>(`/api/v1/projects/${pid}/data-files/import`, file, {
    params: Object.keys(params).length > 0 ? params : undefined,
  });
}

export const exportDataFile = (pid: number, filename: string, format: 'yaml' | 'csv' | 'xlsx') =>
  getJson<Blob>(`/api/v1/projects/${pid}/data-files/${encodeURIComponent(filename)}/export`, {
    params: { format },
    responseType: 'blob',
  });
