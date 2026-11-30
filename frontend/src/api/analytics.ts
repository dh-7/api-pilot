import { apiClient } from './client';
import type { ProjectFlakyReport, ProjectTrendsReport } from './types';

export async function getProjectTrends(
  pid: number,
  params: { days?: number; limit?: number } = {},
): Promise<ProjectTrendsReport> {
  const { data } = await apiClient.get<ProjectTrendsReport>(
    `/api/v1/projects/${pid}/analytics/trends`,
    { params },
  );
  return data;
}

export async function getProjectFlakyCases(
  pid: number,
  params: { limit?: number; min_runs?: number } = {},
): Promise<ProjectFlakyReport> {
  const { data } = await apiClient.get<ProjectFlakyReport>(
    `/api/v1/projects/${pid}/analytics/flaky`,
    { params },
  );
  return data;
}
