import { getJson } from './client';
import type { ProjectFlakyReport, ProjectTrendsReport } from './types';

export const getProjectTrends = (pid: number, params: { days?: number; limit?: number } = {}) =>
  getJson<ProjectTrendsReport>(`/api/v1/projects/${pid}/analytics/trends`, { params });

export const getProjectFlakyCases = (
  pid: number,
  params: { limit?: number; min_runs?: number } = {},
) => getJson<ProjectFlakyReport>(`/api/v1/projects/${pid}/analytics/flaky`, { params });
