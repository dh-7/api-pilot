import { getJson } from './client';
import type { HealthResponse } from './types';

export const fetchHealth = () => getJson<HealthResponse>('/health');
