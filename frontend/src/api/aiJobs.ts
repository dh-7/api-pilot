import { getJson, postJson } from './client';
import type {
  AiGenerationJobRead,
  AiJobStatus,
  AiJobType,
  BatchGenerateEndpointsRequest,
  GenerateCasesRequest,
  GenerateFlowRequest,
} from './types';

export const submitEndpointGenerationAsync = (endpointId: number, payload: GenerateCasesRequest) =>
  postJson<AiGenerationJobRead>(`/api/v1/endpoints/${endpointId}/generate-cases/async`, payload);

export const submitFlowGenerationAsync = (projectId: number, payload: GenerateFlowRequest) =>
  postJson<AiGenerationJobRead>(`/api/v1/projects/${projectId}/generate-flow/async`, payload);

export const submitBatchEndpointsGenerationAsync = (
  projectId: number,
  payload: BatchGenerateEndpointsRequest,
) => postJson<AiGenerationJobRead>(`/api/v1/projects/${projectId}/ai-jobs/batch-generate`, payload);

export const listProjectAiJobs = (
  projectId: number,
  params?: { status?: AiJobStatus; job_type?: AiJobType; limit?: number; offset?: number },
) => getJson<AiGenerationJobRead[]>(`/api/v1/projects/${projectId}/ai-jobs`, { params });

export const cancelAiJob = (jobId: number) =>
  postJson<AiGenerationJobRead>(`/api/v1/ai-jobs/${jobId}/cancel`);
