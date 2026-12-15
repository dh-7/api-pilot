import { apiClient } from './client';
import type {
  AiGenerationJobRead,
  AiJobStatus,
  AiJobType,
  BatchGenerateEndpointsRequest,
  GenerateCasesRequest,
  GenerateFlowRequest,
} from './types';

export async function submitEndpointGenerationAsync(
  endpointId: number,
  payload: GenerateCasesRequest,
): Promise<AiGenerationJobRead> {
  const { data } = await apiClient.post<AiGenerationJobRead>(
    `/api/v1/endpoints/${endpointId}/generate-cases/async`,
    payload,
  );
  return data;
}

export async function submitFlowGenerationAsync(
  projectId: number,
  payload: GenerateFlowRequest,
): Promise<AiGenerationJobRead> {
  const { data } = await apiClient.post<AiGenerationJobRead>(
    `/api/v1/projects/${projectId}/generate-flow/async`,
    payload,
  );
  return data;
}

export async function submitBatchEndpointsGenerationAsync(
  projectId: number,
  payload: BatchGenerateEndpointsRequest,
): Promise<AiGenerationJobRead> {
  const { data } = await apiClient.post<AiGenerationJobRead>(
    `/api/v1/projects/${projectId}/ai-jobs/batch-generate`,
    payload,
  );
  return data;
}

export async function listProjectAiJobs(
  projectId: number,
  params?: {
    status?: AiJobStatus;
    job_type?: AiJobType;
    limit?: number;
    offset?: number;
  },
): Promise<AiGenerationJobRead[]> {
  const { data } = await apiClient.get<AiGenerationJobRead[]>(
    `/api/v1/projects/${projectId}/ai-jobs`,
    { params },
  );
  return data;
}

export async function getAiJobDetail(jobId: number): Promise<AiGenerationJobRead> {
  const { data } = await apiClient.get<AiGenerationJobRead>(`/api/v1/ai-jobs/${jobId}`);
  return data;
}

export async function cancelAiJob(jobId: number): Promise<AiGenerationJobRead> {
  const { data } = await apiClient.post<AiGenerationJobRead>(
    `/api/v1/ai-jobs/${jobId}/cancel`,
  );
  return data;
}
