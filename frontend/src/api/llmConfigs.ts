import { apiClient } from './client';
import type {
  DeleteResponse,
  LLMConfigCreate,
  LLMConfigRead,
  LLMConfigTestResult,
  LLMConfigUpdate,
} from './types';

export async function listLlmConfigs(): Promise<LLMConfigRead[]> {
  const { data } = await apiClient.get<LLMConfigRead[]>('/api/v1/llm-configs');
  return data;
}

export async function getLlmConfig(cid: number): Promise<LLMConfigRead> {
  const { data } = await apiClient.get<LLMConfigRead>(`/api/v1/llm-configs/${cid}`);
  return data;
}

export async function createLlmConfig(payload: LLMConfigCreate): Promise<LLMConfigRead> {
  const { data } = await apiClient.post<LLMConfigRead>('/api/v1/llm-configs', payload);
  return data;
}

export async function updateLlmConfig(
  cid: number,
  payload: LLMConfigUpdate,
): Promise<LLMConfigRead> {
  const { data } = await apiClient.put<LLMConfigRead>(`/api/v1/llm-configs/${cid}`, payload);
  return data;
}

export async function deleteLlmConfig(cid: number): Promise<DeleteResponse> {
  const { data } = await apiClient.delete<DeleteResponse>(`/api/v1/llm-configs/${cid}`);
  return data;
}

export async function testLlmConfig(cid: number): Promise<LLMConfigTestResult> {
  const { data } = await apiClient.post<LLMConfigTestResult>(`/api/v1/llm-configs/${cid}/test`);
  return data;
}
