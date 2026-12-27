import { deleteJson, getJson, postJson, putJson } from './client';
import type {
  DeleteResponse,
  LLMConfigCreate,
  LLMConfigRead,
  LLMConfigTestResult,
  LLMConfigUpdate,
  LLMTaskRouteRead,
  LLMTaskRoutesUpdateRequest,
} from './types';

export const listLlmConfigs = () => getJson<LLMConfigRead[]>('/api/v1/llm-configs');

export const createLlmConfig = (payload: LLMConfigCreate) =>
  postJson<LLMConfigRead>('/api/v1/llm-configs', payload);

export const updateLlmConfig = (cid: number, payload: LLMConfigUpdate) =>
  putJson<LLMConfigRead>(`/api/v1/llm-configs/${cid}`, payload);

export const deleteLlmConfig = (cid: number) =>
  deleteJson<DeleteResponse>(`/api/v1/llm-configs/${cid}`);

export const testLlmConfig = (cid: number) =>
  postJson<LLMConfigTestResult>(`/api/v1/llm-configs/${cid}/test`);

export const getLlmTaskRoutes = () =>
  getJson<LLMTaskRouteRead[]>('/api/v1/llm-configs/task-routes');

export const updateLlmTaskRoutes = (payload: LLMTaskRoutesUpdateRequest) =>
  putJson<LLMTaskRouteRead[]>('/api/v1/llm-configs/task-routes', payload);
