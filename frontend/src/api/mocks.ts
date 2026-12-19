import { apiClient } from './client';
import type {
  DeleteResponse,
  MockStubCreate,
  MockStubRead,
  MockStubUpdate,
  MockTokenRead,
  MockTokenRotateResponse,
} from './types';

export async function getProjectMockToken(pid: number): Promise<MockTokenRead> {
  const { data } = await apiClient.get<MockTokenRead>(`/api/v1/projects/${pid}/mocks/token`);
  return data;
}

export async function rotateProjectMockToken(pid: number): Promise<MockTokenRotateResponse> {
  const { data } = await apiClient.post<MockTokenRotateResponse>(
    `/api/v1/projects/${pid}/mocks/token/rotate`,
  );
  return data;
}

export async function revokeProjectMockToken(pid: number): Promise<DeleteResponse> {
  const { data } = await apiClient.delete<DeleteResponse>(`/api/v1/projects/${pid}/mocks/token`);
  return data;
}

export async function listMockStubs(pid: number): Promise<MockStubRead[]> {
  const { data } = await apiClient.get<MockStubRead[]>(`/api/v1/projects/${pid}/mocks`);
  return data;
}

export async function createMockStub(pid: number, payload: MockStubCreate): Promise<MockStubRead> {
  const { data } = await apiClient.post<MockStubRead>(`/api/v1/projects/${pid}/mocks`, payload);
  return data;
}

export async function updateMockStub(
  pid: number,
  stubId: number,
  payload: MockStubUpdate,
): Promise<MockStubRead> {
  const { data } = await apiClient.put<MockStubRead>(
    `/api/v1/projects/${pid}/mocks/${stubId}`,
    payload,
  );
  return data;
}

export async function deleteMockStub(pid: number, stubId: number): Promise<DeleteResponse> {
  const { data } = await apiClient.delete<DeleteResponse>(
    `/api/v1/projects/${pid}/mocks/${stubId}`,
  );
  return data;
}
