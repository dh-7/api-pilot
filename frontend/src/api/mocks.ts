import { deleteJson, getJson, postJson, putJson } from './client';
import type {
  DeleteResponse,
  MockStubCreate,
  MockStubRead,
  MockStubUpdate,
  MockTokenRead,
  MockTokenRotateResponse,
} from './types';

export const getProjectMockToken = (pid: number) =>
  getJson<MockTokenRead>(`/api/v1/projects/${pid}/mocks/token`);

export const rotateProjectMockToken = (pid: number) =>
  postJson<MockTokenRotateResponse>(`/api/v1/projects/${pid}/mocks/token/rotate`);

export const revokeProjectMockToken = (pid: number) =>
  deleteJson<DeleteResponse>(`/api/v1/projects/${pid}/mocks/token`);

export const listMockStubs = (pid: number) =>
  getJson<MockStubRead[]>(`/api/v1/projects/${pid}/mocks`);

export const createMockStub = (pid: number, payload: MockStubCreate) =>
  postJson<MockStubRead>(`/api/v1/projects/${pid}/mocks`, payload);

export const updateMockStub = (pid: number, stubId: number, payload: MockStubUpdate) =>
  putJson<MockStubRead>(`/api/v1/projects/${pid}/mocks/${stubId}`, payload);

export const deleteMockStub = (pid: number, stubId: number) =>
  deleteJson<DeleteResponse>(`/api/v1/projects/${pid}/mocks/${stubId}`);
