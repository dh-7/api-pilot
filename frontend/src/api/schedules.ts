import { apiClient } from './client';
import type {
  DeleteResponse,
  ScheduleCreate,
  ScheduleNotifyTestRequest,
  ScheduleNotifyTestResponse,
  ScheduleRead,
  ScheduleUpdate,
  TestSuiteRunResponse,
} from './types';

export async function listProjectSchedules(pid: number): Promise<ScheduleRead[]> {
  const { data } = await apiClient.get<ScheduleRead[]>(`/api/v1/projects/${pid}/schedules`);
  return data;
}

export async function createProjectSchedule(
  pid: number,
  payload: ScheduleCreate,
): Promise<ScheduleRead> {
  const { data } = await apiClient.post<ScheduleRead>(
    `/api/v1/projects/${pid}/schedules`,
    payload,
  );
  return data;
}

export async function updateProjectSchedule(
  sid: number,
  payload: ScheduleUpdate,
): Promise<ScheduleRead> {
  const { data } = await apiClient.put<ScheduleRead>(`/api/v1/schedules/${sid}`, payload);
  return data;
}

export async function deleteProjectSchedule(sid: number): Promise<DeleteResponse> {
  const { data } = await apiClient.delete<DeleteResponse>(`/api/v1/schedules/${sid}`);
  return data;
}

export async function triggerScheduleNow(sid: number): Promise<TestSuiteRunResponse> {
  const { data } = await apiClient.post<TestSuiteRunResponse>(
    `/api/v1/schedules/${sid}/trigger-now`,
  );
  return data;
}

export async function testScheduleNotify(
  pid: number,
  payload: ScheduleNotifyTestRequest,
): Promise<ScheduleNotifyTestResponse> {
  const { data } = await apiClient.post<ScheduleNotifyTestResponse>(
    `/api/v1/projects/${pid}/schedules/test-notify`,
    payload,
  );
  return data;
}
