import { deleteJson, getJson, postJson, putJson } from './client';
import type {
  DeleteResponse,
  ScheduleCreate,
  ScheduleNotifyTestRequest,
  ScheduleNotifyTestResponse,
  ScheduleRead,
  ScheduleUpdate,
  TestSuiteRunResponse,
} from './types';

export const listProjectSchedules = (pid: number) =>
  getJson<ScheduleRead[]>(`/api/v1/projects/${pid}/schedules`);

export const createProjectSchedule = (pid: number, payload: ScheduleCreate) =>
  postJson<ScheduleRead>(`/api/v1/projects/${pid}/schedules`, payload);

export const updateProjectSchedule = (sid: number, payload: ScheduleUpdate) =>
  putJson<ScheduleRead>(`/api/v1/schedules/${sid}`, payload);

export const deleteProjectSchedule = (sid: number) =>
  deleteJson<DeleteResponse>(`/api/v1/schedules/${sid}`);

export const triggerScheduleNow = (sid: number) =>
  postJson<TestSuiteRunResponse>(`/api/v1/schedules/${sid}/trigger-now`);

export const testScheduleNotify = (pid: number, payload: ScheduleNotifyTestRequest) =>
  postJson<ScheduleNotifyTestResponse>(`/api/v1/projects/${pid}/schedules/test-notify`, payload);
