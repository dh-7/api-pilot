import { afterEach, describe, expect, it, vi } from 'vitest';
import { createPinia, setActivePinia } from 'pinia';
import { apiClient } from '@/api/client';
import type { AiGenerationJobRead, AiJobStatus } from '@/api/types';
import { isAiJobActive, useAiJobsStore } from '@/stores/aiJobs';

function makeJob(overrides: Partial<AiGenerationJobRead> = {}): AiGenerationJobRead {
  return {
    id: 1,
    project_id: 10,
    job_type: 'endpoint',
    title: 'POST /orders（精简生成）',
    status: 'running',
    current_stage: 'generating',
    stage_message: '正在调用大模型生成...',
    progress_completed: 0,
    progress_total: 1,
    request_payload: {},
    result_summary: {},
    created_at: '2026-12-15T00:00:00Z',
    updated_at: '2026-12-15T00:00:00Z',
    ...overrides,
  };
}

describe('useAiJobsStore lifecycle & isolation', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('starts polling for active jobs and stops automatically on terminal state', async () => {
    vi.useFakeTimers();
    setActivePinia(createPinia());
    const store = useAiJobsStore();

    const postSpy = vi
      .spyOn(apiClient, 'post')
      .mockResolvedValueOnce({ data: makeJob({ id: 7, project_id: 10, status: 'pending' }) });
    const getSpy = vi
      .spyOn(apiClient, 'get')
      .mockResolvedValueOnce({
        data: [makeJob({ id: 7, project_id: 10, status: 'running', current_stage: 'generating' })],
      })
      .mockResolvedValue({
        data: [
          makeJob({
            id: 7,
            project_id: 10,
            status: 'completed',
            current_stage: 'done',
            result_summary: { total_cases: 4, saved_case_ids: [101, 102] },
          }),
        ],
      });

    await store.submitEndpointJob(55, { coverage_level: 'fast' });
    expect(postSpy).toHaveBeenCalledWith('/api/v1/endpoints/55/generate-cases/async', {
      coverage_level: 'fast',
    });
    expect(store.drawerOpen).toBe(true);
    expect(store.activeCount).toBe(1);

    await vi.advanceTimersByTimeAsync(1600);
    expect(getSpy).toHaveBeenCalled();
    expect(store.activeCount).toBe(0);
    expect(store.lastCompletedStamp).toBeGreaterThan(0);

    const callsAfterDone = getSpy.mock.calls.length;
    await vi.advanceTimersByTimeAsync(4000);
    expect(getSpy.mock.calls.length).toBe(callsAfterDone);
  });

  it('prevents stale cross-project response pollution and clears state on logout', async () => {
    setActivePinia(createPinia());
    const store = useAiJobsStore();

    let resolveProj10!: (value: { data: AiGenerationJobRead[] }) => void;
    const proj10Promise = new Promise<{ data: AiGenerationJobRead[] }>((resolve) => {
      resolveProj10 = resolve;
    });

    const getSpy = vi.spyOn(apiClient, 'get');
    getSpy.mockReturnValueOnce(proj10Promise);
    getSpy.mockResolvedValueOnce({
      data: [makeJob({ id: 22, project_id: 20, status: 'completed', current_stage: 'done' })],
    });

    store.bindProject(10);
    store.bindProject(20);
    await Promise.resolve();

    // 迟到的项目 10 响应不得覆盖项目 20 列表
    resolveProj10({ data: [makeJob({ id: 99, project_id: 10 })] });
    await Promise.resolve();
    await Promise.resolve();

    expect(store.activeProjectId).toBe(20);
    expect(store.jobs.map((j) => j.id)).toEqual([22]);

    store.clear();
    expect(store.activeProjectId).toBeNull();
    expect(store.jobs).toEqual([]);
    expect(store.drawerOpen).toBe(false);
  });

  it('correctly classifies all seven AiJobStatus values via isAiJobActive', () => {
    const cases: Array<[AiJobStatus, boolean]> = [
      ['pending', true],
      ['running', true],
      ['completed', false],
      ['partial_completed', false],
      ['failed', false],
      ['cancelled', false],
      ['interrupted', false],
    ];
    for (const [status, expected] of cases) {
      expect(isAiJobActive(status)).toBe(expected);
    }
  });

  it('tracks unreadDoneCount while drawer is closed and resets on openDrawer', async () => {
    vi.useFakeTimers();
    setActivePinia(createPinia());
    const store = useAiJobsStore();
    vi.spyOn(apiClient, 'post').mockResolvedValueOnce({
      data: makeJob({ id: 31, project_id: 10, status: 'running' }),
    });
    vi.spyOn(apiClient, 'get')
      .mockResolvedValueOnce({
        data: [makeJob({ id: 31, project_id: 10, status: 'running' })],
      })
      .mockResolvedValue({
        data: [makeJob({ id: 31, project_id: 10, status: 'completed', current_stage: 'done' })],
      });

    await store.submitFlowJob(10, { endpoint_ids: [1, 2], scenario: 'order flow' });
    await Promise.resolve();
    store.closeDrawer();
    expect(store.drawerOpen).toBe(false);

    await vi.advanceTimersByTimeAsync(1600);
    expect(store.unreadDoneCount).toBe(1);
    expect(store.badgeCount).toBe(1);

    store.openDrawer();
    expect(store.drawerOpen).toBe(true);
    expect(store.unreadDoneCount).toBe(0);
    expect(store.badgeCount).toBe(0);
  });

  it('submits batch jobs and cancels active jobs updating store state', async () => {
    setActivePinia(createPinia());
    const store = useAiJobsStore();
    const postSpy = vi
      .spyOn(apiClient, 'post')
      .mockResolvedValueOnce({
        data: makeJob({ id: 41, project_id: 10, job_type: 'batch_endpoints', status: 'pending' }),
      })
      .mockResolvedValueOnce({
        data: makeJob({
          id: 41,
          project_id: 10,
          job_type: 'batch_endpoints',
          status: 'cancelled',
          current_stage: 'done',
        }),
      });
    vi.spyOn(apiClient, 'get').mockResolvedValue({ data: [] });

    const created = await store.submitBatchJob(10, { endpoint_ids: [1, 2, 3], coverage_level: 'fast' });
    expect(created.id).toBe(41);
    expect(postSpy).toHaveBeenNthCalledWith(1, '/api/v1/projects/10/ai-jobs/batch-generate', {
      endpoint_ids: [1, 2, 3],
      coverage_level: 'fast',
    });

    const cancelled = await store.cancelJob(41);
    expect(cancelled.status).toBe('cancelled');
    expect(postSpy).toHaveBeenNthCalledWith(2, '/api/v1/ai-jobs/41/cancel');
    expect(store.activeCount).toBe(0);
  });

  it('keeps existing jobs intact when refreshJobs fails silently', async () => {
    setActivePinia(createPinia());
    const store = useAiJobsStore();
    vi.spyOn(apiClient, 'get')
      .mockResolvedValueOnce({ data: [makeJob({ id: 52, project_id: 10, status: 'completed' })] })
      .mockRejectedValueOnce(new Error('network blip'));

    store.bindProject(10);
    await Promise.resolve();
    await Promise.resolve();
    expect(store.jobs).toHaveLength(1);

    await expect(store.refreshJobs()).resolves.toBeUndefined();
    expect(store.jobs).toHaveLength(1);
    expect(store.jobs[0].id).toBe(52);
  });

  it('ignores upsertJob updates belonging to a different activeProjectId', async () => {
    setActivePinia(createPinia());
    const store = useAiJobsStore();
    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({ data: [] });
    vi.spyOn(apiClient, 'post').mockResolvedValueOnce({
      data: makeJob({ id: 60, project_id: 99, status: 'pending' }),
    });

    store.bindProject(10);
    await store.submitEndpointJob(5, {});
    expect(store.activeProjectId).toBe(10);
    expect(store.jobs).toEqual([]);
  });
});
