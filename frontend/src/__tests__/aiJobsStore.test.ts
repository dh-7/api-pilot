import { afterEach, describe, expect, it, vi } from 'vitest';
import { createPinia, setActivePinia } from 'pinia';
import { apiClient } from '@/api/client';
import type { AiGenerationJobRead } from '@/api/types';
import { useAiJobsStore } from '@/stores/aiJobs';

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
});
