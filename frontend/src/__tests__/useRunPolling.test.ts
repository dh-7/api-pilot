import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest';
import { effectScope, ref, nextTick } from 'vue';
import { useRunPolling } from '@/composables/useRunPolling';
import { ApiClientError } from '@/api/client';
import * as runsApi from '@/api/runs';
import type { TestRunDetailRead } from '@/api/types';

function makeRunDetail(status: TestRunDetailRead['status'], id = 10): TestRunDetailRead {
  return {
    id,
    suite_id: 1,
    env_id: 1,
    status,
    total: 2,
    passed: status === 'completed' ? 2 : 0,
    failed: 0,
    duration_ms: 100,
    started_at: '2026-01-01T00:00:00Z',
    finished_at: status === 'completed' ? '2026-01-01T00:00:01Z' : null,
    case_results: [],
  };
}

async function flushPromises(): Promise<void> {
  for (let i = 0; i < 4; i += 1) {
    await Promise.resolve();
  }
  await nextTick();
}

describe('useRunPolling 原生轮询行为', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('running 状态按 1500ms 自动轮询并在 completed 终态停止', async () => {
    const spy = vi
      .spyOn(runsApi, 'getRunDetail')
      .mockResolvedValueOnce(makeRunDetail('running'))
      .mockResolvedValueOnce(makeRunDetail('completed'));

    const rid = ref(10);
    const scope = effectScope();
    const state = scope.run(() => useRunPolling(rid))!;

    await flushPromises();
    expect(spy).toHaveBeenCalledTimes(1);
    expect(spy).toHaveBeenCalledWith(10, { includeResults: false });
    expect(state.isPolling.value).toBe(true);
    expect(state.data.value?.status).toBe('running');

    await vi.advanceTimersByTimeAsync(1500);
    await flushPromises();
    expect(spy).toHaveBeenCalledTimes(2);
    expect(spy).toHaveBeenNthCalledWith(2, 10, { includeResults: false });
    expect(state.data.value?.status).toBe('completed');
    expect(state.isPolling.value).toBe(false);

    await vi.advanceTimersByTimeAsync(5000);
    await flushPromises();
    expect(spy).toHaveBeenCalledTimes(2);
    scope.stop();
  });

  it('pending 状态持续按 1500ms 轮询并在进入 running 后继续保持轮询直至终态停表', async () => {
    const spy = vi
      .spyOn(runsApi, 'getRunDetail')
      .mockResolvedValueOnce(makeRunDetail('pending', 11))
      .mockResolvedValueOnce(makeRunDetail('running', 11))
      .mockResolvedValueOnce(makeRunDetail('failed', 11));

    const rid = ref(11);
    const scope = effectScope();
    const state = scope.run(() => useRunPolling(rid))!;

    await flushPromises();
    expect(spy).toHaveBeenCalledTimes(1);
    expect(spy).toHaveBeenLastCalledWith(11, { includeResults: false });
    expect(state.isPolling.value).toBe(true);

    await vi.advanceTimersByTimeAsync(1500);
    await flushPromises();
    expect(spy).toHaveBeenCalledTimes(2);
    expect(spy).toHaveBeenLastCalledWith(11, { includeResults: false });
    expect(state.data.value?.status).toBe('running');
    expect(state.isPolling.value).toBe(true);

    await vi.advanceTimersByTimeAsync(1500);
    await flushPromises();
    expect(spy).toHaveBeenCalledTimes(3);
    expect(state.data.value?.status).toBe('failed');
    expect(state.isPolling.value).toBe(false);

    await vi.advanceTimersByTimeAsync(6000);
    await flushPromises();
    expect(spy).toHaveBeenCalledTimes(3);
    scope.stop();
  });

  const terminalStatuses: Array<TestRunDetailRead['status']> = [
    'completed',
    'failed',
    'cancelled',
    'timed_out',
    'interrupted',
  ];
  for (const terminalStatus of terminalStatuses) {
    it(`终态 ${terminalStatus} 到达后自动停表且不再继续轮询`, async () => {
      const spy = vi
        .spyOn(runsApi, 'getRunDetail')
        .mockResolvedValueOnce(makeRunDetail('running', 30))
        .mockResolvedValueOnce(makeRunDetail(terminalStatus, 30));

      const rid = ref(30);
      const scope = effectScope();
      const state = scope.run(() => useRunPolling(rid))!;

      await flushPromises();
      expect(spy).toHaveBeenCalledTimes(1);
      expect(spy).toHaveBeenLastCalledWith(30, { includeResults: false });
      expect(state.isPolling.value).toBe(true);

      await vi.advanceTimersByTimeAsync(1500);
      await flushPromises();
      expect(spy).toHaveBeenCalledTimes(2);
      expect(spy).toHaveBeenLastCalledWith(30, { includeResults: false });
      expect(state.data.value?.status).toBe(terminalStatus);
      expect(state.isPolling.value).toBe(false);

      await vi.advanceTimersByTimeAsync(10_000);
      await flushPromises();
      expect(spy).toHaveBeenCalledTimes(2);
      scope.stop();
    });
  }

  it('非法 runId 不发请求', async () => {
    const spy = vi.spyOn(runsApi, 'getRunDetail');
    const rid = ref(0);
    const scope = effectScope();
    scope.run(() => useRunPolling(rid));

    await flushPromises();
    expect(spy).not.toHaveBeenCalled();

    rid.value = Number.NaN;
    await flushPromises();
    expect(spy).not.toHaveBeenCalled();
    scope.stop();
  });

  it('请求失败写入 error 且 refetch 可恢复', async () => {
    const spy = vi
      .spyOn(runsApi, 'getRunDetail')
      .mockRejectedValueOnce(new Error('network down'))
      .mockResolvedValueOnce(makeRunDetail('completed'));

    const rid = ref(12);
    const scope = effectScope();
    const state = scope.run(() => useRunPolling(rid))!;

    await flushPromises();
    expect(spy).toHaveBeenCalledTimes(1);
    expect(state.error.value).toBeInstanceOf(Error);

    await state.refetch();
    await flushPromises();
    expect(spy).toHaveBeenCalledTimes(2);
    expect(state.error.value).toBeNull();
    expect(state.data.value?.status).toBe('completed');
    scope.stop();
  });

  it('活跃态遇瞬时错误按指数退避自动重试并恢复至 completed', async () => {
    const spy = vi
      .spyOn(runsApi, 'getRunDetail')
      .mockResolvedValueOnce(makeRunDetail('running', 20))
      .mockRejectedValueOnce(new Error('gateway timeout'))
      .mockResolvedValueOnce(makeRunDetail('completed', 20));

    const rid = ref(20);
    const scope = effectScope();
    const state = scope.run(() => useRunPolling(rid))!;

    await flushPromises();
    expect(spy).toHaveBeenCalledTimes(1);
    expect(state.isPolling.value).toBe(true);

    // 首次常规 1500ms 触发遇到瞬时错误，保持活跃轮询并按 1500ms 退避重试
    await vi.advanceTimersByTimeAsync(1500);
    await flushPromises();
    expect(spy).toHaveBeenCalledTimes(2);
    expect(state.error.value).toBeInstanceOf(Error);
    expect(state.isPolling.value).toBe(true);

    await vi.advanceTimersByTimeAsync(1500);
    await flushPromises();
    expect(spy).toHaveBeenCalledTimes(3);
    expect(state.error.value).toBeNull();
    expect(state.data.value?.status).toBe('completed');
    expect(state.isPolling.value).toBe(false);
    scope.stop();
  });

  it('活跃态遇 401 权限异常立即停表且不再继续请求', async () => {
    const spy = vi
      .spyOn(runsApi, 'getRunDetail')
      .mockResolvedValueOnce(makeRunDetail('running', 21))
      .mockRejectedValueOnce(new ApiClientError('Unauthorized', 401));

    const rid = ref(21);
    const scope = effectScope();
    const state = scope.run(() => useRunPolling(rid))!;

    await flushPromises();
    expect(spy).toHaveBeenCalledTimes(1);
    expect(state.isPolling.value).toBe(true);

    await vi.advanceTimersByTimeAsync(1500);
    await flushPromises();
    expect(spy).toHaveBeenCalledTimes(2);
    expect(state.isPolling.value).toBe(false);

    await vi.advanceTimersByTimeAsync(15000);
    await flushPromises();
    expect(spy).toHaveBeenCalledTimes(2);
    scope.stop();
  });

  it('作用域卸载时自动清理定时器不再继续轮询', async () => {
    const spy = vi.spyOn(runsApi, 'getRunDetail').mockResolvedValue(makeRunDetail('pending'));
    const rid = ref(15);
    const scope = effectScope();
    scope.run(() => useRunPolling(rid));

    await flushPromises();
    expect(spy).toHaveBeenCalledTimes(1);

    scope.stop();
    await vi.advanceTimersByTimeAsync(6000);
    await flushPromises();
    expect(spy).toHaveBeenCalledTimes(1);
  });
});
