import { describe, expect, it } from 'vitest';
import type {
  EnvironmentRead,
  PaginatedResult,
  ProjectCoverageReport,
  RunComparisonRead,
  TestCaseRead,
  TestRunRead,
  TestSuiteRead,
} from '@/api/types';
import { createEnvironmentsLoadController } from '@/views/EnvironmentsView.vue';
import { createEndpointsRequestController } from '@/views/EndpointsView.vue';
import { createRunsLoadController } from '@/views/RunsView.vue';
import { createHydrateCaseIdsGuard } from '@/views/SuitesView.vue';
import {
  createRunDetailStateGuards,
  type RunDetailStateGuardDeps,
} from '@/views/RunDetailView.vue';
import runDetailViewSource from '@/views/RunDetailView.vue?raw';
import suitesViewSource from '@/views/SuitesView.vue?raw';

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (reason?: unknown) => void;
}

function deferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeCase(id: number): TestCaseRead {
  return { id, case_code: `C${id}`, name: `用例 ${id}` } as unknown as TestCaseRead;
}

function makeComparison(currentRunId: number, baseRunId: number | null): RunComparisonRead {
  return {
    current_run_id: currentRunId,
    base_run_id: baseRunId,
    duration_delta_ms: 0,
    regressed_count: 0,
    fixed_count: 0,
    persistent_failure_count: 0,
    new_case_count: 0,
    regressed: [],
    fixed: [],
    persistent_failures: [],
    new_cases: [],
  };
}

function makeEnvironment(id: number, name = `环境 ${id}`): EnvironmentRead {
  return { id, name, base_url: `http://127.0.0.1:${8000 + id}` } as unknown as EnvironmentRead;
}

function makeRun(id: number): TestRunRead {
  return { id } as unknown as TestRunRead;
}

function makeProjectCoverage(projectId: number): ProjectCoverageReport {
  return { project_id: projectId } as unknown as ProjectCoverageReport;
}

function makeGuardDeps(
  overrides: Partial<RunDetailStateGuardDeps> = {},
): RunDetailStateGuardDeps {
  const pagination = overrides.pagination ?? { page: 1, pageSize: 50, itemCount: 0 };
  return {
    getPid: overrides.getPid ?? (() => 1),
    getRid: overrides.getRid ?? (() => 1),
    pagination,
    getOffset: overrides.getOffset ?? (() => 0),
    resetPage:
      overrides.resetPage ??
      (() => {
        pagination.page = 1;
      }),
    listCaseRepairProposals: overrides.listCaseRepairProposals ?? (async () => []),
    listCaseRevisions: overrides.listCaseRevisions ?? (async () => []),
    listRunCaseResults:
      overrides.listRunCaseResults ?? (async () => ({ items: [], total: 0 })),
    listEnvironments: overrides.listEnvironments ?? (async () => []),
    compareRun: overrides.compareRun,
    isPolling: overrides.isPolling,
    hasRunDetail: overrides.hasRunDetail,
  };
}

function extractWatchPidBlock(source: string): string {
  const match = source.match(/watch\(pid, \(\) => \{([\s\S]*?)\n\}\);/);
  return match?.[1] ?? '';
}

describe('R2-D3b FINAL-P1-75 SuitesView hydrateCaseIds 竞态守卫', () => {
  it('同项目两次并发补齐：较早请求先返回不提前解锁且旧结果被丢弃，最新请求完成才解锁', async () => {
    const currentPid = 1;
    const cache = new Map<number, TestCaseRead>();
    const firstReq = deferred<TestCaseRead[]>();
    const secondReq = deferred<TestCaseRead[]>();
    const queue = [firstReq, secondReq];
    const requested: Array<{ pid: number; ids: number[] }> = [];
    const errors: unknown[] = [];
    const guard = createHydrateCaseIdsGuard({
      getPid: () => currentPid,
      hasCachedCase: (id) => cache.has(id),
      listCasesByIds: (pid, ids) => {
        requested.push({ pid, ids: [...ids] });
        const next = queue.shift();
        if (!next) throw new Error('unexpected request');
        return next.promise;
      },
      mergeCasesIntoCache: (items) => {
        for (const item of items) cache.set(item.id, item);
      },
      onError: (err) => errors.push(err),
    });

    const loadA = guard.hydrateCaseIds([1]);
    const loadB = guard.hydrateCaseIds([2]);
    expect(guard.hydratingCaseIds.value).toBe(true);
    expect(requested).toEqual([
      { pid: 1, ids: [1] },
      { pid: 1, ids: [2] },
    ]);

    firstReq.resolve([makeCase(1)]);
    await loadA;
    expect(guard.hydratingCaseIds.value).toBe(true);
    expect(cache.has(1)).toBe(false);

    secondReq.resolve([makeCase(2)]);
    await loadB;
    expect(guard.hydratingCaseIds.value).toBe(false);
    expect(cache.has(2)).toBe(true);
    expect(errors).toEqual([]);
  });

  it('同项目并发且最新请求先返回时安全解锁，迟到的旧响应仍被丢弃', async () => {
    const cache = new Map<number, TestCaseRead>();
    const firstReq = deferred<TestCaseRead[]>();
    const secondReq = deferred<TestCaseRead[]>();
    const queue = [firstReq, secondReq];
    const guard = createHydrateCaseIdsGuard({
      getPid: () => 1,
      hasCachedCase: (id) => cache.has(id),
      listCasesByIds: () => {
        const next = queue.shift();
        if (!next) throw new Error('unexpected request');
        return next.promise;
      },
      mergeCasesIntoCache: (items) => {
        for (const item of items) cache.set(item.id, item);
      },
    });

    const loadA = guard.hydrateCaseIds([1]);
    const loadB = guard.hydrateCaseIds([2]);

    secondReq.resolve([makeCase(2)]);
    await loadB;
    expect(guard.hydratingCaseIds.value).toBe(false);
    expect(cache.has(2)).toBe(true);

    firstReq.resolve([makeCase(1)]);
    await loadA;
    expect(guard.hydratingCaseIds.value).toBe(false);
    expect(cache.has(1)).toBe(false);
  });

  it('跨项目切换立即解锁并作废旧请求，旧响应不锁新项目也不污染新项目缓存', async () => {
    let currentPid = 1;
    const cache = new Map<number, TestCaseRead>();
    const oldReq = deferred<TestCaseRead[]>();
    const newReq = deferred<TestCaseRead[]>();
    const requests: Array<{ pid: number; ids: number[] }> = [];
    const errors: unknown[] = [];
    const guard = createHydrateCaseIdsGuard({
      getPid: () => currentPid,
      hasCachedCase: (id) => cache.has(id),
      listCasesByIds: (pid, ids) => {
        requests.push({ pid, ids: [...ids] });
        return requests.length === 1 ? oldReq.promise : newReq.promise;
      },
      mergeCasesIntoCache: (items) => {
        for (const item of items) cache.set(item.id, item);
      },
      onError: (err) => errors.push(err),
    });

    const oldLoad = guard.hydrateCaseIds([10]);
    expect(guard.hydratingCaseIds.value).toBe(true);

    currentPid = 2;
    guard.resetOnProjectChange();
    expect(guard.hydratingCaseIds.value).toBe(false);

    const newLoad = guard.hydrateCaseIds([20]);
    expect(guard.hydratingCaseIds.value).toBe(true);

    oldReq.resolve([makeCase(10)]);
    await oldLoad;
    expect(cache.has(10)).toBe(false);
    expect(guard.hydratingCaseIds.value).toBe(true);
    expect(errors).toEqual([]);

    newReq.resolve([makeCase(20)]);
    await newLoad;
    expect(guard.hydratingCaseIds.value).toBe(false);
    expect(cache.has(20)).toBe(true);
    expect(requests).toEqual([
      { pid: 1, ids: [10] },
      { pid: 2, ids: [20] },
    ]);
  });

  it('过期请求失败静默丢弃，不触发错误提示也不改写锁态与缓存', async () => {
    let currentPid = 1;
    const cache = new Map<number, TestCaseRead>();
    const oldReq = deferred<TestCaseRead[]>();
    const errors: unknown[] = [];
    const guard = createHydrateCaseIdsGuard({
      getPid: () => currentPid,
      hasCachedCase: (id) => cache.has(id),
      listCasesByIds: () => oldReq.promise,
      mergeCasesIntoCache: (items) => {
        for (const item of items) cache.set(item.id, item);
      },
      onError: (err) => errors.push(err),
    });

    const oldLoad = guard.hydrateCaseIds([1]);
    currentPid = 2;
    guard.resetOnProjectChange();
    oldReq.reject(new Error('stale failure'));
    await oldLoad;

    expect(errors).toEqual([]);
    expect(guard.hydratingCaseIds.value).toBe(false);
    expect(cache.size).toBe(0);
  });
});

describe('R2-D3b FINAL-P2-094 RunDetailView comparison 竞态守卫', () => {
  it('切换 rid 立即清空 comparison，迟到响应按 seq 与 rid 双重守卫丢弃', async () => {
    let currentRid = 1;
    const pending: Array<Deferred<RunComparisonRead>> = [];
    const guard = createRunDetailStateGuards(
      makeGuardDeps({
        getRid: () => currentRid,
        hasRunDetail: () => true,
        isPolling: () => false,
        compareRun: () => {
          const item = deferred<RunComparisonRead>();
          pending.push(item);
          return item.promise;
        },
      }),
    );

    const loadRun1 = guard.loadComparison();
    expect(pending).toHaveLength(1);

    currentRid = 2;
    guard.comparison.value = makeComparison(1, 0);
    guard.resetForRunChange();
    expect(guard.comparison.value).toBeNull();

    const loadRun2 = guard.loadComparison();
    expect(pending).toHaveLength(2);

    pending[0].resolve(makeComparison(1, 0));
    await loadRun1;
    expect(guard.comparison.value).toBeNull();

    pending[1].resolve(makeComparison(2, 1));
    await loadRun2;
    expect(guard.comparison.value?.current_run_id).toBe(2);

    // rid 漂移后旧 Run 的迟到失败不得清空当前对比结果
    const staleFailLoad = guard.loadComparison();
    currentRid = 3;
    const currentLoad = guard.loadComparison();
    pending[3].resolve(makeComparison(3, 2));
    await currentLoad;
    expect(guard.comparison.value?.current_run_id).toBe(3);

    pending[2].reject(new Error('stale failure'));
    await staleFailLoad;
    expect(guard.comparison.value?.current_run_id).toBe(3);

    // rid 漂移后旧 Run 的迟到成功同样不得覆盖当前结果
    const staleSuccessLoad = guard.loadComparison();
    currentRid = 4;
    pending[4].resolve(makeComparison(3, 2));
    await staleSuccessLoad;
    expect(guard.comparison.value?.current_run_id).toBe(3);

    // 当前 Run 对比失败时才清空
    const currentFailLoad = guard.loadComparison();
    pending[5].reject(new Error('current failure'));
    await currentFailLoad;
    expect(guard.comparison.value).toBeNull();
  });

  it('轮询中或缺少 runDetail 时不发起对比请求', async () => {
    let polling = true;
    let hasDetail = false;
    let calls = 0;
    const guard = createRunDetailStateGuards(
      makeGuardDeps({
        isPolling: () => polling,
        hasRunDetail: () => hasDetail,
        compareRun: async () => {
          calls += 1;
          return makeComparison(1, 0);
        },
      }),
    );

    await guard.loadComparison();
    expect(calls).toBe(0);

    polling = false;
    await guard.loadComparison();
    expect(calls).toBe(0);

    hasDetail = true;
    await guard.loadComparison();
    expect(calls).toBe(1);
    expect(guard.comparison.value?.current_run_id).toBe(1);
  });
});

describe('R2-D3b P2-091/092/093/094 五视图竞态与二次确认接线', () => {
  it('SuitesView 在切换项目时重置 hydrate 守卫并保留保存按钮锁定绑定', () => {
    const watchBlock = extractWatchPidBlock(suitesViewSource);
    expect(watchBlock).toContain('resetHydrateCaseIdsGuard();');
    expect(suitesViewSource).toContain('createHydrateCaseIdsGuard');
    expect(suitesViewSource).toContain(':disabled="hydratingCaseIds"');
  });

  it('P2-091 环境列表：项目 A 迟到成功不污染项目 B 列表与 loading，B 返回后才解锁', async () => {
    let currentPid = 1;
    const reqA = deferred<EnvironmentRead[]>();
    const reqB = deferred<EnvironmentRead[]>();
    const errors: unknown[] = [];
    const controller = createEnvironmentsLoadController({
      getPid: () => currentPid,
      listEnvironments: (pid) => (pid === 1 ? reqA.promise : reqB.promise),
      onError: (error) => errors.push(error),
    });

    const loadA = controller.loadEnvironments();
    expect(controller.loading.value).toBe(true);

    currentPid = 2;
    controller.resetForProjectChange();
    expect(controller.loading.value).toBe(false);
    expect(controller.environments.value).toEqual([]);

    const loadB = controller.loadEnvironments();
    expect(controller.loading.value).toBe(true);

    reqA.resolve([makeEnvironment(1, 'A 环境')]);
    await loadA;
    expect(controller.environments.value).toEqual([]);
    expect(controller.loading.value).toBe(true);
    expect(errors).toEqual([]);

    const envB = makeEnvironment(2, 'B 环境');
    reqB.resolve([envB]);
    await loadB;
    expect(controller.environments.value).toEqual([envB]);
    expect(controller.loading.value).toBe(false);
    expect(errors).toEqual([]);
  });

  it('P2-091 环境列表：项目 A 迟到失败静默吞掉，不弹 toast 也不熄灭项目 B 的 loading', async () => {
    let currentPid = 1;
    const reqA = deferred<EnvironmentRead[]>();
    const reqB = deferred<EnvironmentRead[]>();
    const errors: unknown[] = [];
    const controller = createEnvironmentsLoadController({
      getPid: () => currentPid,
      listEnvironments: (pid) => (pid === 1 ? reqA.promise : reqB.promise),
      onError: (error) => errors.push(error),
    });

    const loadA = controller.loadEnvironments();
    currentPid = 2;
    controller.resetForProjectChange();
    const loadB = controller.loadEnvironments();
    expect(controller.loading.value).toBe(true);

    reqA.reject(new Error('stale environment failure'));
    await loadA;
    expect(errors).toEqual([]);
    expect(controller.loading.value).toBe(true);
    expect(controller.environments.value).toEqual([]);

    const envB = makeEnvironment(2, 'B 环境');
    reqB.resolve([envB]);
    await loadB;
    expect(errors).toEqual([]);
    expect(controller.loading.value).toBe(false);
    expect(controller.environments.value).toEqual([envB]);
  });

  it('P2-092 覆盖率弹窗与环境列表：切项目立即关闭弹窗并丢弃 A 迟到报告与环境列表', async () => {
    let currentPid = 1;
    const coverageA = deferred<ProjectCoverageReport>();
    const coverageB = deferred<ProjectCoverageReport>();
    const envsA = deferred<EnvironmentRead[]>();
    const envsB = deferred<EnvironmentRead[]>();
    const coverageErrors: unknown[] = [];
    const controller = createEndpointsRequestController({
      getPid: () => currentPid,
      getProjectCoverage: (pid) => (pid === 1 ? coverageA.promise : coverageB.promise),
      listEnvironments: (pid) => (pid === 1 ? envsA.promise : envsB.promise),
      onCoverageError: (error) => coverageErrors.push(error),
    });

    const openA = controller.openProjectCoverageModal();
    const loadEnvA = controller.loadEnvironmentsData();
    expect(controller.coverageModalVisible.value).toBe(true);
    expect(controller.coverageLoading.value).toBe(true);

    currentPid = 2;
    controller.resetForProjectChange();
    expect(controller.coverageModalVisible.value).toBe(false);
    expect(controller.coverageLoading.value).toBe(false);
    expect(controller.projectCoverage.value).toBeNull();
    expect(controller.environments.value).toEqual([]);

    const openB = controller.openProjectCoverageModal();
    const loadEnvB = controller.loadEnvironmentsData();
    expect(controller.coverageModalVisible.value).toBe(true);
    expect(controller.coverageLoading.value).toBe(true);

    coverageA.resolve(makeProjectCoverage(1));
    envsA.resolve([makeEnvironment(1, 'A 环境')]);
    await Promise.all([openA, loadEnvA]);
    expect(controller.coverageModalVisible.value).toBe(true);
    expect(controller.coverageLoading.value).toBe(true);
    expect(controller.projectCoverage.value).toBeNull();
    expect(controller.environments.value).toEqual([]);
    expect(coverageErrors).toEqual([]);

    const reportB = makeProjectCoverage(2);
    const envB = makeEnvironment(2, 'B 环境');
    coverageB.resolve(reportB);
    envsB.resolve([envB]);
    await Promise.all([openB, loadEnvB]);
    expect(controller.projectCoverage.value).toEqual(reportB);
    expect(controller.environments.value).toEqual([envB]);
    expect(controller.coverageLoading.value).toBe(false);
  });

  it('P2-092 覆盖率弹窗与环境列表：旧项目 A 迟到失败不污染项目 B 弹窗状态与数据', async () => {
    let currentPid = 1;
    const coverageA = deferred<ProjectCoverageReport>();
    const coverageB = deferred<ProjectCoverageReport>();
    const envsA = deferred<EnvironmentRead[]>();
    const envsB = deferred<EnvironmentRead[]>();
    const coverageErrors: unknown[] = [];
    const controller = createEndpointsRequestController({
      getPid: () => currentPid,
      getProjectCoverage: (pid) => (pid === 1 ? coverageA.promise : coverageB.promise),
      listEnvironments: (pid) => (pid === 1 ? envsA.promise : envsB.promise),
      onCoverageError: (error) => coverageErrors.push(error),
    });

    const openA = controller.openProjectCoverageModal();
    const loadEnvA = controller.loadEnvironmentsData();
    currentPid = 2;
    controller.resetForProjectChange();
    const openB = controller.openProjectCoverageModal();
    const loadEnvB = controller.loadEnvironmentsData();

    const reportB = makeProjectCoverage(2);
    const envB = makeEnvironment(2, 'B 环境');
    coverageB.resolve(reportB);
    envsB.resolve([envB]);
    await Promise.all([openB, loadEnvB]);
    expect(controller.projectCoverage.value).toEqual(reportB);
    expect(controller.environments.value).toEqual([envB]);
    expect(controller.coverageLoading.value).toBe(false);

    coverageA.reject(new Error('stale coverage failure'));
    envsA.reject(new Error('stale environment failure'));
    await Promise.all([openA, loadEnvA]);
    expect(coverageErrors).toEqual([]);
    expect(controller.projectCoverage.value).toEqual(reportB);
    expect(controller.environments.value).toEqual([envB]);
    expect(controller.coverageModalVisible.value).toBe(true);
    expect(controller.coverageLoading.value).toBe(false);
  });

  it('P2-093 运行历史：项目 A 迟到成功不熄灭项目 B 的 loading 且不污染 runs/loadError', async () => {
    let currentPid = 1;
    const runA = deferred<PaginatedResult<TestRunRead>>();
    const suiteA = deferred<PaginatedResult<TestSuiteRead>>();
    const envA = deferred<EnvironmentRead[]>();
    const runB = deferred<PaginatedResult<TestRunRead>>();
    const suiteB = deferred<PaginatedResult<TestSuiteRead>>();
    const envB = deferred<EnvironmentRead[]>();
    const errors: unknown[] = [];
    const controller = createRunsLoadController({
      getPid: () => currentPid,
      listRuns: (pid) => (pid === 1 ? runA.promise : runB.promise),
      listSuites: (pid) => (pid === 1 ? suiteA.promise : suiteB.promise),
      listEnvironments: (pid) => (pid === 1 ? envA.promise : envB.promise),
      getPageSize: () => 20,
      getOffset: () => 0,
      clampPageIfOutOfRange: () => false,
      onError: (error) => errors.push(error),
    });

    const loadA = controller.loadRuns();
    expect(controller.loading.value).toBe(true);

    currentPid = 2;
    controller.resetForProjectChange();
    expect(controller.loading.value).toBe(false);
    expect(controller.runs.value).toEqual([]);
    expect(controller.loadError.value).toBe(false);
    expect(controller.total.value).toBe(0);

    const loadB = controller.loadRuns();
    expect(controller.loading.value).toBe(true);

    runA.resolve({ items: [makeRun(1)], total: 1 });
    suiteA.resolve({ items: [], total: 0 });
    envA.resolve([makeEnvironment(1, 'A 环境')]);
    await loadA;
    expect(controller.loading.value).toBe(true);
    expect(controller.runs.value).toEqual([]);
    expect(controller.total.value).toBe(0);
    expect(controller.loadError.value).toBe(false);
    expect(errors).toEqual([]);

    const runBItem = makeRun(2);
    runB.resolve({ items: [runBItem], total: 1 });
    suiteB.resolve({ items: [], total: 0 });
    envB.resolve([makeEnvironment(2, 'B 环境')]);
    await loadB;
    expect(controller.loading.value).toBe(false);
    expect(controller.runs.value).toEqual([runBItem]);
    expect(controller.total.value).toBe(1);
    expect(controller.loadError.value).toBe(false);
  });

  it('P2-093 运行历史：项目 A 迟到失败静默丢弃，不熄灭 B 的 loading 也不污染 B 的状态', async () => {
    let currentPid = 1;
    const runA = deferred<PaginatedResult<TestRunRead>>();
    const suiteA = deferred<PaginatedResult<TestSuiteRead>>();
    const envA = deferred<EnvironmentRead[]>();
    const runB = deferred<PaginatedResult<TestRunRead>>();
    const suiteB = deferred<PaginatedResult<TestSuiteRead>>();
    const envB = deferred<EnvironmentRead[]>();
    const errors: unknown[] = [];
    const controller = createRunsLoadController({
      getPid: () => currentPid,
      listRuns: (pid) => (pid === 1 ? runA.promise : runB.promise),
      listSuites: (pid) => (pid === 1 ? suiteA.promise : suiteB.promise),
      listEnvironments: (pid) => (pid === 1 ? envA.promise : envB.promise),
      getPageSize: () => 20,
      getOffset: () => 0,
      clampPageIfOutOfRange: () => false,
      onError: (error) => errors.push(error),
    });

    const loadA = controller.loadRuns();
    currentPid = 2;
    controller.resetForProjectChange();
    const loadB = controller.loadRuns();
    expect(controller.loading.value).toBe(true);

    runA.reject(new Error('stale runs failure'));
    await loadA;
    expect(errors).toEqual([]);
    expect(controller.loading.value).toBe(true);
    expect(controller.loadError.value).toBe(false);
    expect(controller.runs.value).toEqual([]);

    const runBItem = makeRun(2);
    runB.resolve({ items: [runBItem], total: 1 });
    suiteB.resolve({ items: [], total: 0 });
    envB.resolve([makeEnvironment(2, 'B 环境')]);
    await loadB;
    expect(controller.loading.value).toBe(false);
    expect(controller.loadError.value).toBe(false);
    expect(controller.runs.value).toEqual([runBItem]);
    expect(controller.total.value).toBe(1);
  });

  it('P2-093 运行历史：当前项目失败设置 loadError 供 NAlert 展示，重新加载成功后清除', async () => {
    const currentPid = 2;
    const firstRun = deferred<PaginatedResult<TestRunRead>>();
    const firstSuite = deferred<PaginatedResult<TestSuiteRead>>();
    const firstEnv = deferred<EnvironmentRead[]>();
    const retryRun = deferred<PaginatedResult<TestRunRead>>();
    const retrySuite = deferred<PaginatedResult<TestSuiteRead>>();
    const retryEnv = deferred<EnvironmentRead[]>();
    let attempt = 0;
    const errors: unknown[] = [];
    const controller = createRunsLoadController({
      getPid: () => currentPid,
      listRuns: () => (attempt === 0 ? firstRun.promise : retryRun.promise),
      listSuites: () => (attempt === 0 ? firstSuite.promise : retrySuite.promise),
      listEnvironments: () => (attempt === 0 ? firstEnv.promise : retryEnv.promise),
      getPageSize: () => 20,
      getOffset: () => 0,
      clampPageIfOutOfRange: () => false,
      onError: (error) => errors.push(error),
    });

    const failedLoad = controller.loadRuns();
    attempt = 1;
    firstRun.reject(new Error('current project failure'));
    await failedLoad;
    expect(controller.loading.value).toBe(false);
    expect(controller.loadError.value).toBe(true);
    expect(errors).toHaveLength(1);

    const retryLoad = controller.loadRuns();
    expect(controller.loading.value).toBe(true);
    expect(controller.loadError.value).toBe(true);
    const recoveredRun = makeRun(9);
    retryRun.resolve({ items: [recoveredRun], total: 1 });
    retrySuite.resolve({ items: [], total: 0 });
    retryEnv.resolve([makeEnvironment(2, 'B 环境')]);
    await retryLoad;
    expect(controller.loading.value).toBe(false);
    expect(controller.loadError.value).toBe(false);
    expect(controller.runs.value).toEqual([recoveredRun]);
    expect(controller.total.value).toBe(1);
  });

  it('RunDetailView 为隔离验证/确认应用/拒绝/回滚接入 NPopconfirm 二次确认并保留高危 409 确认', () => {
    expect(runDetailViewSource).toContain('NPopconfirm');
    const popconfirms = runDetailViewSource.match(/<NPopconfirm\b/g) ?? [];
    expect(popconfirms.length).toBeGreaterThanOrEqual(4);
    expect(runDetailViewSource).toContain('@positive-click="handleVerifyProposal(prop)"');
    expect(runDetailViewSource).toContain('@positive-click="handleApplyProposal(prop)"');
    expect(runDetailViewSource).toContain('@positive-click="handleRejectProposal(prop)"');
    expect(runDetailViewSource).toContain('@positive-click="handleRollbackRevision(rev)"');
    expect(runDetailViewSource).toContain('comparisonSeq += 1;');
    expect(runDetailViewSource).toContain('seq !== comparisonSeq || deps.getRid() !== reqRid');
    expect(runDetailViewSource).toContain('confirmHighRiskAction(');
  });
});
