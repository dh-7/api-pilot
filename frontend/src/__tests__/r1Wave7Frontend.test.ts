import { describe, expect, it } from 'vitest';
import * as jsYaml from 'js-yaml';
import type { AxiosAdapter, InternalAxiosRequestConfig } from 'axios';
import { ApiClientError, apiClient } from '@/api/client';
import { importDataFile, upsertDataFile } from '@/api/dataFiles';
import type {
  AssertionType,
  CaseResultRead,
  CaseRevisionRead,
  DataFileRead,
  EnvironmentRead,
  RepairProposalRead,
  RunComparisonRead,
} from '@/api/types';
import {
  applySourceDataToFormState,
  buildPayloadFromForm,
  createEmptyCaseFormState,
  parseYamlToPayload,
} from '@/utils/caseFormCodec';
import { formatExpectedForInput, parseExpectedValue } from '@/utils/caseFormHelpers';
import {
  normalizeDataFileNameForCompare,
  resolveCreateOrImportOverwrite,
  suggestAvailableDataFileName,
} from '@/views/DataFilesView.vue';
import {
  buildRunResultStatusQuery,
  createRunDetailStateGuards,
  type RunDetailStateGuardDeps,
} from '@/views/RunDetailView.vue';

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

function deferredQueue<T>() {
  const items: Array<Deferred<T>> = [];
  return {
    enqueue(): Deferred<T> {
      const item = deferred<T>();
      items.push(item);
      return item;
    },
    next(): Promise<T> {
      const item = items.shift();
      if (!item) {
        throw new Error('unexpected API call');
      }
      return item.promise;
    },
  };
}

function makeDataFile(
  filename: string,
  rows: Array<Record<string, unknown>> = [],
): DataFileRead {
  return {
    filename,
    data_file: `data/${filename}`,
    row_count: rows.length,
    rows,
  };
}

function makeCaseResult(id: number, caseId: number | null): CaseResultRead {
  return {
    id,
    run_id: 1,
    case_id: caseId,
    case_name: `用例 ${id}`,
    status: 'failed',
    duration_ms: 12,
    actual_request: {},
    actual_response: {},
    assertion_results: [],
    error_msg: null,
    ai_diagnosis: null,
  };
}

function makeProposal(id: number, caseId: number): RepairProposalRead {
  return {
    id,
    case_result_id: id * 10,
    case_id: caseId,
    diagnosis_category: 'outdated_case',
    status: 'draft',
    target_scope: 'case_spec',
    dataset_row_index: null,
    summary: `提案 ${id}`,
    patch_json: {},
    unified_diff: '',
    verification_result: null,
    audit_log: [],
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  };
}

function makeRevision(id: number, caseId: number, version: number): CaseRevisionRead {
  return {
    id,
    case_id: caseId,
    version,
    snapshot_json: {},
    change_summary: 'baseline',
    source: 'manual',
    created_at: '2026-01-01T00:00:00Z',
  };
}

function makeEnvironment(projectId: number, id: number): EnvironmentRead {
  return {
    id,
    project_id: projectId,
    name: `环境 ${id}`,
    base_url: 'http://localhost:8000',
    global_vars: {},
    created_at: '2026-01-01T00:00:00Z',
  };
}

function makeComparison(runId: number): RunComparisonRead {
  return {
    current_run_id: runId,
    base_run_id: null,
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

function makeGuardDeps(
  overrides: Partial<RunDetailStateGuardDeps> = {},
): RunDetailStateGuardDeps {
  const pagination = overrides.pagination ?? { page: 1, pageSize: 50, itemCount: 0 };
  return {
    getPid: overrides.getPid ?? (() => 1),
    getRid: overrides.getRid ?? (() => 1),
    pagination,
    getOffset:
      overrides.getOffset ?? (() => (pagination.page - 1) * pagination.pageSize),
    resetPage:
      overrides.resetPage ??
      (() => {
        pagination.page = 1;
      }),
    listCaseRepairProposals:
      overrides.listCaseRepairProposals ?? (async () => []),
    listCaseRevisions: overrides.listCaseRevisions ?? (async () => []),
    listRunCaseResults:
      overrides.listRunCaseResults ?? (async () => ({ items: [], total: 0 })),
    listEnvironments: overrides.listEnvironments ?? (async () => []),
  };
}

describe('R1-WP15 P1-68 var_eq/var_contains 类型往返', () => {
  it('formatExpectedForInput 与 parseExpectedValue 保留 boolean/null/number/object/array/string 严格类型', () => {
    const values: unknown[] = [
      true,
      false,
      null,
      42,
      { k: 1 },
      [1, 2],
      'true',
      '42',
      'null',
      'hello',
    ];
    const types: AssertionType[] = ['var_eq', 'var_contains'];
    for (const type of types) {
      for (const value of values) {
        const raw = formatExpectedForInput(value, type);
        expect(parseExpectedValue(raw, type)).toStrictEqual(value);
      }
    }

    // 字符串字面量形似非字符串字面量时自动加双引号，普通字符串保持原样
    expect(formatExpectedForInput('true', 'var_eq')).toBe('"true"');
    expect(formatExpectedForInput('42', 'var_contains')).toBe('"42"');
    expect(formatExpectedForInput('null', 'var_eq')).toBe('"null"');
    expect(formatExpectedForInput('hello', 'var_eq')).toBe('hello');
    expect(formatExpectedForInput(null, 'var_eq')).toBe('null');
    expect(formatExpectedForInput(false, 'var_contains')).toBe('false');
    expect(formatExpectedForInput({ k: 1 }, 'var_eq')).toBe('{"k":1}');
    expect(formatExpectedForInput([1, 2], 'var_contains')).toBe('[1,2]');

    // 前导零仍保留为字符串，避免破坏既有变量断言输入
    expect(parseExpectedValue('007', 'var_eq')).toBe('007');
    expect(parseExpectedValue('007', 'var_contains')).toBe('007');
    expect(parseExpectedValue('"007"', 'var_eq')).toBe('007');
    expect(parseExpectedValue('"true"', 'var_contains')).toBe('true');
  });

  it('caseFormCodec 表单 ↔ Payload ↔ YAML 往返透传 var_eq/var_contains 期望值（含 null）', () => {
    const expectedValues: unknown[] = [
      true,
      false,
      null,
      42,
      { k: 1 },
      [1, 2],
      'true',
      '42',
      'null',
      'hello',
    ];
    const form = createEmptyCaseFormState();
    form.name = 'var 断言类型往返';
    form.path = '/api/vars';
    form.assertions = expectedValues.map((value, index) => ({
      uid: index + 1,
      type: (index % 2 === 0 ? 'var_eq' : 'var_contains') as AssertionType,
      target: `var_${index}`,
      expectedRaw: formatExpectedForInput(value, index % 2 === 0 ? 'var_eq' : 'var_contains'),
    }));

    const payload = buildPayloadFromForm(form);
    expect(payload.assertions?.map((item) => item.expected)).toStrictEqual(expectedValues);

    const yamlText = jsYaml.dump(
      { name: form.name, request: payload.request, assertions: payload.assertions },
      { noRefs: true, lineWidth: -1, sortKeys: false },
    );
    const parsed = parseYamlToPayload(yamlText, {
      endpoint_id: null,
      is_ai_generated: false,
    });
    const restored = createEmptyCaseFormState();
    applySourceDataToFormState(restored, parsed);
    const rebuilt = buildPayloadFromForm(restored);
    expect(rebuilt.assertions?.map((item) => item.expected)).toStrictEqual(expectedValues);

    // 直接从原始断言源数据恢复时，null 期望值也不丢失
    const fromSource = createEmptyCaseFormState();
    applySourceDataToFormState(fromSource, {
      assertions: [
        { type: 'var_eq', target: 'nil_var', expected: null },
        { type: 'var_contains', target: 'nil_contains', expected: null },
      ],
    });
    expect(fromSource.assertions.map((item) => item.expectedRaw)).toStrictEqual(['null', 'null']);
    expect(
      buildPayloadFromForm(fromSource, { requireName: false }).assertions?.map(
        (item) => item.expected,
      ),
    ).toStrictEqual([null, null]);
  });
});

describe('R1-WP15 P1-70 数据文件防误覆写', () => {
  it('api/dataFiles 仅显式传入 overwrite 时透传查询参数，旧 3 参调用保持兼容', async () => {
    const calls: InternalAxiosRequestConfig[] = [];
    const adapter: AxiosAdapter = async (config) => {
      calls.push(config);
      return {
        data: makeDataFile('orders.yaml'),
        status: 200,
        statusText: 'OK',
        headers: {},
        config,
      };
    };
    const originalAdapter = apiClient.defaults.adapter;
    apiClient.defaults.adapter = adapter;
    try {
      await upsertDataFile(1, 'orders.yaml', { rows: [] });
      expect(calls[0]?.url).toBe('/api/v1/projects/1/data-files/orders.yaml');
      expect(calls[0]?.method).toBe('put');
      expect(calls[0]?.params).toBeUndefined();

      await upsertDataFile(1, 'orders.yaml', { rows: [] }, { overwrite: false });
      expect(calls[1]?.params).toEqual({ overwrite: false });
      await upsertDataFile(1, 'orders.yaml', { rows: [] }, { overwrite: true });
      expect(calls[2]?.params).toEqual({ overwrite: true });

      const file = new Blob(['a,b\n1,2'], { type: 'text/csv' }) as unknown as File;
      await importDataFile(1, file);
      expect(calls[3]?.url).toBe('/api/v1/projects/1/data-files/import');
      expect(calls[3]?.params).toBeUndefined();

      await importDataFile(1, file, { overwrite: false });
      expect(calls[4]?.params).toEqual({ overwrite: 'false' });

      await importDataFile(1, file, {
        targetFilename: 'Orders.yaml',
        sheetName: 'Sheet1',
        overwrite: true,
      });
      expect(calls[5]?.params).toEqual({
        target_filename: 'Orders.yaml',
        sheet_name: 'Sheet1',
        overwrite: 'true',
      });
    } finally {
      apiClient.defaults.adapter = originalAdapter;
    }
  });

  it('新建/导入查重按扩展名与大小写归一化，默认 overwrite=false，冲突需确认后覆盖', async () => {
    expect(normalizeDataFileNameForCompare('Orders.CSV')).toBe('orders.yaml');
    expect(normalizeDataFileNameForCompare('data/Orders.xlsx')).toBe('orders.yaml');
    expect(normalizeDataFileNameForCompare('Orders.yml')).toBe('orders.yaml');
    expect(suggestAvailableDataFileName([])).toBe('orders.yaml');
    expect(suggestAvailableDataFileName(['orders.yaml'])).toBe('orders_2.yaml');
    expect(suggestAvailableDataFileName(['Orders.CSV'])).toBe('orders_2.yaml');

    // 1) 无同名文件：直接以 overwrite=false 写入，无需确认
    const writes: boolean[] = [];
    let confirmCalls = 0;
    const created = await resolveCreateOrImportOverwrite({
      targetFilename: 'orders.yaml',
      existingFilenames: [],
      write: async (overwrite) => {
        writes.push(overwrite);
        return makeDataFile('orders.yaml');
      },
      confirmOverwrite: async () => {
        confirmCalls += 1;
        return true;
      },
    });
    expect(created.status).toBe('saved');
    expect(created.overwrote).toBe(false);
    expect(writes).toEqual([false]);
    expect(confirmCalls).toBe(0);

    // 2) 前端列表命中同名（扩展名/大小写归一化）：取消确认则不发起覆盖写入
    writes.length = 0;
    const cancelled = await resolveCreateOrImportOverwrite({
      targetFilename: 'orders.yaml',
      existingFilenames: ['Orders.CSV'],
      write: async (overwrite) => {
        writes.push(overwrite);
        return makeDataFile('orders.yaml');
      },
      confirmOverwrite: async (name) => {
        expect(name).toBe('orders.yaml');
        confirmCalls += 1;
        return false;
      },
    });
    expect(cancelled.status).toBe('cancelled');
    expect(cancelled.overwrote).toBe(false);
    expect(writes).toEqual([]);
    expect(confirmCalls).toBe(1);

    // 3) 前端列表命中同名并确认：仅以 overwrite=true 覆盖
    writes.length = 0;
    const overwritten = await resolveCreateOrImportOverwrite({
      targetFilename: 'orders.yaml',
      existingFilenames: ['orders.yaml'],
      write: async (overwrite) => {
        writes.push(overwrite);
        return makeDataFile('orders.yaml');
      },
      confirmOverwrite: async () => true,
    });
    expect(overwritten.status).toBe('saved');
    expect(overwritten.overwrote).toBe(true);
    expect(writes).toEqual([true]);

    // 4) 后端返回 409：首次 overwrite=false 被拦截后进入二次确认，确认后 overwrite=true 重试
    writes.length = 0;
    let conflictConfirmCalls = 0;
    const conflictSaved = await resolveCreateOrImportOverwrite({
      targetFilename: 'orders.csv',
      existingFilenames: [],
      write: async (overwrite) => {
        writes.push(overwrite);
        if (!overwrite) {
          throw new ApiClientError("Data file 'orders.yaml' already exists", 409);
        }
        return makeDataFile('orders.yaml');
      },
      confirmOverwrite: async (name) => {
        expect(name).toBe('orders.yaml');
        conflictConfirmCalls += 1;
        return true;
      },
    });
    expect(conflictSaved.status).toBe('saved');
    expect(conflictSaved.overwrote).toBe(true);
    expect(writes).toEqual([false, true]);
    expect(conflictConfirmCalls).toBe(1);

    // 5) 后端 409 且用户取消：不重试覆盖
    writes.length = 0;
    const conflictCancelled = await resolveCreateOrImportOverwrite({
      targetFilename: 'orders.csv',
      existingFilenames: [],
      write: async (overwrite) => {
        writes.push(overwrite);
        throw new ApiClientError("Data file 'orders.yaml' already exists", 409);
      },
      confirmOverwrite: async () => false,
    });
    expect(conflictCancelled.status).toBe('cancelled');
    expect(writes).toEqual([false]);
  });
});

describe('R1-WP15 P1-72/P1-73 运行详情抽屉与分页竞态守卫', () => {
  it('切换抽屉立即清空提案/版本，乱序迟到 A 响应不得覆盖 B 的提案列表', async () => {
    const propQ = deferredQueue<RepairProposalRead[]>();
    const revQ = deferredQueue<CaseRevisionRead[]>();
    const guard = createRunDetailStateGuards(
      makeGuardDeps({
        listCaseRepairProposals: () => propQ.next(),
        listCaseRevisions: () => revQ.next(),
      }),
    );

    const rowA1 = makeCaseResult(101, 10);
    const rowB = makeCaseResult(201, 20);

    guard.beginResultDrawer(rowA1);
    expect(guard.drawerVisible.value).toBe(true);
    expect(guard.selectedResultId.value).toBe(101);
    expect(guard.selectedResult.value).toStrictEqual(rowA1);

    // 先正常加载 A 的提案/版本
    const propA1 = propQ.enqueue();
    const revA1 = revQ.enqueue();
    const loadA1 = guard.loadRepairAndRevisions(10);
    propA1.resolve([makeProposal(1, 10)]);
    revA1.resolve([makeRevision(1, 10, 1)]);
    await loadA1;
    expect(guard.repairProposals.value.map((item) => item.id)).toEqual([1]);
    expect(guard.caseRevisions.value.map((item) => item.id)).toEqual([1]);

    // A 的第二轮在途加载尚未返回时切换到 B 抽屉
    const propA2 = propQ.enqueue();
    const revA2 = revQ.enqueue();
    const loadA2 = guard.loadRepairAndRevisions(10);

    guard.beginResultDrawer(rowB);
    expect(guard.repairProposals.value).toEqual([]);
    expect(guard.caseRevisions.value).toEqual([]);
    expect(guard.selectedResultId.value).toBe(201);
    expect(guard.selectedResult.value).toStrictEqual(rowB);
    expect(guard.isActiveRepairTarget(10)).toBe(false);
    expect(guard.isActiveRepairTarget(20)).toBe(true);

    const propB = propQ.enqueue();
    const revB = revQ.enqueue();
    const loadB = guard.loadRepairAndRevisions(20);
    propB.resolve([makeProposal(2, 20)]);
    revB.resolve([makeRevision(2, 20, 1)]);
    await loadB;
    expect(guard.repairProposals.value.map((item) => item.id)).toEqual([2]);
    expect(guard.caseRevisions.value.map((item) => item.id)).toEqual([2]);

    // A 的迟到成功响应与迟到异常均被序号/目标守卫丢弃
    propA2.resolve([makeProposal(99, 10)]);
    revA2.resolve([makeRevision(99, 10, 1)]);
    await loadA2;
    expect(guard.repairProposals.value.map((item) => item.id)).toEqual([2]);
    expect(guard.caseRevisions.value.map((item) => item.id)).toEqual([2]);

    const propA3 = propQ.enqueue();
    const revA3 = revQ.enqueue();
    const loadA3 = guard.loadRepairAndRevisions(10);
    propA3.reject(new Error('stale failure'));
    revA3.resolve([]);
    await loadA3;
    expect(guard.repairProposals.value.map((item) => item.id)).toEqual([2]);
    expect(guard.caseRevisions.value.map((item) => item.id)).toEqual([2]);
  });

  it('分页响应按 seq/rid/status/page 守卫丢弃乱序结果', async () => {
    const resultsQ = deferredQueue<{ items: CaseResultRead[]; total: number }>();
    let currentRid = 1;
    const pagination = { page: 1, pageSize: 50, itemCount: 0 };
    const guard = createRunDetailStateGuards(
      makeGuardDeps({
        getRid: () => currentRid,
        pagination,
        getOffset: () => (pagination.page - 1) * pagination.pageSize,
        resetPage: () => {
          pagination.page = 1;
        },
        listRunCaseResults: () => resultsQ.next(),
      }),
    );

    expect(buildRunResultStatusQuery('all')).toBeUndefined();
    expect(buildRunResultStatusQuery('failed')).toBe('failed,error');
    expect(buildRunResultStatusQuery('skipped')).toBe('skipped');

    // status 竞态：all 请求晚于 failed 请求返回时被静默丢弃
    guard.statusFilter.value = 'all';
    const allReq = resultsQ.enqueue();
    const loadAll = guard.loadCaseResultsPage();

    guard.statusFilter.value = 'failed';
    const failedReq = resultsQ.enqueue();
    const loadFailed = guard.loadCaseResultsPage();
    failedReq.resolve({ items: [makeCaseResult(2, 20)], total: 1 });
    await loadFailed;
    expect(guard.caseResultsPage.value.map((item) => item.id)).toEqual([2]);
    expect(pagination.itemCount).toBe(1);

    allReq.resolve({ items: [makeCaseResult(1, 10)], total: 9 });
    await loadAll;
    expect(guard.caseResultsPage.value.map((item) => item.id)).toEqual([2]);
    expect(pagination.itemCount).toBe(1);

    // rid 竞态：旧 run 的迟到响应被 resetForRunChange + 新请求序号丢弃
    const oldRidReq = resultsQ.enqueue();
    const loadOldRid = guard.loadCaseResultsPage();
    currentRid = 2;
    guard.resetForRunChange();
    expect(guard.statusFilter.value).toBe('all');
    const newRidReq = resultsQ.enqueue();
    const loadNewRid = guard.loadCaseResultsPage();
    newRidReq.resolve({ items: [makeCaseResult(3, 30)], total: 4 });
    await loadNewRid;
    expect(guard.caseResultsPage.value.map((item) => item.id)).toEqual([3]);
    expect(pagination.itemCount).toBe(4);

    oldRidReq.resolve({ items: [makeCaseResult(4, 40)], total: 99 });
    await loadOldRid;
    expect(guard.caseResultsPage.value.map((item) => item.id)).toEqual([3]);
    expect(pagination.itemCount).toBe(4);

    // page 竞态：第 1 页迟到响应不得覆盖第 2 页结果
    pagination.page = 1;
    const page1Req = resultsQ.enqueue();
    const loadPage1 = guard.loadCaseResultsPage();
    pagination.page = 2;
    const page2Req = resultsQ.enqueue();
    const loadPage2 = guard.loadCaseResultsPage();
    page2Req.resolve({ items: [makeCaseResult(5, 50)], total: 6 });
    await loadPage2;
    page1Req.resolve({ items: [makeCaseResult(6, 60)], total: 6 });
    await loadPage1;
    expect(guard.caseResultsPage.value.map((item) => item.id)).toEqual([5]);
  });

  it('切换 rid 彻底重置抽屉/提案/版本/对比/筛选/分页并作废在途请求', async () => {
    const propQ = deferredQueue<RepairProposalRead[]>();
    const revQ = deferredQueue<CaseRevisionRead[]>();
    const resultsQ = deferredQueue<{ items: CaseResultRead[]; total: number }>();
    const pagination = { page: 3, pageSize: 50, itemCount: 88 };
    let resetPageCalls = 0;
    const guard = createRunDetailStateGuards(
      makeGuardDeps({
        pagination,
        getOffset: () => (pagination.page - 1) * pagination.pageSize,
        resetPage: () => {
          resetPageCalls += 1;
          pagination.page = 1;
        },
        listCaseRepairProposals: () => propQ.next(),
        listCaseRevisions: () => revQ.next(),
        listRunCaseResults: () => resultsQ.next(),
      }),
    );

    const row = makeCaseResult(101, 10);
    guard.beginResultDrawer(row);
    const propLoad = propQ.enqueue();
    const revLoad = revQ.enqueue();
    const loadRepair = guard.loadRepairAndRevisions(10);
    propLoad.resolve([makeProposal(1, 10)]);
    revLoad.resolve([makeRevision(1, 10, 1)]);
    await loadRepair;
    guard.comparison.value = makeComparison(1);
    guard.statusFilter.value = 'failed';
    guard.caseResultsPage.value = [row];

    // 仍在途的提案/分页请求
    const staleProp = propQ.enqueue();
    const staleRev = revQ.enqueue();
    const staleRepair = guard.loadRepairAndRevisions(10);
    const staleResults = resultsQ.enqueue();
    const stalePageLoad = guard.loadCaseResultsPage();

    guard.resetForRunChange();

    expect(guard.drawerVisible.value).toBe(false);
    expect(guard.selectedResultId.value).toBeNull();
    expect(guard.selectedResult.value).toBeNull();
    expect(guard.repairProposals.value).toEqual([]);
    expect(guard.caseRevisions.value).toEqual([]);
    expect(guard.comparison.value).toBeNull();
    expect(guard.statusFilter.value).toBe('all');
    expect(guard.caseResultsPage.value).toEqual([]);
    expect(pagination.page).toBe(1);
    expect(pagination.itemCount).toBe(0);
    expect(resetPageCalls).toBe(1);
    expect(guard.isActiveRepairTarget(10)).toBe(false);

    staleProp.resolve([makeProposal(777, 10)]);
    staleRev.resolve([makeRevision(777, 10, 1)]);
    await staleRepair;
    staleResults.resolve({ items: [row], total: 1 });
    await stalePageLoad;
    expect(guard.repairProposals.value).toEqual([]);
    expect(guard.caseRevisions.value).toEqual([]);
    expect(guard.caseResultsPage.value).toEqual([]);
    expect(pagination.itemCount).toBe(0);
  });

  it('切换 pid 立即清空旧环境与 verifyEnvId，并作废旧环境请求、仅保留新项目环境列表', async () => {
    const envQ = deferredQueue<EnvironmentRead[]>();
    const requestedPids: number[] = [];
    let currentPid = 1;
    const guard = createRunDetailStateGuards(
      makeGuardDeps({
        getPid: () => currentPid,
        listEnvironments: (pid) => {
          requestedPids.push(pid);
          return envQ.next();
        },
      }),
    );

    const initialReq = envQ.enqueue();
    const loadInitial = guard.loadEnvironments();
    initialReq.resolve([makeEnvironment(1, 11)]);
    await loadInitial;
    expect(guard.environments.value.map((item) => item.id)).toEqual([11]);

    // 项目 1 的在途刷新尚未返回时切换到项目 2
    const staleReq = envQ.enqueue();
    const loadStale = guard.loadEnvironments();
    guard.verifyEnvId.value = 11;

    currentPid = 2;
    const currentReq = envQ.enqueue();
    const loadCurrent = guard.loadEnvironments();
    expect(guard.environments.value).toEqual([]);
    expect(guard.verifyEnvId.value).toBeNull();

    currentReq.resolve([makeEnvironment(2, 21)]);
    await loadCurrent;
    expect(guard.environments.value.map((item) => item.id)).toEqual([21]);

    staleReq.resolve([makeEnvironment(1, 12)]);
    await loadStale;
    expect(guard.environments.value.map((item) => item.id)).toEqual([21]);
    expect(requestedPids).toEqual([1, 1, 2]);
  });
});
