import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createPinia, setActivePinia } from 'pinia';
import { ref, type Ref } from 'vue';
import type {
  DataFileSummary,
  DomainContextSpec,
  DomainStateMachine,
  EndpointRead,
  EnvironmentRead,
  PaginatedResult,
  PreVarPresetConfig,
  PreVarStep,
  TestCaseRead,
} from '@/api/types';
import * as casesApi from '@/api/cases';
import * as dataFilesApi from '@/api/dataFiles';
import * as endpointsApi from '@/api/endpoints';
import * as environmentsApi from '@/api/environments';
import { useCaseFormSupport } from '@/composables/useCaseFormSupport';
import {
  applySourceDataToFormState,
  buildPayloadFromForm,
  createEmptyCaseFormState,
} from '@/utils/caseFormCodec';
import { validateDomainContextSpec } from '@/utils/domainContext';
import { collectAvailableVariables } from '@/utils/templateCatalog';
import {
  analyzeSuiteDependencies,
  collectPlaceholdersFromValue,
  collectPreVarsExternalRefs,
  extractReferencedVars,
} from '@/utils/templateVars';

async function flushPromises(): Promise<void> {
  for (let i = 0; i < 6; i += 1) {
    await Promise.resolve();
  }
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeCase(id: number, name = `用例 ${id}`): TestCaseRead {
  return {
    id,
    project_id: 1,
    endpoint_id: null,
    case_code: `TC-${id}`,
    module: 'orders',
    name,
    case_type: 'positive',
    priority: 'P1',
    preconditions: [],
    steps: [],
    test_data: {},
    expected_result: '',
    parameters: [],
    data_file: null,
    yaml_path: null,
    request: { method: 'GET', path: '/health', headers: {}, query: {}, json_body: null },
    extract: [],
    assertions: [],
    is_ai_generated: false,
    updated_at: '2026-01-01T00:00:00Z',
  };
}

function baseDomainContext(overrides: Partial<DomainContextSpec> = {}): DomainContextSpec {
  return {
    business_rules: [],
    state_machines: [],
    error_codes: [],
    role_matrix: [],
    code_summary: null,
    ...overrides,
  };
}

function makeSupport(pidRef: Ref<number>) {
  const prereqCaseIds = ref<number[]>([]);
  const support = useCaseFormSupport({
    projectId: () => pidRef.value,
    editingCaseId: () => undefined,
    propEndpoints: () => [],
    propDataFiles: () => [],
    prereqCaseIds,
  });
  return { support, prereqCaseIds };
}

describe('R2-D2 FINAL-P2-078 & FINAL-P2-098 模板依赖分析与变量目录对齐', () => {
  it('collectPlaceholdersFromValue 取根变量名并跳过 5 个运行期元变量与内建函数', () => {
    const refs = new Set<string>();
    collectPlaceholdersFromValue(
      {
        path: '/users/{{user.id}}',
        sign: '{{$hmac_sha256({{api_secret}}, payload)}}',
        meta: '{{_req_method}}{{_req_path}}{{_resp_status}}{{_resp_text}}{{_resp_headers_json}}',
        random: '{{$random_str(8)}}',
      },
      refs,
    );
    expect(Array.from(refs)).toEqual(['user', 'api_secret']);
  });

  it('collectPreVarsExternalRefs 展开命名预设与 auto_apply 预设并过滤前序自产变量', () => {
    const envPresets: Record<string, PreVarPresetConfig> = {
      auto_preset: {
        auto_apply: true,
        steps: [{ kind: 'expr', name: 'auto_ts', expr: '{{$timestamp()}}' }],
      },
      named_preset: {
        auto_apply: false,
        steps: [
          {
            kind: 'expr',
            name: 'signed',
            expr: '{{$hmac_sha256({{sign_key}}, {{auto_ts}})}}',
          },
        ],
      },
    };
    const preVars: PreVarStep[] = [
      { kind: 'preset', preset: 'named_preset' },
      { kind: 'expr', name: 'final', expr: '{{signed}}-{{extra}}' },
    ];

    const { externalRefs, produced } = collectPreVarsExternalRefs(preVars, envPresets);
    expect(produced.has('auto_ts')).toBe(true);
    expect(produced.has('signed')).toBe(true);
    expect(produced.has('final')).toBe(true);
    expect(externalRefs.has('sign_key')).toBe(true);
    expect(externalRefs.has('extra')).toBe(true);
    expect(externalRefs.has('auto_ts')).toBe(false);
    expect(externalRefs.has('signed')).toBe(false);
  });

  it('skip_if.left 无占位符时按点路径取根变量名', () => {
    const refs = extractReferencedVars({
      request: { method: 'GET', path: '/orders', headers: {}, query: {}, json_body: null },
      assertions: [],
      skip_if: { left: 'user.profile.role', operator: 'eq', right: 'admin' },
    });
    expect(refs).toEqual(['user']);
  });

  it('analyzeSuiteDependencies 将 post_vars 与 data_checks[].extract 产出并入后续可用变量', () => {
    const postVars: PreVarStep[] = [
      {
        kind: 'expr',
        name: 'decrypted_body',
        expr: '{{$aes_cbc_decrypt({{aes_key_b64}}, {{_resp_text}})}}',
      },
      {
        kind: 'helper',
        helper: 'audit_logger',
        query: { trace: '{{trace_id}}' },
        json_body: { decrypted: '{{decrypted_body}}' },
        extract: [{ var_name: 'audit_id' }],
      },
    ];
    const dataChecks = [
      {
        name: 'db_check',
        source: 'sqlite',
        params: { order_ref: '{{order_id}}' },
        extract: [{ var_name: 'db_flag' }],
        assertions: [],
      },
    ];

    const deps = analyzeSuiteDependencies([
      {
        request: {
          method: 'POST',
          path: '/orders',
          headers: {},
          query: {},
          json_body: { ref: '{{order_id}}' },
        },
        extract: [],
        assertions: [],
        parameters: [{ row_ref: '{{row_src_var}}' }],
        post_vars: postVars,
        data_checks: dataChecks,
      },
      {
        request: {
          method: 'GET',
          path: '/follow',
          headers: {
            'X-Audit': '{{audit_id}}',
            'X-Db': '{{db_flag}}',
            'X-Dec': '{{decrypted_body}}',
          },
          query: {},
          json_body: null,
        },
        extract: [],
        assertions: [],
        parameters: [],
      },
    ]);

    expect(deps[0].producedVars).toEqual(['db_flag', 'decrypted_body', 'audit_id']);
    expect(deps[0].requiredVars).toContain('aes_key_b64');
    expect(deps[0].requiredVars).toContain('trace_id');
    expect(deps[0].requiredVars).toContain('order_id');
    expect(deps[0].requiredVars).toContain('row_src_var');
    expect(deps[0].requiredVars).not.toContain('_resp_text');
    expect(deps[1].missingVars).toEqual([]);
  });

  it('collectAvailableVariables 纳入 auth_profiles 命中槽位与 post_vars 产出变量', () => {
    const env: EnvironmentRead = {
      id: 1,
      project_id: 1,
      name: 'staging',
      base_url: 'http://127.0.0.1:8001',
      global_vars: { app_id: 'a1' },
      secret_keys: [],
      auth_config: {
        type: 'oauth2_client_credentials',
        token_url: '/oauth/token',
        client_id: 'c1',
        client_secret_key: 'app_secret',
        export_var: 'access_token',
      },
      auth_profiles: {
        admin: {
          type: 'http_login',
          path_or_url: '/login',
          extract_expr: '$.token',
          export_var: 'admin_token',
        },
      },
      created_at: '2026-01-01T00:00:00Z',
    };

    const vars = collectAvailableVariables(
      env,
      [],
      [],
      [{ kind: 'expr', name: 'pre_ts', expr: '{{$timestamp()}}' }],
      [
        {
          kind: 'expr',
          name: 'decrypted_body',
          expr: '{{$aes_cbc_decrypt({{aes_key_b64}}, {{_resp_text}})}}',
        },
        {
          kind: 'helper',
          helper: 'audit_logger',
          extract: [{ var_name: 'audit_id' }],
        },
      ],
      'admin',
    );
    const names = vars.map((item) => item.name);
    expect(names).toContain('access_token');
    expect(names).toContain('admin_token');
    expect(names).toContain('decrypted_body');
    expect(names).toContain('audit_id');
    const adminVar = vars.find((item) => item.name === 'admin_token');
    expect(adminVar?.origin).toBe('auth');
    expect(adminVar?.sourceLabel).toContain('admin');
    const postVar = vars.find((item) => item.name === 'decrypted_body');
    expect(postVar?.origin).toBe('pre_var');
    expect(postVar?.snippet).toBe('{{decrypted_body}}');
    expect(postVar?.sourceLabel).toContain('post_vars');

    const withoutProfile = collectAvailableVariables(env, [], [], [], []);
    expect(withoutProfile.map((item) => item.name)).not.toContain('admin_token');
  });
});

describe('R2-D2 FINAL-P2-079 SSE stream_timeout_ms 语义', () => {
  it('省略 stream_timeout_ms 的 SSE 用例往返后保持未下发，不再固化 15000ms', () => {
    const form = createEmptyCaseFormState();
    applySourceDataToFormState(form, {
      name: 'SSE 省略超时',
      case_type: 'positive',
      priority: 'P0',
      request: {
        method: 'POST',
        path: '/events/stream',
        headers: {},
        query: {},
        json_body: { prompt: 'hi' },
        stream_mode: 'sse',
        max_events: 20,
      },
      extract: [],
      assertions: [{ type: 'status_code', target: '', expected: 200 }],
    });
    expect(form.advanced.sseStream).not.toBeNull();
    expect(form.advanced.sseStream?.stream_timeout_ms).toBeNull();
    const payload = buildPayloadFromForm(form);
    expect(payload.request.stream_mode).toBe('sse');
    expect(payload.request.stream_timeout_ms).toBeUndefined();
    expect(payload.request.max_events).toBe(20);

    const explicitForm = createEmptyCaseFormState();
    applySourceDataToFormState(explicitForm, {
      name: 'SSE 显式超时',
      case_type: 'positive',
      priority: 'P0',
      request: {
        method: 'POST',
        path: '/events/stream',
        headers: {},
        query: {},
        json_body: null,
        stream_mode: 'sse',
        max_events: 50,
        stream_timeout_ms: 8000,
      },
      extract: [],
      assertions: [],
    });
    expect(explicitForm.advanced.sseStream?.stream_timeout_ms).toBe(8000);
    expect(buildPayloadFromForm(explicitForm).request.stream_timeout_ms).toBe(8000);
  });
});

describe('R2-D2 FINAL-P2-081 领域上下文逐项长度与条数上限', () => {
  it('拦截单条 business_rules 超长与状态机/错误码子项越界，并放行恰好上限值', () => {
    const overRule = validateDomainContextSpec(
      baseDomainContext({ business_rules: ['x'.repeat(401)] }),
    );
    expect(overRule).not.toBeNull();
    expect(overRule).toContain('400');
    expect(overRule).toContain('业务规则');
    expect(
      validateDomainContextSpec(baseDomainContext({ business_rules: ['x'.repeat(400)] })),
    ).toBeNull();

    const makeMachine = (partial: Partial<DomainStateMachine> = {}): DomainStateMachine => ({
      entity: 'Order',
      states: ['created'],
      transitions: [],
      forbidden_transitions: [],
      notes: null,
      ...partial,
    });
    const tooManyStates = validateDomainContextSpec(
      baseDomainContext({
        state_machines: [
          makeMachine({ states: Array.from({ length: 21 }, (_, idx) => `s${idx}`) }),
        ],
      }),
    );
    expect(tooManyStates).not.toBeNull();
    expect(tooManyStates).toContain('20');
    const tooLongState = validateDomainContextSpec(
      baseDomainContext({ state_machines: [makeMachine({ states: ['s'.repeat(61)] })] }),
    );
    expect(tooLongState).not.toBeNull();
    expect(tooLongState).toContain('60');
    const exactMachine = makeMachine({
      entity: 'E'.repeat(80),
      states: Array.from({ length: 20 }, (_, idx) => `s${idx}`.padEnd(60, 'x')),
    });
    expect(
      validateDomainContextSpec(baseDomainContext({ state_machines: [exactMachine] })),
    ).toBeNull();

    const tooManyTransitions = validateDomainContextSpec(
      baseDomainContext({
        state_machines: [
          makeMachine({ transitions: Array.from({ length: 31 }, (_, idx) => `${idx}->x`) }),
        ],
      }),
    );
    expect(tooManyTransitions).not.toBeNull();
    expect(tooManyTransitions).toContain('30');

    const badCode = validateDomainContextSpec(
      baseDomainContext({ error_codes: [{ code: 'E'.repeat(65), meaning: 'ok' }] }),
    );
    expect(badCode).not.toBeNull();
    expect(badCode).toContain('64');
    expect(
      validateDomainContextSpec(
        baseDomainContext({ error_codes: [{ code: 'E'.repeat(64), meaning: 'ok' }] }),
      ),
    ).toBeNull();
    expect(
      validateDomainContextSpec(
        baseDomainContext({ error_codes: [{ code: 'E1', meaning: 'm'.repeat(201) }] }),
      ),
    ).toContain('200');
    expect(
      validateDomainContextSpec(
        baseDomainContext({ error_codes: [{ code: 'E1', meaning: 'ok', when: 'w'.repeat(251) }] }),
      ),
    ).toContain('250');

    expect(
      validateDomainContextSpec(baseDomainContext({ role_matrix: ['r'.repeat(301)] })),
    ).toContain('300');
    expect(
      validateDomainContextSpec(
        baseDomainContext({ state_machines: [makeMachine({ notes: 'n'.repeat(501) })] }),
      ),
    ).toContain('500');
    expect(
      validateDomainContextSpec(
        baseDomainContext({ state_machines: [makeMachine({ entity: 'E'.repeat(81) })] }),
      ),
    ).toContain('80');

    const hugeRules = Array.from({ length: 40 }, (_, idx) => `rule-${idx}-${'a'.repeat(420)}`);
    expect(
      validateDomainContextSpec(baseDomainContext({ business_rules: hugeRules })),
    ).toContain('16000');
  });
});

describe('R2-D2 FINAL-P2-082 useCaseFormSupport 搜索与竞态守卫', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('无关键词全量拉取后，单次搜索返回 4 条不会锁死远端搜索且池总数保持不变', async () => {
    const pidRef = ref(1);
    const { support } = makeSupport(pidRef);
    const spy = vi
      .spyOn(casesApi, 'listCasesPaged')
      .mockResolvedValueOnce({
        items: [makeCase(1), makeCase(2)],
        total: 800,
      })
      .mockResolvedValueOnce({
        items: [makeCase(3), makeCase(4), makeCase(5), makeCase(6)],
        total: 4,
      })
      .mockResolvedValueOnce({
        items: [makeCase(7), makeCase(8)],
        total: 2,
      });

    await support.fetchPrereqCases('');
    expect(support.prereqPoolTotal.value).toBe(800);
    expect(support.prereqTotal.value).toBe(800);

    support.handlePrereqSearch('order');
    await flushPromises();
    expect(spy).toHaveBeenCalledTimes(2);
    expect(support.prereqCases.value.map((item) => item.id)).toEqual([3, 4, 5, 6]);
    expect(support.prereqPoolTotal.value).toBe(800);
    expect(support.prereqTotal.value).toBe(800);
    expect(support.prereqResultTotal.value).toBe(4);

    support.handlePrereqSearch('user');
    await flushPromises();
    expect(spy).toHaveBeenCalledTimes(3);
    expect(spy).toHaveBeenLastCalledWith(1, {
      keyword: 'user',
      limit: 500,
      offset: 0,
    });
    expect(support.prereqCases.value.map((item) => item.id)).toEqual([7, 8]);
  });

  it('旧搜索请求迟到返回时被请求序号守卫丢弃', async () => {
    const pidRef = ref(1);
    const { support } = makeSupport(pidRef);
    const slow = deferred<PaginatedResult<TestCaseRead>>();
    const fast = deferred<PaginatedResult<TestCaseRead>>();
    const spy = vi
      .spyOn(casesApi, 'listCasesPaged')
      .mockResolvedValueOnce({ items: [], total: 800 })
      .mockReturnValueOnce(slow.promise)
      .mockReturnValueOnce(fast.promise);

    await support.fetchPrereqCases('');
    expect(support.prereqPoolTotal.value).toBe(800);

    const slowFetch = support.fetchPrereqCases('slow');
    const fastFetch = support.fetchPrereqCases('fast');
    fast.resolve({ items: [makeCase(20)], total: 1 });
    await fastFetch;
    expect(support.prereqCases.value.map((item) => item.id)).toEqual([20]);
    expect(support.prereqLoading.value).toBe(false);

    slow.resolve({ items: [makeCase(10), makeCase(11)], total: 2 });
    await slowFetch;
    expect(support.prereqCases.value.map((item) => item.id)).toEqual([20]);
    expect(support.prereqPoolTotal.value).toBe(800);
    expect(spy).toHaveBeenCalledTimes(3);
  });

  it('切换项目后旧项目慢响应被序号与目标项目校验双重丢弃', async () => {
    const pidRef = ref(1);
    const { support, prereqCaseIds } = makeSupport(pidRef);
    const oldReq = deferred<PaginatedResult<TestCaseRead>>();
    const newReq = deferred<PaginatedResult<TestCaseRead>>();
    vi.spyOn(casesApi, 'listCasesPaged')
      .mockReturnValueOnce(oldReq.promise)
      .mockReturnValueOnce(newReq.promise);

    const oldFetch = support.fetchPrereqCases('');
    pidRef.value = 2;
    prereqCaseIds.value = [1];
    support.resetSupportOnProjectChange();
    expect(prereqCaseIds.value).toEqual([]);
    expect(support.prereqCases.value).toEqual([]);

    const newFetch = support.fetchPrereqCases('');
    newReq.resolve({ items: [makeCase(200)], total: 12 });
    await newFetch;
    expect(support.prereqCases.value.map((item) => item.id)).toEqual([200]);
    expect(support.prereqPoolTotal.value).toBe(12);

    oldReq.resolve({ items: [makeCase(100), makeCase(101)], total: 800 });
    await oldFetch;
    expect(support.prereqCases.value.map((item) => item.id)).toEqual([200]);
    expect(support.prereqPoolTotal.value).toBe(12);
    expect(support.prereqLoading.value).toBe(false);
  });

  it('loadWorkbenchSupport 在切换项目后丢弃旧项目的端点与数据文件慢响应', async () => {
    vi.spyOn(environmentsApi, 'listEnvironments').mockResolvedValue([]);
    const pidRef = ref(1);
    const { support } = makeSupport(pidRef);
    vi.spyOn(casesApi, 'listCasesPaged').mockResolvedValue({ items: [], total: 0 });

    const oldEndpoints = deferred<PaginatedResult<EndpointRead>>();
    const oldDataFiles = deferred<DataFileSummary[]>();
    const newEndpoint: EndpointRead = {
      id: 21,
      project_id: 2,
      method: 'GET',
      path: '/new',
      summary: null,
      tags: [],
      request_schema: {},
      response_schema: {},
      created_at: '2026-01-01T00:00:00Z',
    };
    const newDataFile: DataFileSummary = {
      filename: 'new.csv',
      data_file: 'new.csv',
      row_count: 3,
    };
    const endpointSpy = vi
      .spyOn(endpointsApi, 'listEndpointsPaged')
      .mockReturnValueOnce(oldEndpoints.promise)
      .mockResolvedValueOnce({ items: [newEndpoint], total: 1 });
    vi.spyOn(dataFilesApi, 'listDataFiles')
      .mockReturnValueOnce(oldDataFiles.promise)
      .mockResolvedValueOnce([newDataFile]);

    const oldLoad = support.loadWorkbenchSupport();
    pidRef.value = 2;
    support.resetSupportOnProjectChange();
    const newLoad = support.loadWorkbenchSupport();
    await newLoad;
    expect(support.localEndpoints.value.map((item) => item.id)).toEqual([21]);
    expect(support.localDataFiles.value.map((item) => item.data_file)).toEqual(['new.csv']);

    oldEndpoints.resolve({
      items: [
        {
          id: 11,
          project_id: 1,
          method: 'GET',
          path: '/old',
          summary: null,
          tags: [],
          request_schema: {},
          response_schema: {},
          created_at: '2026-01-01T00:00:00Z',
        },
      ],
      total: 1,
    });
    oldDataFiles.resolve([{ filename: 'old.csv', data_file: 'old.csv', row_count: 1 }]);
    await oldLoad;
    expect(support.localEndpoints.value.map((item) => item.id)).toEqual([21]);
    expect(support.localDataFiles.value.map((item) => item.data_file)).toEqual(['new.csv']);
    expect(endpointSpy).toHaveBeenCalledTimes(2);
  });
});
