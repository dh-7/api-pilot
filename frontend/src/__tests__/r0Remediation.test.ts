import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { apiClient } from '@/api/client';
import { applyRepairProposal, rollbackCaseToVersion } from '@/api/repairs';
import type { DataFileRead, DataFileUpsert } from '@/api/types';
import { stubSessionStorage } from './setupHelpers';
import {
  appendQuickDebugHistory,
  isPlaceholderAuthOrToken,
  loadQuickDebugHistory,
  maskInlineCredentials,
  sanitizeDraftForSession,
  saveQuickDebugTabs,
  type QuickDebugTabDraft,
} from '@/utils/quickDebugStorage';
import {
  canSaveDataFileState,
  createDataFileEditorController,
} from '@/views/DataFilesView.vue';

function makeDraft(overrides: Partial<QuickDebugTabDraft> = {}): QuickDebugTabDraft {
  return {
    id: 'r0_tab',
    title: '调试',
    method: 'POST',
    path: '/items',
    headers: {},
    query: {},
    cookies: {},
    bodyMode: 'none',
    jsonBodyRaw: '',
    rawBodyRaw: '',
    authProfile: null,
    ...overrides,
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

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe('R0 前端交互加固回归', () => {
  beforeEach(() => {
    stubSessionStorage();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('quickDebugStorage 分段敏感键与裸容器递归脱敏，同时豁免非敏感 token/passed 键', () => {
    const safe = sanitizeDraftForSession(
      makeDraft({
        query: {
          authorization: 'raw-auth',
          cookie: 'sid=raw-cookie',
          credential: 'raw-cred',
          session: 'raw-session',
          jwt: 'raw-jwt',
          pass: 'raw-pass',
          pwd: 'raw-pwd',
          passed: 'keep-passed',
          total_tokens: 42,
          'x-token-type': 'keep-token-type',
          auth: { password: ['raw', 'inner', 'password'].join('-'), user: 'alice' },
        },
      }),
    );
    const query = safe.query;
    expect(query.authorization).toBe('');
    expect(query.cookie).toBe('');
    expect(query.credential).toBe('');
    expect(query.session).toBe('');
    expect(query.jwt).toBe('');
    expect(query.pass).toBe('');
    expect(query.pwd).toBe('');
    expect(query.passed).toBe('keep-passed');
    expect(query.total_tokens).toBe(42);
    expect(query['x-token-type']).toBe('keep-token-type');
    expect(query.auth).toEqual({ password: '', user: 'alice' });
  });

  it('quickDebugStorage 全文本字段内联凭据脱敏且不泄露历史路径', () => {
    const safe = sanitizeDraftForSession(
      makeDraft({
        title: 'debug pass=raw_title_pw',
        path: '/items?token=raw_q_tok',
        headers: {
          'X-Trace': 'Authorization: Bearer raw_header_tok',
          'X-Token-Type': 'access',
          Authorization: 'Bearer raw_drop_header',
        },
        query: {
          q: 'password=raw_query_pw&page=1',
        },
        cookies: {
          theme: 'password=raw_cookie_pw',
          sessionid: 'raw_cookie_session',
        },
        jsonBodyRaw: JSON.stringify({
          note: 'Authorization: Bearer raw_leaf_tok',
          password: 'raw_json_pw',
          user: 'bob',
        }),
        rawBodyRaw: 'token={{t}}&password=real_raw_body_pw',
        sseStopOnData: 'Authorization: Bearer raw_sse_tok',
        dataChecks: [
          {
            name: 'check_user',
            source: 'biz_db',
            sql: "SELECT * FROM u WHERE pwd='raw_sql_pw'",
            params: { order_id: 1 },
          },
        ],
        preVars: [
          {
            kind: 'helper',
            helper: 'sign_service',
            path: '/hook?token=raw_path_tok',
            query: { trace: 'ok' },
            json_body: { amount: 10 },
            extract: [
              {
                var_name: 'auth_token',
                source: 'json',
                expression: '$.token',
                default: 'raw_extract_default',
              },
              {
                var_name: 'safe_sig',
                source: 'json',
                expression: '$.sig',
                default: 'Bearer raw_default_bearer',
              },
              {
                var_name: 'placeholder_var',
                source: 'json',
                expression: '$.placeholder',
                default: '{{env_default}}',
              },
            ],
            when: {
              left: '_resp_status',
              operator: 'eq',
              right: ['Bearer raw_when_bearer', 'password=raw_when_pw'],
            },
          },
          {
            kind: 'expr',
            name: 'sig',
            expr: '{{base_sig}}',
            when: {
              left: '_resp_status',
              operator: 'eq',
              right: 'token=raw_when_scalar',
            },
          },
        ],
      }),
    );

    expect(safe.title).toBe('debug pass=***');
    expect(safe.path).toBe('/items?token=***');
    expect(safe.headers.Authorization).toBeUndefined();
    expect(safe.headers['X-Token-Type']).toBe('access');
    expect(safe.headers['X-Trace']).toBe('Authorization: Bearer ***');
    expect(safe.query.q).toBe('password=***&page=1');
    expect(safe.cookies.theme).toBe('password=***');
    expect(safe.cookies.sessionid).toBe('');
    const jsonBody = JSON.parse(safe.jsonBodyRaw) as Record<string, unknown>;
    expect(jsonBody.note).toBe('Authorization: Bearer ***');
    expect(jsonBody.password).toBe('');
    expect(jsonBody.user).toBe('bob');
    expect(safe.rawBodyRaw).toBe('token={{t}}&password=***');
    expect(safe.sseStopOnData).toBe('Authorization: Bearer ***');
    expect(safe.dataChecks?.[0]?.sql).toBe("SELECT * FROM u WHERE pwd='***'");

    const helperStep = safe.preVars?.[0];
    expect(helperStep).toMatchObject({
      kind: 'helper',
      helper: 'sign_service',
      path: '/hook?token=***',
      query: { trace: 'ok' },
    });
    if (helperStep && 'extract' in helperStep) {
      expect(helperStep.extract[0]?.default).toBe('');
      expect(helperStep.extract[1]?.default).toBe('Bearer ***');
      expect(helperStep.extract[2]?.default).toBe('{{env_default}}');
    }
    expect(helperStep?.when?.right).toEqual(['Bearer ***', 'password=***']);
    expect(safe.preVars?.[1]?.when?.right).toBe('token=***');

    const serialized = JSON.stringify(safe);
    for (const raw of [
      'raw_title_pw',
      'raw_q_tok',
      'raw_header_tok',
      'raw_query_pw',
      'raw_cookie_pw',
      'raw_leaf_tok',
      'real_raw_body_pw',
      'raw_sse_tok',
      'raw_sql_pw',
      'raw_path_tok',
      'raw_extract_default',
      'raw_default_bearer',
      'raw_when_bearer',
      'raw_when_pw',
      'raw_when_scalar',
    ]) {
      expect(serialized).not.toContain(raw);
    }

    const history = appendQuickDebugHistory(
      7,
      {
        id: 'h1',
        timestamp: '00:00:00',
        method: 'POST',
        path: '/items?token=raw_hist_tok',
        status: 'passed',
        statusCode: 200,
        durationMs: 3,
        authProfile: null,
        draft: makeDraft({
          title: 'debug pwd=raw_hist_pw',
          path: 'https://alice:raw_hist_url_pw@example.com/a',
        }),
      },
      [],
    );
    expect(history[0].path).toBe('/items?token=***');
    const historyRaw = JSON.stringify(history);
    expect(historyRaw).not.toContain('raw_hist_tok');
    expect(historyRaw).not.toContain('raw_hist_pw');
    expect(historyRaw).not.toContain('raw_hist_url_pw');
    const loaded = loadQuickDebugHistory(7);
    expect(loaded[0].path).toBe('/items?token=***');

    saveQuickDebugTabs(7, [safe]);
    const stored = sessionStorage.getItem('apipilot_quick_debug_tabs_7') ?? '';
    expect(stored).not.toContain('raw_q_tok');
  });

  it('quickDebugStorage 脱敏 WebSocket expect_contains 内联凭据并保留普通断言文本', () => {
    const safe = sanitizeDraftForSession(
      makeDraft({
        websocketEnabled: true,
        websocket: {
          steps: [
            {
              action: 'recv',
              expect_contains: 'Bearer raw_ws_expect_tok',
              timeout_ms: 3000,
            },
            {
              action: 'recv',
              expect_contains: 'subscribed ok',
              timeout_ms: 3000,
            },
            {
              action: 'recv',
              expect_contains: 'Bearer {{dummy}} rawsecret',
              timeout_ms: 3000,
            },
            {
              action: 'recv',
              expect_contains: 'Authorization: Bearer {{dummy}} rawsecret',
              timeout_ms: 3000,
            },
            {
              action: 'recv',
              expect_contains: 'password={{x}} TOP_SECRET',
              timeout_ms: 3000,
            },
            {
              action: 'recv',
              expect_contains: 'Bearer {{access_token}}',
              timeout_ms: 3000,
            },
            {
              action: 'recv',
              expect_contains: 'Use Bearer {{access_token}} to call API',
              timeout_ms: 3000,
            },
          ],
        },
      }),
    );
    const steps = safe.websocket?.steps ?? [];
    expect(steps[0]?.expect_contains).toBe('Bearer ***');
    expect(steps[1]?.expect_contains).toBe('subscribed ok');
    expect(steps[2]?.expect_contains).toBe('Bearer ***');
    expect(steps[3]?.expect_contains).toBe('Authorization: Bearer ***');
    expect(steps[3]?.expect_contains).not.toContain('rawsecret');
    expect(steps[4]?.expect_contains).not.toContain('TOP_SECRET');
    expect(steps[5]?.expect_contains).toBe('Bearer {{access_token}}');
    expect(steps[6]?.expect_contains).toBe('Use Bearer {{access_token}} to call API');
    const serialized = JSON.stringify(safe);
    expect(serialized).not.toContain('raw_ws_expect_tok');
    expect(serialized).not.toContain('rawsecret');
    expect(serialized).not.toContain('TOP_SECRET');
  });

  it('quickDebugStorage 保持三级脱敏契约与占位符判定边界', () => {
    expect(isPlaceholderAuthOrToken('{{token}}')).toBe(true);
    expect(isPlaceholderAuthOrToken('Bearer {{token}}')).toBe(true);
    expect(isPlaceholderAuthOrToken('Basic {{credential}}')).toBe(true);
    expect(isPlaceholderAuthOrToken('Bearer {{x}}leaked')).toBe(false);
    expect(maskInlineCredentials('Bearer {{x}}leaked')).toBe('Bearer ***');
    expect(maskInlineCredentials('Bearer {{dummy}} rawsecret')).toBe('Bearer ***');
    expect(maskInlineCredentials('Authorization: Bearer {{dummy}} rawsecret')).toBe(
      'Authorization: Bearer ***',
    );
    expect(maskInlineCredentials('password={{x}} TOP_SECRET')).toBe('password={{x}} ***');
    expect(maskInlineCredentials('password={{x}} username=alice')).toBe(
      'password={{x}} username=alice',
    );
    expect(maskInlineCredentials('Bearer {{access_token}}')).toBe('Bearer {{access_token}}');
    expect(maskInlineCredentials('Use Bearer {{access_token}} to call API')).toBe(
      'Use Bearer {{access_token}} to call API',
    );
    expect(maskInlineCredentials('https://alice:raw_pw@example.com/a')).toBe(
      'https://alice:***@example.com/a',
    );
    expect(maskInlineCredentials('https://alice:{{pw}}@example.com/a')).toBe(
      'https://alice:{{pw}}@example.com/a',
    );
    expect(maskInlineCredentials('passed=true&total_tokens=10&token_type=bearer')).toBe(
      'passed=true&total_tokens=10&token_type=bearer',
    );
    expect(
      maskInlineCredentials(
        ['-----BEGIN RSA ', 'PRIVATE KEY-----\nraw-pem-body\n-----END RSA ', 'PRIVATE KEY-----'].join(
          '',
        ),
      ),
    ).toBe('***');

    const withTemplate = sanitizeDraftForSession(
      makeDraft({ rawBodyRaw: 'token={{t}}&password=realpwd' }),
    );
    expect(withTemplate.rawBodyRaw).toBe('token={{t}}&password=***');
    const withoutTemplate = sanitizeDraftForSession(makeDraft({ rawBodyRaw: 'password=dummy' }));
    expect(withoutTemplate.rawBodyRaw).toBe('');
    const structured = sanitizeDraftForSession(
      makeDraft({ query: { token: 'raw-structured', page: 1 } }),
    );
    expect(structured.query.token).toBe('');
    expect(structured.query.page).toBe(1);
  });

  it('repairs API 透传 acknowledge_high_risk 载荷', async () => {
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValue({ data: {} } as never);
    await applyRepairProposal(10, { acknowledge_high_risk: true });
    expect(postSpy).toHaveBeenNthCalledWith(1, '/api/v1/repair-proposals/10/apply', {
      acknowledge_high_risk: true,
    });
    await rollbackCaseToVersion(5, 2, { acknowledge_high_risk: true });
    expect(postSpy).toHaveBeenNthCalledWith(2, '/api/v1/cases/5/rollback/2', {
      acknowledge_high_risk: true,
    });
  });

  it('DataFiles 保存门禁校验加载态、保存态与文件名一致性', () => {
    expect(
      canSaveDataFileState({
        detailLoading: false,
        saving: false,
        selectedFilename: 'a.yaml',
        currentFile: { filename: 'a.yaml' },
      }),
    ).toBe(true);
    expect(
      canSaveDataFileState({
        detailLoading: true,
        saving: false,
        selectedFilename: 'a.yaml',
        currentFile: { filename: 'a.yaml' },
      }),
    ).toBe(false);
    expect(
      canSaveDataFileState({
        detailLoading: false,
        saving: true,
        selectedFilename: 'a.yaml',
        currentFile: { filename: 'a.yaml' },
      }),
    ).toBe(false);
    expect(
      canSaveDataFileState({
        detailLoading: false,
        saving: false,
        selectedFilename: 'b.yaml',
        currentFile: { filename: 'a.yaml' },
      }),
    ).toBe(false);
  });

  it('DataFiles 控制器丢弃乱序慢响应并禁止加载中保存到错误文件', async () => {
    const pending = new Map<string, ReturnType<typeof deferred<DataFileRead>>>();
    const upsertSpy = vi.fn(
      async (_pid: number, filename: string, payload: DataFileUpsert) =>
        makeDataFile(filename, payload.rows),
    );
    const controller = createDataFileEditorController({
      getPid: () => 1,
      listDataFiles: vi.fn(async () => []),
      getDataFile: vi.fn((_pid: number, filename: string) => {
        const request = deferred<DataFileRead>();
        pending.set(filename, request);
        return request.promise;
      }),
      upsertDataFile: upsertSpy,
    });

    const first = controller.selectFile('a.yaml');
    expect(controller.selectedFilename.value).toBe('a.yaml');
    expect(controller.detailLoading.value).toBe(true);
    expect(controller.currentFile.value).toBeNull();
    expect(controller.rowsData.value).toEqual([]);
    expect(controller.canSaveCurrentFile.value).toBe(false);

    const second = controller.selectFile('b.yaml');
    expect(controller.selectedFilename.value).toBe('b.yaml');
    expect(controller.currentFile.value).toBeNull();
    expect(controller.rowsData.value).toEqual([]);
    expect(controller.canSaveCurrentFile.value).toBe(false);
    controller.rowsData.value = [{ id: 'stale' }];
    await controller.handleSaveRows();
    expect(upsertSpy).not.toHaveBeenCalled();

    pending.get('b.yaml')!.resolve(makeDataFile('b.yaml', [{ id: 'b' }]));
    await second;
    expect(controller.currentFile.value?.filename).toBe('b.yaml');
    expect(controller.rowsData.value).toEqual([{ id: 'b' }]);
    expect(controller.detailLoading.value).toBe(false);
    expect(controller.canSaveCurrentFile.value).toBe(true);

    pending.get('a.yaml')!.resolve(makeDataFile('a.yaml', [{ id: 'a' }]));
    await first;
    expect(controller.selectedFilename.value).toBe('b.yaml');
    expect(controller.currentFile.value?.filename).toBe('b.yaml');
    expect(controller.rowsData.value).toEqual([{ id: 'b' }]);
    expect(controller.detailLoading.value).toBe(false);
  });

  it('DataFiles 控制器在加载失败后清空选择并保持保存门禁关闭', async () => {
    const pending = new Map<string, ReturnType<typeof deferred<DataFileRead>>>();
    const upsertSpy = vi.fn(
      async (_pid: number, filename: string, payload: DataFileUpsert) =>
        makeDataFile(filename, payload.rows),
    );
    const controller = createDataFileEditorController({
      getPid: () => 1,
      listDataFiles: vi.fn(async () => []),
      getDataFile: vi.fn((_pid: number, filename: string) => {
        const request = deferred<DataFileRead>();
        pending.set(filename, request);
        return request.promise;
      }),
      upsertDataFile: upsertSpy,
    });

    const failing = controller.selectFile('b.yaml');
    pending.get('b.yaml')!.reject(new Error('load failed'));
    await failing;
    expect(controller.selectedFilename.value).toBeNull();
    expect(controller.currentFile.value).toBeNull();
    expect(controller.rowsData.value).toEqual([]);
    expect(controller.detailLoading.value).toBe(false);
    expect(controller.canSaveCurrentFile.value).toBe(false);
    await controller.handleSaveRows();
    expect(upsertSpy).not.toHaveBeenCalled();
  });

  it('DataFiles 控制器切换项目后作废全部在途文件列表与详情响应', async () => {
    let currentPid = 1;
    const pendingList = deferred<Array<{ filename: string; data_file: string; row_count: number }>>();
    const pendingDetail = deferred<DataFileRead>();
    const controller = createDataFileEditorController({
      getPid: () => currentPid,
      listDataFiles: vi.fn(() => pendingList.promise),
      getDataFile: vi.fn(() => pendingDetail.promise),
      upsertDataFile: vi.fn(async (_pid: number, filename: string, payload: DataFileUpsert) =>
        makeDataFile(filename, payload.rows),
      ),
    });

    controller.files.value = [{ filename: 'old.yaml', data_file: 'data/old.yaml', row_count: 1 }];
    const detailPromise = controller.selectFile('a.yaml');
    expect(controller.detailLoading.value).toBe(true);

    currentPid = 2;
    controller.resetForProjectChange();
    expect(controller.listLoading.value).toBe(false);
    expect(controller.detailLoading.value).toBe(false);
    expect(controller.selectedFilename.value).toBeNull();
    expect(controller.currentFile.value).toBeNull();
    expect(controller.rowsData.value).toEqual([]);

    const listPromise = controller.loadFiles();
    expect(controller.listLoading.value).toBe(true);
    currentPid = 3;
    controller.resetForProjectChange();
    expect(controller.listLoading.value).toBe(false);

    pendingDetail.resolve(makeDataFile('a.yaml', [{ id: 'a' }]));
    await detailPromise;
    expect(controller.selectedFilename.value).toBeNull();
    expect(controller.currentFile.value).toBeNull();
    expect(controller.rowsData.value).toEqual([]);

    pendingList.resolve([{ filename: 'a.yaml', data_file: 'data/a.yaml', row_count: 1 }]);
    await listPromise;
    expect(controller.files.value).toEqual([
      { filename: 'old.yaml', data_file: 'data/old.yaml', row_count: 1 },
    ]);
    expect(controller.listLoading.value).toBe(false);
  });
});
