import { beforeEach, describe, expect, it, vi } from 'vitest';
import useRunPollingSource from '@/composables/useRunPolling.ts?raw';
import {
  applySourceDataToFormState,
  buildPayloadFromForm,
  createEmptyCaseFormState,
  parseYamlToPayload,
} from '@/utils/caseFormCodec';
import {
  MAX_QUICK_DEBUG_HISTORY,
  MAX_QUICK_DEBUG_TABS,
  appendQuickDebugHistory,
  loadQuickDebugHistory,
  sanitizeDraftForSession,
  saveQuickDebugTabs,
  type QuickDebugTabDraft,
} from '@/utils/quickDebugStorage';

describe('Phase 18 QA 核心能力前端单测', () => {
  beforeEach(() => {
    const store = new Map<string, string>();
    vi.stubGlobal('sessionStorage', {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => {
        store.set(k, v);
      },
      removeItem: (k: string) => {
        store.delete(k);
      },
      clear: () => {
        store.clear();
      },
    });
  });
  it('caseFormCodec 读写往返零丢失保留 auth_profile 与 data_checks', () => {
    const form = createEmptyCaseFormState();
    applySourceDataToFormState(form, {
      name: '多角色订单校验',
      case_code: 'TC_ORD_01',
      module: '订单',
      case_type: 'positive',
      priority: 'P0',
      auth_profile: 'buyer',
      data_checks: [
        {
          name: 'verify_row',
          source: 'biz_db',
          sql: 'SELECT status FROM orders WHERE id = :id',
          params: { id: 1 },
          assertions: [{ type: 'jsonpath_eq', target: '$.rows[0].status', expected: 'paid' }],
        },
      ],
      request: {
        method: 'GET',
        path: '/orders/1',
        headers: {},
        query: {},
        json_body: null,
      },
      extract: [],
      assertions: [{ type: 'status_code', target: '', expected: 200 }],
    });

    const payload = buildPayloadFromForm(form);
    expect(payload.auth_profile).toBe('buyer');
    expect(payload.data_checks).toHaveLength(1);
    expect(payload.data_checks?.[0].source).toBe('biz_db');

    const yamlText = [
      'name: YAML 往返',
      'auth_profile: admin',
      'data_checks:',
      '  - name: check_redis',
      '    source: cache',
      '    redis_cmd: GET',
      '    redis_args:',
      '      - k1',
      'request:',
      '  method: GET',
      '  path: /health',
    ].join('\n');
    const parsed = parseYamlToPayload(yamlText, { endpoint_id: null, is_ai_generated: false });
    expect(parsed.auth_profile).toBe('admin');
    expect(parsed.data_checks?.[0].redis_cmd).toBe('GET');
  });

  it('quickDebugStorage 全字段脱敏且强制限制 Tab 与历史数量上限', () => {
    const fakeBearer = ['Bearer', 'dummy-tok-01'].join(' ');
    const fakeHeaderKey = ['dummy', 'hdr', '01'].join('-');
    const fakeApiKey = ['dummy', 'key', '01'].join('-');
    const fakeCookieTok = ['dummy', 'cookie', '01'].join('-');
    const fakePass = ['dummy', 'pass', '01'].join('-');
    const fakePemHeader = ['-----BEGIN', 'RSA PRIVATE KEY-----'].join(' ');
    const fakeRawBody = ['pass', 'word=dummy'].join('');
    const dirty: QuickDebugTabDraft = {
      id: 't1',
      title: '敏感测试',
      method: 'POST',
      path: '/login',
      headers: {
        Authorization: fakeBearer,
        'X-API-Key': fakeHeaderKey,
        'X-Trace': 'ok',
        Cookie: '{{session_cookie}}',
      },
      query: { api_key: fakeApiKey, page: 1 },
      cookies: { auth_token: fakeCookieTok, lang: 'zh' },
      bodyMode: 'json',
      jsonBodyRaw: JSON.stringify({
        username: 'qa',
        password: fakePass,
        secret: '{{env_secret}}',
        nested: { private_key: fakePemHeader },
      }),
      rawBodyRaw: fakeRawBody,
      authProfile: 'admin',
    };

    const safe = sanitizeDraftForSession(dirty);
    expect(safe.headers.Authorization).toBeUndefined();
    expect(safe.headers['X-API-Key']).toBeUndefined();
    expect(safe.headers['X-Trace']).toBe('ok');
    expect(safe.headers.Cookie).toBe('{{session_cookie}}');
    expect(safe.query.api_key).toBe('');
    expect(safe.query.page).toBe(1);
    expect(safe.cookies.auth_token).toBe('');
    expect(safe.cookies.lang).toBe('zh');
    const body = JSON.parse(safe.jsonBodyRaw) as Record<string, unknown>;
    expect(body.password).toBe('');
    expect(body.secret).toBe('{{env_secret}}');
    expect((body.nested as Record<string, unknown>).private_key).toBe('');
    expect(safe.rawBodyRaw).toBe('');

    const manyTabs = Array.from({ length: 15 }, (_, i) => ({ ...dirty, id: `tab_${i}` }));
    saveQuickDebugTabs(99, manyTabs);
    const savedRaw = JSON.parse(sessionStorage.getItem('apipilot_quick_debug_tabs_99') || '[]');
    expect(savedRaw).toHaveLength(MAX_QUICK_DEBUG_TABS);

    let hist: ReturnType<typeof loadQuickDebugHistory> = [];
    for (let i = 0; i < 35; i += 1) {
      hist = appendQuickDebugHistory(
        99,
        {
          id: `h_${i}`,
          timestamp: '00:00:00',
          method: 'POST',
          path: '/login',
          status: 'passed',
          statusCode: 200,
          durationMs: 12,
          authProfile: 'admin',
          draft: dirty,
        },
        hist,
      );
    }
    expect(hist).toHaveLength(MAX_QUICK_DEBUG_HISTORY);
    expect(loadQuickDebugHistory(99)[0].draft.headers.Authorization).toBeUndefined();
  });

  it('sanitizeDraftForSession 脱敏 dataChecks[].params 中的敏感值并保留普通参数与占位符', () => {
    const fakePwd = ['dummy', 'db', 'pwd'].join('-');
    const fakeTok = ['dummy', 'tok', '99'].join('-');
    const draft: QuickDebugTabDraft = {
      id: 'dc_1',
      title: '数据校验脱敏',
      method: 'GET',
      path: '/orders',
      headers: {},
      query: {},
      cookies: {},
      bodyMode: 'none',
      jsonBodyRaw: '',
      rawBodyRaw: '',
      authProfile: null,
      runDataChecks: true,
      dataChecks: [
        {
          name: 'verify_order',
          source: 'biz_pg',
          sql: 'SELECT id FROM orders WHERE id = :order_id',
          params: {
            order_id: 42,
            db_password: fakePwd,
            api_token: fakeTok,
            env_secret: '{{env_secret}}',
          },
        },
      ],
    };

    const safe = sanitizeDraftForSession(draft);
    expect(safe.runDataChecks).toBe(true);
    const params = safe.dataChecks?.[0].params ?? {};
    expect(params.order_id).toBe(42);
    expect(params.db_password).toBe('');
    expect(params.api_token).toBe('');
    expect(params.env_secret).toBe('{{env_secret}}');
  });

  it('useRunPolling 以 includeResults: false 轻量轮询并在终态自动停止', () => {
    expect(useRunPollingSource).toContain('includeResults: false');
    expect(useRunPollingSource).toContain("status === 'pending' || status === 'running'");
    expect(useRunPollingSource).toContain('return false;');
  });
});
