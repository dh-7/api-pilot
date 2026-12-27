import { beforeEach, describe, expect, it } from 'vitest';
import { createSSRApp, h } from 'vue';
import { renderToString } from 'vue/server-renderer';
import * as jsYaml from 'js-yaml';
import type { WebSocketResponseSnapshot, WebSocketSpec } from '@/api/types';
import WsTimelineViewer from '@/components/cases/WsTimelineViewer.vue';
import {
  ASSERTION_TYPE_GROUPS,
  applySourceDataToFormState,
  buildDebugDraftFromForm,
  buildDebugDraftFromYaml,
  buildPayloadFromForm,
  createEmptyCaseFormState,
  parseYamlToPayload,
} from '@/utils/caseFormCodec';
import {
  WS_ASSERTION_EXAMPLES,
  formatExpectedForInput,
  normalizeWebSocketSpec,
  parseExpectedValue,
  validateCaseFormConflicts,
} from '@/utils/caseFormHelpers';
import {
  formatAssertionTypeDescription,
  formatAssertionTypeLabel,
} from '@/utils/format';
import {
  loadQuickDebugHistory,
  loadQuickDebugTabs,
  sanitizeDraftForSession,
  saveQuickDebugTabs,
  type QuickDebugTabDraft,
} from '@/utils/quickDebugStorage';
import { stubSessionStorage } from './setupHelpers';

const WS_ASSERTION_TYPES = [
  'ws_message_count_gte',
  'ws_any_message_contains',
  'ws_last_jsonpath_eq',
  'ws_close_code_eq',
] as const;

describe('Phase 32: WebSocket 前端全链路单测', () => {
  beforeEach(() => {
    stubSessionStorage();
  });

  it('4 类 WS 断言的中文标签、说明、分组选项、示例与期望值类型解析正确', () => {
    const allOptionValues = ASSERTION_TYPE_GROUPS.flatMap((group) =>
      (group.children ?? []).map((item) => String(item.value)),
    );
    for (const type of WS_ASSERTION_TYPES) {
      expect(allOptionValues).toContain(type);
    }
    expect(ASSERTION_TYPE_GROUPS.find((group) => group.key === 'ws_session')).toBeTruthy();

    expect(formatAssertionTypeLabel('ws_message_count_gte')).toContain('消息数');
    expect(formatAssertionTypeLabel('ws_any_message_contains')).toContain('任意消息');
    expect(formatAssertionTypeLabel('ws_last_jsonpath_eq')).toContain('末帧');
    expect(formatAssertionTypeLabel('ws_close_code_eq')).toContain('关闭码');

    expect(formatAssertionTypeDescription('ws_message_count_gte')).toContain('消息帧数量');
    expect(formatAssertionTypeDescription('ws_any_message_contains')).toContain('关键字');
    expect(formatAssertionTypeDescription('ws_last_jsonpath_eq')).toContain('JSONPath');
    expect(formatAssertionTypeDescription('ws_close_code_eq')).toContain('关闭码');

    expect(WS_ASSERTION_EXAMPLES.ws_message_count_gte.expectedRaw).toBe('1');
    expect(WS_ASSERTION_EXAMPLES.ws_any_message_contains.expectedRaw).toBe('pong');
    expect(WS_ASSERTION_EXAMPLES.ws_last_jsonpath_eq.target).toBe('$.type');
    expect(WS_ASSERTION_EXAMPLES.ws_close_code_eq.expectedRaw).toBe('1000');

    // 数值 / 字符串字面量 / 混合类型期望值均保持无损保真
    expect(parseExpectedValue('3', 'ws_message_count_gte')).toBe(3);
    expect(parseExpectedValue('007', 'ws_any_message_contains')).toBe('007');
    expect(parseExpectedValue('true', 'ws_last_jsonpath_eq')).toBe(true);
    expect(parseExpectedValue('"true"', 'ws_last_jsonpath_eq')).toBe('true');
    expect(formatExpectedForInput('true', 'ws_last_jsonpath_eq')).toBe('"true"');
    expect(formatExpectedForInput(true, 'ws_last_jsonpath_eq')).toBe('true');
    expect(parseExpectedValue('1000', 'ws_close_code_eq')).toBe(1000);

    expect(() => normalizeWebSocketSpec({ steps: [] })).toThrow();
  });

  it('validateCaseFormConflicts 精确拦截 WebSocket 非 GET、请求体、SSE 与压测等互斥项', () => {
    const wsConflicts = validateCaseFormConflicts({
      hasLoadProfile: true,
      hasRetry: false,
      hasPollUntil: true,
      repeat: 2,
      hasForEach: true,
      hasParameters: false,
      hasDataFile: false,
      hasSseStream: true,
      hasWebsocket: true,
      hasRequestBody: true,
      method: 'POST',
    });
    expect(wsConflicts.some((msg) => msg.includes('HTTP GET'))).toBe(true);
    expect(wsConflicts.some((msg) => msg.includes('不能与请求体'))).toBe(true);
    expect(wsConflicts.some((msg) => msg.includes('WebSocket 请求模式不能与 SSE'))).toBe(true);
    expect(wsConflicts.some((msg) => msg.includes('poll_until'))).toBe(true);
    expect(wsConflicts.some((msg) => msg.includes('repeat'))).toBe(true);
    expect(wsConflicts.some((msg) => msg.includes('load_profile'))).toBe(true);
    expect(wsConflicts.some((msg) => msg.includes('for_each'))).toBe(true);

    const wsOk = validateCaseFormConflicts({
      hasLoadProfile: false,
      hasRetry: false,
      hasPollUntil: false,
      repeat: 1,
      hasForEach: false,
      hasParameters: false,
      hasDataFile: false,
      hasSseStream: false,
      hasWebsocket: true,
      hasRequestBody: false,
      method: 'GET',
    });
    expect(wsOk).toHaveLength(0);
  });

  it('caseFormCodec 支持 WS 用例表单 → Payload → YAML → 表单/调试草稿往返并自动互斥清理', () => {
    const form = createEmptyCaseFormState();
    const wsSource: WebSocketSpec = {
      steps: [
        { action: 'send_json', data: { type: 'subscribe', channel: 'orders' }, timeout_ms: 3000 },
        { action: 'recv', timeout_ms: 5000, expect_contains: 'subscribed' },
        { action: 'wait_ms', data: 100 },
        { action: 'send_text', data: 'ping' },
      ],
      subprotocols: ['chat', 'json'],
      connect_timeout_ms: 8000,
      max_messages: 50,
    };
    applySourceDataToFormState(form, {
      name: 'WebSocket 订阅推送校验',
      case_type: 'positive',
      priority: 'P0',
      load_profile: { concurrency: 2, total_requests: 4 },
      for_each: { items_var: 'ids' },
      request: {
        method: 'POST',
        path: '/ws/stream',
        headers: { 'X-Trace': '{{trace_id}}' },
        query: {},
        json_body: { legacy: true },
        stream_mode: 'sse',
        max_events: 10,
        repeat: 3,
        poll_until: {
          interval_ms: 500,
          timeout_ms: 5000,
          until_assertions: [{ type: 'status_code', target: '', expected: 200 }],
        },
        timeout_ms: 15000,
        websocket: wsSource,
      },
      extract: [],
      assertions: [
        { type: 'status_code', target: '', expected: 101 },
        { type: 'ws_message_count_gte', target: '', expected: 2 },
        { type: 'ws_any_message_contains', target: '', expected: 'subscribed' },
        { type: 'ws_last_jsonpath_eq', target: '$.event', expected: 'closed' },
        { type: 'ws_close_code_eq', target: '', expected: 1000 },
      ],
    });

    expect(form.websocketEnabled).toBe(true);
    expect(form.method).toBe('GET');
    expect(form.bodyMode).toBe('none');
    expect(form.advanced.sseStream).toBeNull();
    expect(form.advanced.pollUntil).toBeNull();
    expect(form.advanced.repeat).toBe(1);
    expect(form.advanced.loadProfile).toBeNull();
    expect(form.advanced.forEach).toBeNull();
    expect(form.websocket.steps).toHaveLength(4);
    expect(form.websocket.max_message_bytes).toBe(262144);

    const payload = buildPayloadFromForm(form);
    expect(payload.request.method).toBe('GET');
    expect(payload.request.json_body).toBeNull();
    expect(payload.request.stream_mode).toBeUndefined();
    expect(payload.request.repeat).toBeUndefined();
    expect(payload.request.poll_until).toBeUndefined();
    expect(payload.request.websocket).toEqual({
      steps: wsSource.steps,
      subprotocols: ['chat', 'json'],
      connect_timeout_ms: 8000,
      max_messages: 50,
      max_message_bytes: 262144,
    });
    expect(payload.load_profile).toBeNull();
    expect(payload.for_each).toBeNull();

    const yamlText = jsYaml.dump(payload, { noRefs: true, lineWidth: -1, sortKeys: false });
    const parsed = parseYamlToPayload(yamlText, { endpoint_id: null, is_ai_generated: false });
    expect(parsed.request.websocket?.steps).toHaveLength(4);
    expect(parsed.request.websocket?.connect_timeout_ms).toBe(8000);
    expect(parsed.request.websocket?.max_messages).toBe(50);
    expect(parsed.assertions?.map((item) => item.type)).toContain('ws_close_code_eq');

    const restored = createEmptyCaseFormState();
    applySourceDataToFormState(restored, parsed);
    expect(restored.websocketEnabled).toBe(true);
    expect(restored.method).toBe('GET');
    expect(buildPayloadFromForm(restored).request.websocket).toEqual(payload.request.websocket);

    const debugFromForm = buildDebugDraftFromForm(form);
    expect(debugFromForm.request.websocket?.steps).toHaveLength(4);
    const debugFromYaml = buildDebugDraftFromYaml(yamlText, null);
    expect(debugFromYaml.request.websocket?.subprotocols).toEqual(['chat', 'json']);

    // REST / SSE 既有编解码路径保持 100% 兼容，不注入 websocket 字段
    const sseForm = createEmptyCaseFormState();
    applySourceDataToFormState(sseForm, {
      name: 'REST 兼容性回归',
      case_type: 'positive',
      priority: 'P1',
      request: {
        method: 'POST',
        path: '/events',
        headers: {},
        query: {},
        json_body: { q: 1 },
        stream_mode: 'sse',
        max_events: 5,
      },
      extract: [],
      assertions: [{ type: 'status_code', target: '', expected: 200 }],
    });
    const ssePayload = buildPayloadFromForm(sseForm);
    expect(ssePayload.request.stream_mode).toBe('sse');
    expect(ssePayload.request.max_events).toBe(5);
    expect('websocket' in ssePayload.request).toBe(false);
  });

  it('quickDebugStorage 对 websocket.steps 敏感键与内联密文执行保存与读取双重脱敏', () => {
    const draft: QuickDebugTabDraft = {
      id: 'tab_ws_sensitive',
      title: 'GET /ws/chat',
      method: 'GET',
      path: '/ws/chat',
      headers: { Authorization: 'Bearer plain-header-token-123' },
      query: {},
      cookies: {},
      bodyMode: 'none',
      jsonBodyRaw: '',
      rawBodyRaw: '',
      websocketEnabled: true,
      websocket: {
        steps: [
          {
            action: 'send_json',
            data: {
              password: 'plain-password-999',
              token: '{{env_token}}',
              api_key: 'sk-live-abcdefgh12345678',
              nested: { secret: 'plain-secret', note: 'hello' },
            },
          },
          { action: 'send_text', data: 'Authorization: Bearer abcdefghijklmnop' },
          { action: 'send_text', data: '{"password":"plain-password-999"}' },
          { action: 'send_text', data: 'token={{env_token}}&page=1' },
          { action: 'recv', expect_contains: 'hello', timeout_ms: 3000 },
        ],
        subprotocols: ['chat'],
        connect_timeout_ms: 5000,
        max_messages: 20,
        max_message_bytes: 65536,
      },
      authProfile: null,
    };

    const safe = sanitizeDraftForSession(draft);
    expect(safe.websocketEnabled).toBe(true);
    expect(safe.websocket?.subprotocols).toEqual(['chat']);
    expect(safe.websocket?.max_messages).toBe(20);
    const steps = safe.websocket?.steps ?? [];
    expect(steps).toHaveLength(5);

    const jsonData = steps[0].data as Record<string, unknown>;
    expect(jsonData.password).toBe('');
    expect(jsonData.token).toBe('{{env_token}}');
    expect(jsonData.api_key).toBe('');
    expect(jsonData.nested).toEqual({ secret: '', note: 'hello' });
    expect(steps[1].data).toBe('');
    expect(steps[2].data).toBe('');
    expect(steps[3].data).toBe('token={{env_token}}&page=1');
    expect(steps[4].expect_contains).toBe('hello');

    saveQuickDebugTabs(7, [draft]);
    const raw = sessionStorage.getItem('apipilot_quick_debug_tabs_7') ?? '';
    expect(raw).not.toContain('plain-password-999');
    expect(raw).not.toContain('plain-header-token-123');
    expect(raw).not.toContain('sk-live-abcdefgh12345678');
    const loaded = loadQuickDebugTabs(7);
    expect(loaded[0]?.websocket?.steps).toEqual(steps);

    // 兼容历史遗留的明文 sessionStorage：读取时同样触发脱敏
    sessionStorage.setItem(
      'apipilot_quick_debug_tabs_8',
      JSON.stringify([{ ...draft, id: 'legacy_ws_tab' }]),
    );
    const loadedLegacy = loadQuickDebugTabs(8);
    expect(JSON.stringify(loadedLegacy)).not.toContain('plain-password-999');

    sessionStorage.setItem(
      'apipilot_quick_debug_history_8',
      JSON.stringify([
        {
          id: 'hist_ws_1',
          timestamp: '00:00:00',
          method: 'GET',
          path: '/ws/chat',
          status: 'passed',
          statusCode: 101,
          durationMs: 15,
          authProfile: null,
          draft: { ...draft, id: 'legacy_ws_hist' },
        },
      ]),
    );
    const history = loadQuickDebugHistory(8);
    expect(JSON.stringify(history)).not.toContain('plain-password-999');
    expect(history[0]?.draft.websocket?.steps[0].action).toBe('send_json');
  });

  it('WsTimelineViewer 渲染握手状态码、关闭码、子协议、帧时间线与截断提示', async () => {
    const snapshot: WebSocketResponseSnapshot = {
      url: 'ws://example/ws/chat',
      subprotocol: 'chat',
      close_code: 1000,
      message_count: 3,
      truncated: false,
      messages: [
        { index: 0, type: 'text', data: 'hello', json: null, offset_ms: 120 },
        {
          index: 1,
          type: 'text',
          data: '{"type":"pong","seq":1}',
          json: { type: 'pong', seq: 1 },
          offset_ms: 210,
        },
        { index: 2, type: 'binary', data: 'AAEC', json: null, offset_ms: 320 },
      ],
      last_json: { type: 'pong', seq: 1 },
    };
    const html = await renderToString(
      createSSRApp({
        render: () =>
          h(WsTimelineViewer, {
            websocket: snapshot,
            statusCode: 101,
            ttfbMs: 42,
          }),
      }),
    );
    expect(html).toContain('握手状态码 HTTP 101');
    expect(html).toContain('close_code 1000');
    expect(html).toContain('协商子协议 chat');
    expect(html).toContain('帧数 3');
    expect(html).toContain('未截断');
    expect(html).toContain('TTFB 42 ms');
    expect(html).toContain('复制末帧 JSONPath');
    expect(html).toContain('$.type');
    expect(html).toContain('+120 ms');
    expect(html).toContain('展开');
    expect(html).not.toContain('会话帧已截断');

    const truncatedSnapshot: WebSocketResponseSnapshot = {
      ...snapshot,
      close_code: 1009,
      message_count: 20,
      truncated: true,
      messages: [
        {
          index: 0,
          type: 'text',
          data: '{"ok":false}',
          json: { ok: false },
          offset_ms: 80,
        },
      ],
    };
    const truncatedHtml = await renderToString(
      createSSRApp({
        render: () =>
          h(WsTimelineViewer, {
            websocket: truncatedSnapshot,
            statusCode: 101,
            ttfbMs: 55,
          }),
      }),
    );
    expect(truncatedHtml).toContain('close_code 1009');
    expect(truncatedHtml).toContain('已截断');
    expect(truncatedHtml).toContain('会话帧已截断');
    expect(truncatedHtml).toContain('仅保留');
    expect(truncatedHtml).toContain('20');
  });
});
