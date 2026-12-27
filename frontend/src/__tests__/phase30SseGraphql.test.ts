import { describe, expect, it } from 'vitest';
import * as jsYaml from 'js-yaml';
import {
  applySourceDataToFormState,
  ASSERTION_TYPE_GROUPS,
  buildDebugDraftFromForm,
  buildDebugDraftFromYaml,
  buildPayloadFromForm,
  createEmptyCaseFormState,
  parseYamlToPayload,
} from '@/utils/caseFormCodec';
import {
  formatExpectedForInput,
  parseExpectedValue,
  validateCaseFormConflicts,
} from '@/utils/caseFormHelpers';
import { formatAssertionTypeLabel } from '@/utils/format';
import { sanitizeDraftForSession, type QuickDebugTabDraft } from '@/utils/quickDebugStorage';
import { analyzeSuiteDependencies, extractReferencedVars } from '@/utils/templateVars';

describe('Phase 30: SSE 流式与 GraphQL 前端全链路单测', () => {
  it('SSE 5 类断言类型标签、分组与期望值类型解析正确无误', () => {
    const allOptions = ASSERTION_TYPE_GROUPS.flatMap((g) => g.children ?? []);
    const values = allOptions.map((item) => item.value);
    expect(values).toContain('ttfb_lt');
    expect(values).toContain('sse_event_count_gte');
    expect(values).toContain('sse_any_data_contains');
    expect(values).toContain('sse_concat_contains');
    expect(values).toContain('sse_last_jsonpath_eq');

    expect(formatAssertionTypeLabel('ttfb_lt')).toContain('ttfb_lt');
    expect(formatAssertionTypeLabel('sse_event_count_gte')).toContain('事件');
    expect(formatAssertionTypeLabel('sse_any_data_contains')).toContain('事件');
    expect(formatAssertionTypeLabel('sse_concat_contains')).toContain('聚合');
    expect(formatAssertionTypeLabel('sse_last_jsonpath_eq')).toContain('末帧');

    // 数字型断言自动转数字
    expect(parseExpectedValue('500', 'ttfb_lt')).toBe(500);
    expect(parseExpectedValue('3', 'sse_event_count_gte')).toBe(3);
    // 纯字符串断言保留数字字面量不被误转
    expect(parseExpectedValue('12345', 'sse_any_data_contains')).toBe('12345');
    expect(parseExpectedValue('007', 'sse_concat_contains')).toBe('007');
    // 混合类型断言支持布尔/数字/带引号字符串字面量无损保真
    expect(parseExpectedValue('true', 'sse_last_jsonpath_eq')).toBe(true);
    expect(parseExpectedValue('42', 'sse_last_jsonpath_eq')).toBe(42);
    expect(parseExpectedValue('"true"', 'sse_last_jsonpath_eq')).toBe('true');
    expect(formatExpectedForInput('true', 'sse_last_jsonpath_eq')).toBe('"true"');
    expect(formatExpectedForInput(true, 'sse_last_jsonpath_eq')).toBe('true');
  });

  it('validateCaseFormConflicts 严格拦截 SSE 4 项互斥特性与 GraphQL 非 POST 方法', () => {
    const sseConflicts = validateCaseFormConflicts({
      hasLoadProfile: true,
      hasRetry: false,
      hasPollUntil: true,
      repeat: 3,
      hasForEach: true,
      hasParameters: false,
      hasDataFile: false,
      hasSseStream: true,
    });
    expect(sseConflicts.some((msg) => msg.includes('load_profile'))).toBe(true);
    expect(sseConflicts.some((msg) => msg.includes('for_each'))).toBe(true);
    expect(sseConflicts.some((msg) => msg.includes('poll_until'))).toBe(true);
    expect(sseConflicts.some((msg) => msg.includes('repeat'))).toBe(true);

    const gqlGetConflicts = validateCaseFormConflicts({
      hasLoadProfile: false,
      hasRetry: false,
      hasPollUntil: false,
      repeat: 1,
      hasForEach: false,
      hasParameters: false,
      hasDataFile: false,
      isGraphql: true,
      method: 'GET',
    });
    expect(gqlGetConflicts).toHaveLength(1);
    expect(gqlGetConflicts[0]).toContain('POST');

    const gqlPostOk = validateCaseFormConflicts({
      hasLoadProfile: false,
      hasRetry: false,
      hasPollUntil: false,
      repeat: 1,
      hasForEach: false,
      hasParameters: false,
      hasDataFile: false,
      isGraphql: true,
      method: 'POST',
    });
    expect(gqlPostOk).toHaveLength(0);
  });

  it('caseFormCodec 对 SSE 用例实现 表单 -> Payload -> YAML -> 表单/调试草稿 无损往返', () => {
    const form = createEmptyCaseFormState();
    applySourceDataToFormState(form, {
      name: 'SSE 流式对话校验',
      case_type: 'positive',
      priority: 'P0',
      request: {
        method: 'POST',
        path: '/events/stream',
        headers: { 'X-Trace': '{{trace_id}}' },
        query: {},
        json_body: { prompt: 'hello', chunks: 3 },
        stream_mode: 'sse',
        max_events: 20,
        stream_timeout_ms: 8000,
        stop_on_data: '[DONE]',
      },
      extract: [
        { var_name: 'full_stream', source: 'text', expression: 'sse_concat' },
        { var_name: 'finish_reason', source: 'json', jsonpath: '$.finish_reason' },
      ],
      assertions: [
        { type: 'status_code', target: '', expected: 200 },
        { type: 'ttfb_lt', target: '', expected: 2000 },
        { type: 'sse_event_count_gte', target: '', expected: 3 },
        { type: 'sse_any_data_contains', target: '', expected: 'hello-1' },
        { type: 'sse_concat_contains', target: '', expected: 'hello-3' },
        { type: 'sse_last_jsonpath_eq', target: '$.done', expected: true },
      ],
    });

    expect(form.advanced.sseStream).not.toBeNull();
    expect(form.advanced.sseStream?.max_events).toBe(20);
    expect(form.advanced.sseStream?.stream_timeout_ms).toBe(8000);
    expect(form.advanced.sseStream?.stop_on_data).toBe('[DONE]');

    const payload = buildPayloadFromForm(form);
    expect(payload.request.stream_mode).toBe('sse');
    expect(payload.request.max_events).toBe(20);
    expect(payload.request.stream_timeout_ms).toBe(8000);
    expect(payload.request.stop_on_data).toBe('[DONE]');

    const yamlText = jsYaml.dump(payload, { noRefs: true, lineWidth: -1, sortKeys: false });
    const roundTrip = parseYamlToPayload(yamlText, { endpoint_id: null, is_ai_generated: false });
    expect(roundTrip.request.stream_mode).toBe('sse');
    expect(roundTrip.request.max_events).toBe(20);
    expect(roundTrip.request.stop_on_data).toBe('[DONE]');
    expect(roundTrip.assertions).toHaveLength(6);

    const debugFromForm = buildDebugDraftFromForm(form);
    expect(debugFromForm.request.stream_mode).toBe('sse');
    const debugFromYaml = buildDebugDraftFromYaml(yamlText, null);
    expect(debugFromYaml.request.stream_mode).toBe('sse');
    expect(debugFromYaml.request.stream_timeout_ms).toBe(8000);
  });

  it('caseFormCodec 对 GraphQL 用例实现 表单 -> Payload -> YAML -> 表单 无损往返并扫描模板变量', () => {
    const form = createEmptyCaseFormState();
    applySourceDataToFormState(form, {
      name: 'GraphQL 查询商品详情',
      case_type: 'positive',
      priority: 'P1',
      request: {
        method: 'POST',
        path: '/graphql',
        headers: {},
        query: {},
        json_body: null,
        graphql: {
          query: 'query product($id: Int!) { product(id: $id) { id name price } }',
          variables: { id: '{{target_product_id}}' },
          operation_name: 'product',
        },
      },
      extract: [{ var_name: 'prod_name', source: 'json', jsonpath: '$.data.product.name' }],
      assertions: [
        { type: 'status_code', target: '', expected: 200 },
        { type: 'jsonpath_exists', target: '$.errors', expected: false },
      ],
    });

    expect(form.bodyMode).toBe('graphql');
    expect(form.graphqlOperationName).toBe('product');
    expect(form.graphqlQuery).toContain('product(id: $id)');

    const payload = buildPayloadFromForm(form);
    expect(payload.request.graphql).toEqual({
      query: 'query product($id: Int!) { product(id: $id) { id name price } }',
      variables: { id: '{{target_product_id}}' },
      operation_name: 'product',
    });
    expect(payload.request.json_body).toBeNull();

    const yamlText = jsYaml.dump(payload, { noRefs: true, lineWidth: -1, sortKeys: false });
    const parsed = parseYamlToPayload(yamlText, { endpoint_id: null, is_ai_generated: false });
    expect(parsed.request.graphql?.operation_name).toBe('product');
    expect(parsed.request.graphql?.variables).toEqual({ id: '{{target_product_id}}' });

    // 验证 templateVars 能够识别 GraphQL variables 中的占位符
    const normalizedForDeps = {
      request: parsed.request,
      extract: parsed.extract ?? [],
      assertions: parsed.assertions ?? [],
      parameters: parsed.parameters ?? [],
      skip_if: parsed.skip_if ?? null,
      for_each: parsed.for_each ?? null,
      pre_vars: parsed.pre_vars,
    };
    const refs = extractReferencedVars(normalizedForDeps);
    expect(refs).toContain('target_product_id');
    const deps = analyzeSuiteDependencies([normalizedForDeps], []);
    expect(deps[0].missingVars).toEqual(['target_product_id']);
  });

  it('quickDebugStorage 对 graphqlVariablesRaw 中的敏感明文强制脱敏且保留合法占位符', () => {
    const draft: QuickDebugTabDraft = {
      id: 'tab_p30_gql',
      title: 'POST /graphql',
      method: 'POST',
      path: '/graphql',
      headers: {},
      query: {},
      cookies: {},
      bodyMode: 'graphql',
      jsonBodyRaw: '',
      rawBodyRaw: '',
      graphqlQuery: 'mutation login($password: String!, $apiKey: String!) { login }',
      graphqlVariablesRaw: JSON.stringify({
        password: 'plain-secret-password-999',
        api_key: 'sk-live-hardcoded-key',
        token: '{{env_access_token}}',
        productId: 1,
      }),
      graphqlOperationName: 'login',
      sseEnabled: true,
      sseMaxEvents: 30,
      sseStreamTimeoutMs: 10000,
      sseStopOnData: '[DONE]',
      authProfile: null,
    };

    const sanitized = sanitizeDraftForSession(draft);
    const vars = JSON.parse(sanitized.graphqlVariablesRaw || '{}') as Record<string, unknown>;
    expect(vars.password).toBe('');
    expect(vars.api_key).toBe('');
    expect(vars.token).toBe('{{env_access_token}}');
    expect(vars.productId).toBe(1);
    expect(sanitized.sseEnabled).toBe(true);
    expect(sanitized.sseMaxEvents).toBe(30);
    expect(sanitized.sseStreamTimeoutMs).toBe(10000);
    expect(sanitized.sseStopOnData).toBe('[DONE]');
  });
});
