import { beforeEach, describe, expect, it } from 'vitest';
import * as jsYaml from 'js-yaml';
import type { PreVarStep } from '@/api/types';
import {
  ASSERTION_TYPE_GROUPS,
  applySourceDataToFormState,
  buildDebugDraftFromForm,
  buildDebugDraftFromYaml,
  buildPayloadFromForm,
  createEmptyCaseFormState,
  parseYamlToPayload,
} from '@/utils/caseFormCodec';
import { formatExpectedForInput, parseExpectedValue } from '@/utils/caseFormHelpers';
import { formatAssertionTypeDescription, formatAssertionTypeLabel } from '@/utils/format';
import {
  loadQuickDebugTabs,
  sanitizeDraftForSession,
  saveQuickDebugTabs,
  type QuickDebugTabDraft,
} from '@/utils/quickDebugStorage';
import { DYNAMIC_FUNCTION_CATALOG } from '@/utils/templateCatalog';
import { stubSessionStorage } from './setupHelpers';

const NEW_DYNAMIC_FUNCTIONS = [
  'b64_decode',
  'json_dumps',
  'regex_extract',
  'aes_cbc_decrypt',
  'aes_gcm_decrypt',
  'sm4_cbc_decrypt',
  'hmac_sha256_b64',
] as const;

const samplePostVars: PreVarStep[] = [
  {
    kind: 'expr',
    name: 'resp_status_copy',
    expr: '{{_resp_status}}',
    when: { left: '_resp_status', operator: 'eq', right: 200, reason: '仅成功响应解密' },
  },
  {
    kind: 'expr',
    name: 'decrypted_body',
    expr: '{{$aes_cbc_decrypt({{aes_key_b64}}, {{_resp_text}})}}',
    sensitive: true,
  },
  {
    kind: 'preset',
    preset: 'post_decrypt_preset',
    when: { left: 'decrypted_body', operator: 'not_empty' },
  },
  {
    kind: 'helper',
    helper: 'audit_logger',
    path: '/v1/audit',
    query: { trace: '{{trace_id}}' },
    json_body: { decrypted: '{{decrypted_body}}' },
    extract: [{ var_name: 'audit_id', source: 'json', expression: '$.id', required: true }],
    sensitive: true,
    when: { left: '_resp_status', operator: 'eq', right: 201 },
  },
];

describe('Phase 34: post_vars 后置管道与 3 类变量断言', () => {
  beforeEach(() => {
    stubSessionStorage();
  });

  it('3 类变量断言具备中文标签、说明、分组选项与正确的期望值类型解析', () => {
    expect(formatAssertionTypeLabel('var_eq')).toContain('变量等于');
    expect(formatAssertionTypeLabel('var_eq')).toContain('var_eq');
    expect(formatAssertionTypeLabel('var_contains')).toContain('变量包含');
    expect(formatAssertionTypeLabel('var_jsonpath_eq')).toContain('JSONPath');
    expect(formatAssertionTypeLabel('var_jsonpath_eq')).toContain('var_jsonpath_eq');

    expect(formatAssertionTypeDescription('var_eq')).toContain('变量');
    expect(formatAssertionTypeDescription('var_contains')).toContain('关键字');
    expect(formatAssertionTypeDescription('var_jsonpath_eq')).toContain('JSONPath');

    const group = ASSERTION_TYPE_GROUPS.find((item) => String(item.label).includes('变量与后置加工'));
    expect(group).toBeTruthy();
    expect(String(group?.label)).toContain('(3)');
    const groupValues = (group?.children ?? []).map((item) => String(item.value));
    expect(groupValues).toEqual(['var_eq', 'var_contains', 'var_jsonpath_eq']);

    expect(parseExpectedValue('007', 'var_eq')).toBe('007');
    expect(parseExpectedValue('007', 'var_contains')).toBe('007');
    expect(parseExpectedValue('42', 'var_jsonpath_eq')).toBe(42);
    expect(parseExpectedValue('true', 'var_jsonpath_eq')).toBe(true);
    expect(formatExpectedForInput('true', 'var_jsonpath_eq')).toBe('"true"');
  });

  it('表单 / Payload / YAML / 调试草稿完整往返透传 post_vars 与 when 条件', () => {
    const form = createEmptyCaseFormState();
    expect(form.post_vars).toEqual([]);
    applySourceDataToFormState(form, {
      name: '加密响应后置解密断言',
      case_type: 'positive',
      priority: 'P0',
      post_vars: samplePostVars,
      request: {
        method: 'POST',
        path: '/api/secure/order',
        headers: { 'X-Key': '{{aes_key_b64}}' },
        query: {},
        json_body: { amount: 128 },
      },
      extract: [],
      assertions: [
        { type: 'var_eq', target: 'resp_status_copy', expected: '200' },
        { type: 'var_contains', target: 'decrypted_body', expected: 'orderId' },
        { type: 'var_jsonpath_eq', target: 'decrypted_body', expected: 42 },
      ],
    });

    expect(form.post_vars).toEqual(samplePostVars);
    const payload = buildPayloadFromForm(form);
    expect(payload.post_vars).toEqual(samplePostVars);
    expect(payload.assertions?.map((item) => item.type)).toEqual([
      'var_eq',
      'var_contains',
      'var_jsonpath_eq',
    ]);

    const debugFromForm = buildDebugDraftFromForm(form);
    expect(debugFromForm.post_vars).toEqual(samplePostVars);

    const yamlText = jsYaml.dump(payload, { noRefs: true, lineWidth: -1, sortKeys: false });
    const parsed = parseYamlToPayload(yamlText, { endpoint_id: null, is_ai_generated: false });
    expect(parsed.post_vars).toEqual(samplePostVars);
    expect(parsed.post_vars?.[0].when).toEqual({
      left: '_resp_status',
      operator: 'eq',
      right: 200,
      reason: '仅成功响应解密',
    });

    const restored = createEmptyCaseFormState();
    applySourceDataToFormState(restored, parsed);
    expect(restored.post_vars).toEqual(samplePostVars);

    const debugFromYaml = buildDebugDraftFromYaml(yamlText, null);
    expect(debugFromYaml.post_vars).toEqual(samplePostVars);
  });

  it('templateCatalog 收录 7 个新增内置纯函数并具备签名、示例与中文说明', () => {
    const names = DYNAMIC_FUNCTION_CATALOG.map((item) => item.name);
    for (const fnName of NEW_DYNAMIC_FUNCTIONS) {
      expect(names).toContain(fnName);
      const meta = DYNAMIC_FUNCTION_CATALOG.find((item) => item.name === fnName);
      expect(meta).toBeTruthy();
      expect(meta?.signature.startsWith(`$${fnName}(`)).toBe(true);
      expect(meta?.snippet).toContain(`$${fnName}(`);
      expect((meta?.description ?? '').length).toBeGreaterThan(5);
    }
  });

  it('quickDebugStorage 对 postVars 敏感步骤执行与 preVars 同等级别的脱敏', () => {
    const draft: QuickDebugTabDraft = {
      id: 'tab_p34_post',
      title: 'POST /api/pay',
      method: 'POST',
      path: '/api/pay',
      headers: {},
      query: {},
      cookies: {},
      bodyMode: 'none',
      jsonBodyRaw: '',
      rawBodyRaw: '',
      authProfile: null,
      preVars: [],
      postVars: [
        { kind: 'expr', name: 'hardcoded_secret', expr: 'sk-live-postvar-secret-999999', sensitive: true },
        {
          kind: 'expr',
          name: 'decrypted_body',
          expr: '{{$aes_cbc_decrypt({{aes_key_b64}}, {{_resp_text}})}}',
          sensitive: true,
          when: { left: '_resp_status', operator: 'eq', right: 200 },
        },
        {
          kind: 'helper',
          helper: 'audit_logger',
          query: { api_key: 'plaintext_post_key_123', trace: 'ok' },
          json_body: { password: 'plain_post_password', token: '{{ctx_token}}', amount: 10 },
          extract: [{ var_name: 'audit_id', source: 'json', expression: '$.id' }],
        },
      ],
    };

    const sanitized = sanitizeDraftForSession(draft);
    expect(sanitized.postVars).toHaveLength(3);
    expect(sanitized.postVars?.[0]).toMatchObject({
      kind: 'expr',
      name: 'hardcoded_secret',
      expr: '',
    });
    expect(sanitized.postVars?.[1]).toMatchObject({
      kind: 'expr',
      name: 'decrypted_body',
      expr: '{{$aes_cbc_decrypt({{aes_key_b64}}, {{_resp_text}})}}',
      when: { left: '_resp_status', operator: 'eq', right: 200 },
    });
    expect(sanitized.postVars?.[2]).toMatchObject({
      kind: 'helper',
      helper: 'audit_logger',
      query: { api_key: '', trace: 'ok' },
      json_body: { password: '', token: '{{ctx_token}}', amount: 10 },
    });

    saveQuickDebugTabs(34, [draft]);
    const raw = sessionStorage.getItem('apipilot_quick_debug_tabs_34') ?? '';
    expect(raw).not.toContain('sk-live-postvar-secret-999999');
    expect(raw).not.toContain('plaintext_post_key_123');
    expect(raw).not.toContain('plain_post_password');

    const loaded = loadQuickDebugTabs(34);
    expect(loaded[0]?.postVars).toEqual(sanitized.postVars);
  });
});
