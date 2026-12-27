import { describe, expect, it } from 'vitest';
import type { EnvironmentRead, PreVarStep } from '@/api/types';
import {
  applySourceDataToFormState,
  buildDebugDraftFromForm,
  buildDebugDraftFromYaml,
  buildPayloadFromForm,
  createEmptyCaseFormState,
  parseYamlToPayload,
} from '@/utils/caseFormCodec';
import { sanitizeDraftForSession, type QuickDebugTabDraft } from '@/utils/quickDebugStorage';
import {
  DYNAMIC_FUNCTION_CATALOG,
  collectAvailableVariables,
} from '@/utils/templateCatalog';
import { analyzeSuiteDependencies, extractReferencedVars } from '@/utils/templateVars';

describe('Phase 29: pre_vars & helper_hooks frontend helpers', () => {
  const samplePreVars: PreVarStep[] = [
    { kind: 'expr', name: 'req_ts', expr: '{{$timestamp()}}', sensitive: false },
    { kind: 'preset', preset: 'gateway_hmac' },
    {
      kind: 'helper',
      helper: 'sign_service',
      path: '/v1/sign',
      query: { tenant: '{{tenant_id}}' },
      json_body: { ts: '{{req_ts}}' },
      extract: [{ var_name: 'remote_sig', source: 'json', expression: '$.signature', sensitive: true }],
      sensitive: true,
    },
  ];

  it('caseFormCodec 在表单、YAML 与调试草稿间无损往返 pre_vars 三类步骤', () => {
    const form = createEmptyCaseFormState();
    applySourceDataToFormState(form, {
      name: '带预处理签名的订单下单',
      case_type: 'positive',
      priority: 'P0',
      pre_vars: samplePreVars,
      request: {
        method: 'POST',
        path: '/api/orders',
        headers: { 'X-Signature': '{{remote_sig}}', 'X-Ts': '{{req_ts}}' },
        query: {},
        json_body: { amount: 99 },
      },
      extract: [],
      assertions: [{ type: 'status_code', target: '', expected: 200 }],
    });

    expect(form.pre_vars).toHaveLength(3);
    const payload = buildPayloadFromForm(form);
    expect(payload.pre_vars).toEqual(samplePreVars);

    const debugFromForm = buildDebugDraftFromForm(form);
    expect(debugFromForm.pre_vars).toEqual(samplePreVars);

    const yamlText = `
name: YAML 签名用例
case_type: positive
pre_vars:
  - kind: expr
    name: nonce
    expr: "{{$random_str(12)}}"
  - kind: helper
    helper: sign_service
    extract:
      - var_name: sig
        source: json
        expression: $.sig
        sensitive: true
request:
  method: GET
  path: /api/items
  headers:
    X-Sig: "{{sig}}"
assertions:
  - type: status_code
    target: ""
    expected: 200
`;
    const parsed = parseYamlToPayload(yamlText, { endpoint_id: null, is_ai_generated: false });
    expect(parsed.pre_vars).toHaveLength(2);
    expect(parsed.pre_vars?.[0]).toMatchObject({ kind: 'expr', name: 'nonce' });

    const debugFromYaml = buildDebugDraftFromYaml(yamlText, null);
    expect(debugFromYaml.pre_vars).toHaveLength(2);
    expect(debugFromYaml.pre_vars?.[1]).toMatchObject({ kind: 'helper', helper: 'sign_service' });
  });

  it('quickDebugStorage 对 preVars 敏感明文与 Helper 凭据入参强制脱敏，同时保留合法模板占位符', () => {
    const draft: QuickDebugTabDraft = {
      id: 'tab_p29',
      title: 'POST /orders',
      method: 'POST',
      path: '/orders',
      headers: { 'X-Sig': '{{sig}}' },
      query: {},
      cookies: {},
      bodyMode: 'none',
      jsonBodyRaw: '',
      rawBodyRaw: '',
      authProfile: null,
      preVars: [
        { kind: 'expr', name: 'hardcoded_secret', expr: 'sk-live-secret-99999999', sensitive: true },
        {
          kind: 'expr',
          name: 'safe_sig',
          expr: '{{$hmac_sha256({{api_secret}}, payload)}}',
          sensitive: true,
        },
        {
          kind: 'helper',
          helper: 'signer',
          query: { api_key: 'plaintext_key_123', trace: 'ok' },
          json_body: { password: 'plain_password', token: '{{ctx_token}}', amount: 10 },
          extract: [{ var_name: 'sig', source: 'json', expression: '$.sig' }],
        },
      ],
    };

    const sanitized = sanitizeDraftForSession(draft);
    expect(sanitized.preVars).toHaveLength(3);
    expect(sanitized.preVars?.[0]).toMatchObject({ kind: 'expr', name: 'hardcoded_secret', expr: '' });
    expect(sanitized.preVars?.[1]).toMatchObject({
      kind: 'expr',
      name: 'safe_sig',
      expr: '{{$hmac_sha256({{api_secret}}, payload)}}',
    });
    expect(sanitized.preVars?.[2]).toMatchObject({
      kind: 'helper',
      helper: 'signer',
      query: { api_key: '', trace: 'ok' },
      json_body: { password: '', token: '{{ctx_token}}', amount: 10 },
    });
  });

  it('templateVars 排除本用例前序 pre_vars 自产变量与内置元变量，精准识别真实外部缺失变量', () => {
    const tc = {
      pre_vars: [
        { kind: 'expr' as const, name: 'ts', expr: '{{$timestamp()}}' },
        {
          kind: 'expr' as const,
          name: 'sign_base',
          expr: '{{$join("|", {{_req_method}}, {{_req_path}}, {{ts}}, {{app_key}})}}',
        },
        {
          kind: 'expr' as const,
          name: 'signature',
          expr: '{{$hmac_sha256({{missing_secret}}, {{sign_base}})}}',
          sensitive: true,
        },
      ],
      request: {
        method: 'POST',
        path: '/api/pay',
        headers: { 'X-Ts': '{{ts}}', 'X-Sign': '{{signature}}' },
        query: {},
        json_body: {},
      },
      extract: [],
      assertions: [{ type: 'status_code' as const, target: '', expected: 200 }],
      parameters: [],
      skip_if: null,
      for_each: null,
    };

    const refs = extractReferencedVars(tc);
    expect(refs).toContain('app_key');
    expect(refs).toContain('missing_secret');
    expect(refs).not.toContain('ts');
    expect(refs).not.toContain('sign_base');
    expect(refs).not.toContain('signature');
    expect(refs).not.toContain('_req_method');
    expect(refs).not.toContain('_req_path');

    const analysis = analyzeSuiteDependencies([tc], ['app_key']);
    expect(analysis[0].missingVars).toEqual(['missing_secret']);
  });

  it('templateCatalog 收录新增纯函数并自动汇总环境自动预设与当前 pre_vars 变量', () => {
    const fnNames = DYNAMIC_FUNCTION_CATALOG.map((f) => f.name);
    for (const expected of ['json_get', 'join', 'lower', 'upper', 'substr', 'hex_to_base64', 'sm3', 'rsa_pss_sign']) {
      expect(fnNames).toContain(expected);
    }

    const env: EnvironmentRead = {
      id: 1,
      project_id: 1,
      name: 'prod-sim',
      base_url: 'http://127.0.0.1:8001',
      global_vars: { app_id: 'a1' },
      secret_keys: ['app_secret'],
      pre_var_presets: {
        auto_sig: {
          auto_apply: true,
          steps: [{ kind: 'expr', name: 'env_ts', expr: '{{$timestamp()}}' }],
        },
        named_sig: {
          auto_apply: false,
          steps: [{ kind: 'expr', name: 'preset_sign', expr: '{{$md5(x)}}' }],
        },
      },
      created_at: '2026-12-28T00:00:00Z',
    };

    const vars = collectAvailableVariables(env, [], [], [
      { kind: 'preset', preset: 'named_sig' },
      { kind: 'expr', name: 'local_nonce', expr: '{{$random_str(8)}}' },
    ]);
    const names = vars.map((v) => v.name);
    expect(names).toContain('env_ts');
    expect(names).toContain('preset_sign');
    expect(names).toContain('local_nonce');
  });
});
