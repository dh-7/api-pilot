import { describe, expect, it, vi } from 'vitest';
import { apiClient } from '@/api/client';
import { listCasesByIds } from '@/api/cases';
import {
  formatExpectedForInput,
  parseExpectedValue,
  validateCaseFormConflicts,
} from '@/utils/caseFormHelpers';
import {
  buildAssertionRuleFromNode,
  buildDraftFromEndpoint,
  buildExtractRuleFromNode,
  buildHeaderAssertionRule,
  buildHeaderExtractRule,
  buildJsonPathFromSegments,
  deriveVarNameFromPath,
} from '@/utils/responsePicker';
import {
  DYNAMIC_FUNCTION_CATALOG,
  collectAvailableVariables,
  insertSnippetIntoText,
} from '@/utils/templateCatalog';
import type { EndpointRead, EnvironmentRead, TestCaseRead } from '@/api/types';

describe('Phase 15 UX helpers (responsePicker, templateCatalog, typed assertions)', () => {
  it('builds valid JSONPath for normal and special keys and deduplicates derived var names', () => {
    expect(buildJsonPathFromSegments(['data', 'items', 0, 'orderId'])).toBe('$.data.items[0].orderId');
    expect(buildJsonPathFromSegments(['meta-info', 'x-req.id'])).toBe("$['meta-info']['x-req.id']");

    const used = new Set<string>(['id']);
    expect(deriveVarNameFromPath('$.data.order.id', used)).toBe('order_id');
    used.add('order_id');
    expect(deriveVarNameFromPath('$.data.order.id', used)).toBe('order_id_2');

    const sensitiveRule = buildExtractRuleFromNode('$.data.accessToken', new Set());
    expect(sensitiveRule).toMatchObject({
      var_name: 'access_token',
      source: 'json',
      expression: '$.data.accessToken',
      sensitive: true,
    });
  });

  it('losslessly round-trips numeric strings and booleans for typed assertions without breaking literal assertions', () => {
    // jsonpath_eq 下纯数字字符串与布尔字符串必须保留类型
    const strOrderAssertion = buildAssertionRuleFromNode('$.data.order_no', '20260001');
    expect(strOrderAssertion).toEqual({
      type: 'jsonpath_eq',
      target: '$.data.order_no',
      expectedRaw: '"20260001"',
    });
    expect(parseExpectedValue(strOrderAssertion.expectedRaw, 'jsonpath_eq')).toBe('20260001');
    expect(typeof parseExpectedValue(strOrderAssertion.expectedRaw, 'jsonpath_eq')).toBe('string');

    const boolStrAssertion = buildAssertionRuleFromNode('$.data.flag', 'true');
    expect(boolStrAssertion.expectedRaw).toBe('"true"');
    expect(parseExpectedValue(boolStrAssertion.expectedRaw, 'jsonpath_eq')).toBe('true');

    const realNumAssertion = buildAssertionRuleFromNode('$.data.count', 42);
    expect(realNumAssertion.expectedRaw).toBe('42');
    expect(parseExpectedValue(realNumAssertion.expectedRaw, 'jsonpath_eq')).toBe(42);

    const arrAssertion = buildAssertionRuleFromNode('$.data.items', [1, 2, 3]);
    expect(arrAssertion).toEqual({ type: 'jsonpath_len_eq', target: '$.data.items', expectedRaw: '3' });

    const objAssertion = buildAssertionRuleFromNode('$.data.profile', { a: 1 });
    expect(objAssertion).toEqual({ type: 'jsonpath_exists', target: '$.data.profile', expectedRaw: 'true' });

    // 关键兼容校验：STRING_LITERAL_ASSERTION_TYPES 与 body_not_contains 不得被双引号污染
    expect(formatExpectedForInput('200', 'body_contains')).toBe('200');
    expect(parseExpectedValue('200', 'body_contains')).toBe('200');
    expect(formatExpectedForInput('500', 'body_not_contains')).toBe('500');
    expect(parseExpectedValue('500', 'body_not_contains')).toBe('500');
    expect(formatExpectedForInput('007', 'jsonpath_regex')).toBe('007');
    expect(parseExpectedValue('007', 'jsonpath_regex')).toBe('007');
    expect(formatExpectedForInput('1', 'header_eq')).toBe('1');
    expect(parseExpectedValue('1', 'header_eq')).toBe('1');
    expect(formatExpectedForInput('123456', 'binary_sha256_eq')).toBe('123456');
  });

  it('builds header rules and synthesizes endpoint draft converting {id} to {{id}}', () => {
    const hExt = buildHeaderExtractRule('X-Request-Id', new Set());
    expect(hExt).toMatchObject({ var_name: 'x_request_id', source: 'header', expression: 'X-Request-Id' });

    const hAssert = buildHeaderAssertionRule('Content-Type', 'application/json');
    expect(hAssert).toEqual({
      type: 'header_eq',
      target: 'Content-Type',
      expectedRaw: 'application/json',
    });

    const ep: EndpointRead = {
      id: 9,
      project_id: 1,
      method: 'POST',
      path: '/orders/{orderId}/items',
      summary: '创建订单项',
      tags: ['orders'],
      request_schema: {
        path_params: [{ name: 'orderId' }],
        query_params: [{ name: 'dry_run', required: true, schema: { type: 'boolean' } }],
        body: {
          content_type: 'application/json',
          schema: {
            type: 'object',
            properties: {
              sku: { type: 'string', example: 'SKU-1' },
              qty: { type: 'integer', default: 2 },
            },
          },
        },
      },
      response_schema: {},
      created_at: '2026-01-01T00:00:00Z',
    };

    const draft = buildDraftFromEndpoint(ep);
    expect(draft.endpoint_id).toBe(9);
    expect(draft.request?.path).toBe('/orders/{{orderId}}/items');
    expect(draft.request?.query).toEqual({ dry_run: true });
    expect(draft.request?.json_body).toEqual({ sku: 'SKU-1', qty: 2 });
  });

  it('aligns all 44 backend dynamic functions and collects available context variables', () => {
    const expectedNames = [
      'calc',
      'canonical_query',
      'random_phone',
      'random_email',
      'random_str',
      'timestamp',
      'timestamp_ms',
      'uuid',
      'random_int',
      'random_date',
      'date_offset',
      'md5',
      'sha256',
      'hmac_sha256',
      'hmac_sha1',
      'hmac_sha512',
      'url_encode',
      'url_decode',
      'aes_gcm_encrypt',
      'base64_encode',
      'base64_decode',
      'sm3',
      'canonical_json',
      'rsa_pss_sign',
      'jwt_sign',
      'json_get',
      'join',
      'lower',
      'upper',
      'substr',
      'hex_to_base64',
      'b64_decode',
      'json_dumps',
      'regex_extract',
      'aes_cbc_decrypt',
      'aes_gcm_decrypt',
      'sm4_cbc_decrypt',
      'hmac_sha256_b64',
      'aes_cbc_encrypt',
      'b64_encode',
      'hmac_sha512_b64',
      'rsa_oaep_encrypt',
      'rsa_pkcs1_sign',
      'sm4_cbc_encrypt',
    ];
    expect(DYNAMIC_FUNCTION_CATALOG).toHaveLength(44);
    expect(DYNAMIC_FUNCTION_CATALOG.map((f) => f.name)).toEqual(expectedNames);

    const mockEnv: EnvironmentRead = {
      id: 1,
      project_id: 1,
      name: 'staging',
      base_url: 'http://127.0.0.1:8001',
      global_vars: { tenant: 'acme' },
      secret_keys: ['api_secret'],
      service_urls: { auth: 'http://127.0.0.1:8002' },
      auth_config: {
        type: 'oauth2_client_credentials',
        token_url: '/oauth/token',
        client_id: 'c1',
        client_secret_key: 'api_secret',
        export_var: 'access_token',
      },
      created_at: '2026-01-01T00:00:00Z',
    };

    const prereqCase = {
      id: 11,
      case_code: 'LOGIN-01',
      name: '登录',
      extract: [{ var_name: 'uid', source: 'json', jsonpath: '$.uid' }],
    } as unknown as TestCaseRead;

    const vars = collectAvailableVariables(mockEnv, [prereqCase], [
      { var_name: 'order_id', source: 'json', jsonpath: '$.id' },
    ]);
    const snippets = vars.map((v) => v.snippet);
    expect(snippets).toContain('{{tenant}}');
    expect(snippets).toContain('{{api_secret}}');
    expect(snippets).toContain('{{access_token}}');
    expect(snippets).toContain('@auth/');
    expect(snippets).toContain('{{uid}}');
    expect(snippets).toContain('{{order_id}}');
  });

  it('detects advanced case configuration conflicts accurately', () => {
    const msgs = validateCaseFormConflicts({
      hasLoadProfile: true,
      hasRetry: true,
      hasPollUntil: false,
      repeat: 2,
      hasForEach: true,
      hasParameters: true,
      hasDataFile: false,
    });
    expect(msgs.length).toBeGreaterThanOrEqual(4);
  });

  it('builds draft from real OpenAPIParser dict param format and preserves array fallback', () => {
    const ep: EndpointRead = {
      id: 21,
      project_id: 1,
      method: 'GET',
      path: '/users/{userId}/orders',
      summary: '查询用户订单',
      tags: ['orders'],
      request_schema: {
        path_params: {
          userId: { required: true, schema: { type: 'string', example: 'u-100' } },
        },
        query_params: {
          status: { required: true },
          keyword: { required: false, schema: { type: 'string' } },
          page: { required: false, schema: { type: 'integer', default: 1 } },
        },
        header_params: {
          'X-Tenant-Id': { required: true },
          'X-Channel': { required: false, schema: { type: 'string', example: 'web' } },
        },
        cookie_params: {
          session_id: { required: true },
          locale: { required: false, schema: { type: 'string', default: 'zh-CN' } },
        },
      },
      response_schema: {},
      created_at: '2026-01-01T00:00:00Z',
    };

    const draft = buildDraftFromEndpoint(ep);
    expect(draft.request?.path).toBe('/users/u-100/orders');
    expect(draft.request?.query).toEqual({ status: '', keyword: 'example', page: 1 });
    expect(draft.request?.headers).toEqual({
      'X-Tenant-Id': '{{X-Tenant-Id}}',
      'X-Channel': 'web',
    });
    expect(draft.request?.cookies).toEqual({
      session_id: '',
      locale: 'zh-CN',
    });

    // 数组回退兼容校验
    const arrayEp: EndpointRead = {
      ...ep,
      request_schema: {
        header_params: [{ name: 'X-Custom' }],
        cookie_params: [{ name: 'sid' }],
      },
    };
    const arrayDraft = buildDraftFromEndpoint(arrayEp);
    expect(arrayDraft.request?.headers).toEqual({ 'X-Custom': '{{X-Custom}}' });
    expect(arrayDraft.request?.cookies).toEqual({ sid: '' });
  });

  it('inserts template snippets at cursor, replaces selection, and falls back to append', () => {
    expect(insertSnippetIntoText('/api/v1/orders', '{{id}}', 7, 7)).toEqual({
      value: '/api/v1{{id}}/orders',
      nextCursor: 13,
    });
    expect(insertSnippetIntoText('/api/{{old}}/orders', '{{new}}', 5, 12)).toEqual({
      value: '/api/{{new}}/orders',
      nextCursor: 12,
    });
    expect(insertSnippetIntoText('/api/', '{{x}}', null, null)).toEqual({
      value: '/api/{{x}}',
      nextCursor: 10,
    });
    expect(insertSnippetIntoText('/api/', '{{x}}', 99, 100)).toEqual({
      value: '/api/{{x}}',
      nextCursor: 10,
    });
  });

  it('deduplicates and chunks listCasesByIds calls at 200 IDs per request', async () => {
    const getSpy = vi.spyOn(apiClient, 'get').mockImplementation(async (_url, config) => {
      const rawIds = String((config?.params as Record<string, unknown> | undefined)?.ids ?? '');
      const ids = rawIds
        .split(',')
        .filter(Boolean)
        .map((id) => Number(id));
      return {
        data: ids.map((id) => ({ id })),
        headers: { 'x-total-count': String(ids.length) },
      } as never;
    });

    try {
      expect(await listCasesByIds(1, [])).toEqual([]);
      expect(await listCasesByIds(1, [0, -5, 1.5, 2_147_483_648])).toEqual([]);
      expect(getSpy).not.toHaveBeenCalled();

      const ids = Array.from({ length: 205 }, (_, idx) => idx + 1);
      ids.push(1, 2, 205, 0);
      const result = await listCasesByIds(7, ids);
      expect(getSpy).toHaveBeenCalledTimes(2);
      expect(result).toHaveLength(205);
      const firstParams = (getSpy.mock.calls[0]?.[1] as { params: Record<string, unknown> }).params;
      const secondParams = (getSpy.mock.calls[1]?.[1] as { params: Record<string, unknown> }).params;
      expect(String(firstParams.ids).split(',')).toHaveLength(200);
      expect(String(secondParams.ids).split(',')).toHaveLength(5);
      expect(firstParams.hydrate_yaml).toBeUndefined();
    } finally {
      getSpy.mockRestore();
    }
  });
});
