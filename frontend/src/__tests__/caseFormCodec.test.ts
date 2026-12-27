import { describe, expect, it } from 'vitest';
import * as jsYaml from 'js-yaml';
import type { AssertionType } from '@/api/types';
import {
  ASSERTION_TYPE_GROUPS,
  applyAssertionToForm,
  applyAssertionToYaml,
  applyExtractRuleToForm,
  applyExtractRuleToYaml,
  applySourceDataToFormState,
  buildPayloadFromForm,
  countActiveStrategies,
  createEmptyCaseFormState,
  parseYamlToPayload,
} from '@/utils/caseFormCodec';

const ALL_45_ASSERTION_TYPES: AssertionType[] = [
  'status_code',
  'jsonpath_eq',
  'jsonpath_ne',
  'jsonpath_contains',
  'jsonpath_exists',
  'jsonpath_all_eq',
  'jsonpath_any_eq',
  'jsonpath_in',
  'jsonpath_len_eq',
  'jsonpath_len_gte',
  'jsonpath_len_lte',
  'jsonpath_regex',
  'jsonpath_type',
  'response_time_lt',
  'json_schema',
  'header_eq',
  'header_exists',
  'header_contains',
  'body_contains',
  'body_not_contains',
  'binary_sha256_eq',
  'binary_size_gte',
  'jsonpath_gt',
  'jsonpath_gte',
  'jsonpath_lt',
  'jsonpath_lte',
  'p95_latency_lt',
  'p99_latency_lt',
  'error_rate_lt',
  'rps_gt',
  'success_count_lte',
  'repeat_statuses_eq',
  'repeat_consistent_jsonpath',
  'ttfb_lt',
  'sse_event_count_gte',
  'sse_any_data_contains',
  'sse_concat_contains',
  'sse_last_jsonpath_eq',
  'ws_message_count_gte',
  'ws_any_message_contains',
  'ws_last_jsonpath_eq',
  'ws_close_code_eq',
  'var_eq',
  'var_contains',
  'var_jsonpath_eq',
];

describe('caseFormCodec', () => {
  it('ASSERTION_TYPE_GROUPS 精确包含全部 45 类断言且无重复', () => {
    const flatValues = ASSERTION_TYPE_GROUPS.flatMap((group) =>
      (group.children ?? []).map((item) => String(item.value)),
    );
    expect(ASSERTION_TYPE_GROUPS).toHaveLength(7);
    expect(flatValues).toHaveLength(45);
    expect(new Set(flatValues).size).toBe(45);
    expect(new Set(flatValues)).toEqual(new Set(ALL_45_ASSERTION_TYPES));
  });

  it('createEmptyCaseFormState 保持默认 /health 与 status_code=200 断言', () => {
    const state = createEmptyCaseFormState();
    expect(state.path).toBe('/health');
    expect(state.method).toBe('GET');
    expect(state.assertions).toHaveLength(1);
    expect(state.assertions[0].type).toBe('status_code');
    expect(state.assertions[0].expectedRaw).toBe('200');
  });

  it('表单 → Payload → YAML → 表单往返保真并准确统计高阶策略数', () => {
    const form = createEmptyCaseFormState();
    form.name = '完整往返保真测试';
    form.module = 'orders/checkout';
    form.method = 'POST';
    form.path = '/api/orders';
    form.bodyMode = 'raw';
    form.rawBodyRaw = '{"raw": true}';
    form.extract = [
      {
        var_name: 'req_id',
        source: 'header',
        expression: 'X-Request-Id',
        match_mode: 'first',
      },
      {
        var_name: 'file_hash',
        source: 'binary',
        expression: 'sha256',
        match_mode: 'first',
      },
    ];
    form.advanced.repeat = 2;
    form.advanced.pollUntil = {
      interval_ms: 500,
      timeout_ms: 5000,
      until_assertions: [{ type: 'jsonpath_eq', target: '$.status', expectedRaw: '"done"' }],
    };
    form.advanced.loadProfile = {
      concurrency: 5,
      total_requests: 10,
      timeout_seconds: 10,
    };

    expect(countActiveStrategies(form.advanced)).toBe(3);

    const payload = buildPayloadFromForm(form);
    expect(payload.request.raw_body).toBe('{"raw": true}');
    expect(payload.request.poll_until?.until_assertions[0].expected).toBe('done');
    expect((payload.extract ?? []).map((r) => r.source)).toEqual(['header', 'binary']);

    const yamlText = jsYaml.dump(payload, { noRefs: true, lineWidth: -1, sortKeys: false });
    const roundtripPayload = parseYamlToPayload(yamlText, {
      endpoint_id: null,
      is_ai_generated: false,
    });
    const restored = createEmptyCaseFormState();
    applySourceDataToFormState(restored, roundtripPayload);
    expect(restored.bodyMode).toBe('raw');
    expect(restored.rawBodyRaw).toBe('{"raw": true}');
    expect(restored.extract.map((r) => r.source)).toEqual(['header', 'binary']);
    expect(restored.advanced.loadProfile?.concurrency).toBe(5);
    expect(restored.advanced.pollUntil?.until_assertions[0].expectedRaw).toBe('done');
  });

  it('YAML/表单规则合并纯函数支持去重与断言 upsert', () => {
    const baseYaml = jsYaml.dump({
      name: '点选测试',
      request: { method: 'GET', path: '/api/me' },
      extract: [],
      assertions: [{ type: 'status_code', target: '', expected: 200 }],
    });

    const add1 = applyExtractRuleToYaml(baseYaml, () => ({
      var_name: 'uid',
      source: 'json',
      expression: '$.id',
      jsonpath: '$.id',
      match_mode: 'first',
    }));
    expect(add1.ok).toBe(true);
    expect(add1.level).toBe('success');
    expect(add1.nextExtract).toHaveLength(1);

    const dup = applyExtractRuleToYaml(add1.nextYaml!, () => ({
      var_name: 'uid_dup',
      source: 'json',
      expression: '$.id',
      jsonpath: '$.id',
      match_mode: 'first',
    }));
    expect(dup.ok).toBe(true);
    expect(dup.level).toBe('info');
    expect(dup.nextYaml).toBeUndefined();

    const up1 = applyAssertionToYaml(add1.nextYaml!, {
      type: 'status_code',
      target: '',
      expectedRaw: '201',
    });
    expect(up1.ok).toBe(true);
    expect(up1.notice).toContain('已更新');
    expect(up1.nextAssertions?.[0].expectedRaw).toBe('201');

    const badYaml = applyExtractRuleToYaml('just-a-string', () => ({
      var_name: 'x',
      source: 'json',
      expression: '$.x',
    }));
    expect(badYaml.ok).toBe(false);
    expect(badYaml.level).toBe('error');

    const fAdd = applyExtractRuleToForm([], () => ({
      var_name: 'tok',
      source: 'header',
      expression: 'Authorization',
    }));
    expect(fAdd.nextExtract).toHaveLength(1);

    const fUp = applyAssertionToForm(
      [{ uid: 1, type: 'status_code', target: '', expectedRaw: '200' }],
      { type: 'status_code', target: '', expectedRaw: '204' },
    );
    expect(fUp.nextAssertions?.[0].expectedRaw).toBe('204');
  });

  it('jsonpath_in 支持表单与 YAML 编解码往返', () => {
    const form = createEmptyCaseFormState();
    form.name = '校验布尔候选集';
    form.method = 'GET';
    form.path = '/items';
    form.assertions = [
      { uid: 1, type: 'jsonpath_in', target: '$.active', expectedRaw: '[true, false]' },
    ];
    const payload = buildPayloadFromForm(form);
    expect(payload.assertions?.[0]).toEqual({
      type: 'jsonpath_in',
      target: '$.active',
      expected: [true, false],
    });

    const yamlText = jsYaml.dump({
      name: form.name,
      case_type: form.case_type,
      request: payload.request,
      assertions: payload.assertions,
    });
    const parsed = parseYamlToPayload(yamlText, {
      endpoint_id: null,
      is_ai_generated: false,
    });
    expect(parsed.assertions?.[0]).toEqual({
      type: 'jsonpath_in',
      target: '$.active',
      expected: [true, false],
    });

    const restored = createEmptyCaseFormState();
    applySourceDataToFormState(restored, parsed);
    expect(restored.assertions[0].type).toBe('jsonpath_in');
    expect(restored.assertions[0].expectedRaw).toBe('[true,false]');
  });
});
