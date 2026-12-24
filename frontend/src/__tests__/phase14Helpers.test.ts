import { describe, expect, it } from 'vitest';
import type { AssertionType } from '@/api/types';
import {
  applyPreservedRequestExtras,
  extractPreservedCaseExtras,
  formatExpectedForInput,
  parseExpectedValue,
  sanitizeExtractRules,
} from '@/utils/caseFormHelpers';
import { formatAssertionTypeLabel } from '@/utils/format';
import { analyzeSuiteDependencies, extractReferencedVars } from '@/utils/templateVars';

const ALL_33_ASSERTION_TYPES: AssertionType[] = [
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
];

describe('Phase 14 caseFormHelpers & formatters', () => {
  it('preserves string literals for SHA-256, regex, body_contains and jsonpath_type', () => {
    expect(parseExpectedValue('1234567890', 'binary_sha256_eq')).toBe('1234567890');
    expect(parseExpectedValue('007', 'jsonpath_regex')).toBe('007');
    expect(parseExpectedValue('200', 'body_contains')).toBe('200');
    expect(parseExpectedValue('500', 'body_not_contains')).toBe('500');
    expect(parseExpectedValue('["Traceback","Exception"]', 'body_not_contains')).toEqual([
      'Traceback',
      'Exception',
    ]);
    expect(parseExpectedValue('string', 'jsonpath_type')).toBe('string');
    expect(parseExpectedValue('3', 'jsonpath_len_gte')).toBe(3);
    expect(parseExpectedValue('1024', 'binary_size_gte')).toBe(1024);
    expect(formatExpectedForInput(1024)).toBe('1024');
  });

  it('retains non-JSON extract rules (header/cookie/regex/text/binary) without stripping', () => {
    const cleaned = sanitizeExtractRules([
      {
        var_name: 'session_cookie',
        source: 'cookie',
        expression: 'SID',
        match_mode: 'first',
      },
      {
        var_name: 'file_hash',
        source: 'binary',
        expression: 'sha256',
        match_mode: 'first',
      },
      {
        var_name: 'raw_text',
        source: 'text',
        expression: '',
        match_mode: 'first',
      },
      {
        var_name: 'item_count',
        source: 'json',
        jsonpath: '$.items[*].id',
        match_mode: 'count',
        required: true,
      },
    ]);

    expect(cleaned).toHaveLength(4);
    expect(cleaned[0]).toMatchObject({ var_name: 'session_cookie', source: 'cookie', expression: 'SID' });
    expect(cleaned[1]).toMatchObject({ var_name: 'file_hash', source: 'binary', expression: 'sha256' });
    expect(cleaned[2]).toMatchObject({ var_name: 'raw_text', source: 'text' });

    const binaryDefault = sanitizeExtractRules([
      { var_name: 'auto_hash', source: 'binary', expression: '', match_mode: 'first' },
    ]);
    expect(binaryDefault).toHaveLength(1);
    expect(binaryDefault[0]).toMatchObject({ var_name: 'auto_hash', source: 'binary', expression: 'sha256' });
    expect(cleaned[3]).toMatchObject({
      var_name: 'item_count',
      source: 'json',
      jsonpath: '$.items[*].id',
      match_mode: 'count',
      required: true,
    });
  });

  it('formats Chinese labels for all 33 assertion types', () => {
    for (const assertionType of ALL_33_ASSERTION_TYPES) {
      const label = formatAssertionTypeLabel(assertionType);
      expect(label).not.toBe(assertionType);
      expect(label).toContain(assertionType);
    }
  });

  it('ignores all $-prefixed built-in functions and recognizes for_each local loop vars', () => {
    const vars = extractReferencedVars({
      request: {
        method: 'POST',
        path: '@orders/orders/{{oid}}',
        headers: { 'X-Sign': '{{$hmac_sha512(secret_k, payload)}}' },
        query: { sum: '{{$calc(1 + 2 * 3)}}' },
        json_body: { i: '{{idx}}' },
      },
      assertions: [],
      skip_if: { left: 'skip_flag', operator: 'eq', right: true },
      for_each: { items_var: 'order_ids', item_alias: 'oid', index_alias: 'idx' },
    });

    expect(vars).toContain('oid');
    expect(vars).toContain('idx');
    expect(vars).toContain('skip_flag');
    expect(vars).toContain('order_ids');
    expect(vars.some((v) => v.startsWith('$'))).toBe(false);

    const deps = analyzeSuiteDependencies(
      [
        {
          request: {
            method: 'GET',
            path: '/orders/{{oid}}',
            headers: {},
            query: { row: '{{idx}}' },
            json_body: null,
          },
          extract: [],
          assertions: [],
          parameters: [],
          skip_if: { left: 'skip_flag', operator: 'eq', right: true },
          for_each: { items_var: 'order_ids', item_alias: 'oid', index_alias: 'idx' },
        },
      ],
      ['order_ids', 'skip_flag'],
    );
    expect(deps[0]?.missingVars).toEqual([]);
  });

  it('losslessly preserves advanced request extras, depends_on and coverage_points', () => {
    const extras = extractPreservedCaseExtras({
      depends_on: ['TC_LOGIN'],
      coverage_points: ['positive:valid'],
      request: {
        cookies: { sid: 's1' },
        repeat_rerender: true,
        delay_before_ms: 250,
        retry: { max_retries: 2, retry_on_status_codes: [503] },
        poll_until: {
          interval_ms: 500,
          timeout_ms: 5000,
          until_assertions: [{ type: 'status_code', target: '', expected: 200 }],
        },
      },
    });
    const reqExtras = applyPreservedRequestExtras(extras);
    expect(extras.dependsOn).toEqual(['TC_LOGIN']);
    expect(extras.coveragePoints).toEqual(['positive:valid']);
    expect(reqExtras.cookies).toEqual({ sid: 's1' });
    expect(reqExtras.repeat_rerender).toBe(true);
    expect(reqExtras.delay_before_ms).toBe(250);
    expect(reqExtras.retry?.retry_on_status_codes).toEqual([503]);
    expect(reqExtras.poll_until?.timeout_ms).toBe(5000);
  });

  it('parses and formats jsonpath_in candidate list expected values', () => {
    expect(ALL_33_ASSERTION_TYPES).toHaveLength(33);
    expect(formatAssertionTypeLabel('jsonpath_in')).toContain('jsonpath_in');
    expect(parseExpectedValue('[true, false]', 'jsonpath_in')).toEqual([true, false]);
    expect(formatExpectedForInput([true, false], 'jsonpath_in')).toBe('[true,false]');
    expect(parseExpectedValue('["open", "closed"]', 'jsonpath_in')).toEqual(['open', 'closed']);
  });
});
