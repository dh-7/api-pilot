import { describe, expect, it } from 'vitest';
import axios from 'axios';
import { ApiClientError, extractApiErrorMessage } from '@/api/client';
import { formatDiagnosisCategoryLabel, parseDiagnosisText } from '@/composables/useDiagnosisParser';
import {
  formatCaseTypeLabel,
  formatCoverageCategoryLabel,
  formatEndpointSummary,
  formatJsonPretty,
  formatModuleLabel,
  formatReviewStatusLabel,
  formatRunStatusLabel,
  formatTagLabel,
  getCaseTypeTagType,
  getHttpMethodTagType,
  getPriorityTagType,
  getReviewStatusTagType,
  getRunStatusTagType,
} from '@/utils/format';
import { analyzeSuiteDependencies, extractReferencedVars } from '@/utils/templateVars';

describe('templateVars utilities', () => {
  it('extracts non-random placeholders from nested request and assertions', () => {
    const vars = extractReferencedVars({
      request: {
        method: 'POST',
        path: '/orders/{{order_id}}',
        headers: { Authorization: 'Bearer {{auth_token}}' },
        query: { email: '{{$random_email}}' },
        json_body: { product_id: '{{product_id}}', note: '{{$random_str}}' },
      },
      assertions: [
        { type: 'jsonpath_eq', target: '$.data.owner', expected: '{{user_id}}' },
      ],
    });

    expect(vars).toEqual(['order_id', 'auth_token', 'product_id', 'user_id']);
  });

  it('computes missingVars across ordered suite steps, globalVars, and inline DDT parameters', () => {
    const deps = analyzeSuiteDependencies(
      [
        {
          request: {
            method: 'POST',
            path: '/auth/login',
            headers: {},
            query: {},
            json_body: { username: '{{username}}' },
          },
          extract: [{ var_name: 'auth_token', jsonpath: '$.token' }],
          assertions: [{ type: 'status_code', target: '', expected: 200 }],
          parameters: [],
        },
        {
          request: {
            method: 'POST',
            path: '/orders',
            headers: { Authorization: 'Bearer {{auth_token}}' },
            query: {},
            json_body: { product_id: '{{pid}}', missing: '{{unknown_var}}' },
          },
          extract: [],
          assertions: [],
          parameters: [{ pid: 1 }],
        },
      ],
      ['username'],
    );

    expect(deps[0]).toEqual({
      producedVars: ['auth_token'],
      requiredVars: ['username'],
      missingVars: [],
    });
    expect(deps[1]).toEqual({
      producedVars: [],
      requiredVars: ['auth_token', 'pid', 'unknown_var'],
      missingVars: ['unknown_var'],
    });
  });
});

describe('useDiagnosisParser', () => {
  it('parses fenced structured JSON diagnosis payload', () => {
    const raw = [
      '```json',
      JSON.stringify({
        root_cause: '订单接口未校验 quantity <= 0',
        evidence: { status_code: 200, expected: 422 },
        suggestion: '在 Pydantic Schema 中增加 Field(gt=0)',
      }),
      '```',
    ].join('\n');

    const parsed = parseDiagnosisText(raw);
    expect(parsed).not.toBeNull();
    expect(parsed?.isStructured).toBe(true);
    expect(parsed?.rootCause).toContain('quantity <= 0');
    expect(parsed?.evidence).toContain('"status_code": 200');
    expect(parsed?.suggestion).toContain('Field(gt=0)');
  });

  it('falls back cleanly to rawText for plain text diagnosis', () => {
    const parsed = parseDiagnosisText('上游服务返回 500 内部错误');
    expect(parsed).toEqual({
      isStructured: false,
      category: null,
      confidence: null,
      isRepairable: false,
      rootCause: '',
      evidence: '',
      suggestion: '',
      rawText: '上游服务返回 500 内部错误',
    });
  });

  it('parses 7-category diagnosis and blocks auto-repair on real_bug', () => {
    const bugParsed = parseDiagnosisText(
      JSON.stringify({
        category: 'real_bug',
        confidence: 0.96,
        is_repairable_by_case_update: true,
        root_cause: 'IDOR 越权缺陷',
        evidence: 'HTTP 200',
        suggestion: '服务端校验归属用户',
      }),
    );
    expect(bugParsed?.category).toBe('real_bug');
    expect(bugParsed?.confidence).toBe(0.96);
    expect(bugParsed?.isRepairable).toBe(false);

    const driftParsed = parseDiagnosisText(
      JSON.stringify({
        category: 'contract_change',
        confidence: 0.88,
        is_repairable_by_case_update: true,
        root_cause: '新增必填字段 tenant_id',
        evidence: 'HTTP 422',
        suggestion: '同步最新契约字段',
      }),
    );
    expect(driftParsed?.category).toBe('contract_change');
    expect(driftParsed?.isRepairable).toBe(true);
  });

  it('formats primitive array evidence as bullet lines and uses pure Chinese category labels', () => {
    const parsed = parseDiagnosisText(
      JSON.stringify({
        category: 'real_bug',
        confidence: 0.85,
        is_repairable_by_case_update: false,
        root_cause: '登录接口密码错误时返回 HTTP 200',
        evidence: ['预期状态码 400，实际返回 200', '响应体 status 为 fail'],
        suggestion: '在密码校验失败分支返回 HTTP 400。',
      }),
    );

    expect(parsed?.evidence).toBe('• 预期状态码 400，实际返回 200\n• 响应体 status 为 fail');
    expect(formatDiagnosisCategoryLabel('real_bug')).toBe('真实服务端缺陷');
  });

  it('returns null for empty diagnosis', () => {
    expect(parseDiagnosisText('   ')).toBeNull();
    expect(parseDiagnosisText(null)).toBeNull();
  });
});

describe('API error extraction and format helpers', () => {
  it('extracts string and validation array detail from FastAPI errors', () => {
    expect(extractApiErrorMessage(new ApiClientError('项目不存在', 404))).toBe('项目不存在');

    const axiosValidationErr = new axios.AxiosError('Bad Request', 'ERR_BAD_REQUEST', undefined, undefined, {
      status: 422,
      statusText: 'Unprocessable Entity',
      headers: {},
      config: {} as never,
      data: {
        detail: [
          { loc: ['body', 'name'], msg: 'Field required' },
          { loc: ['body', 'base_url'], msg: 'Invalid URL' },
        ],
      },
    });
    expect(extractApiErrorMessage(axiosValidationErr)).toBe(
      'body.name: Field required; body.base_url: Invalid URL',
    );
  });

  it('maps HTTP methods, priorities, and statuses to Naive UI tag types', () => {
    expect(getHttpMethodTagType('get')).toBe('info');
    expect(getHttpMethodTagType('POST')).toBe('success');
    expect(getHttpMethodTagType('DELETE')).toBe('error');
    expect(getPriorityTagType('P0')).toBe('error');
    expect(getRunStatusTagType('passed')).toBe('success');
    expect(getRunStatusTagType('failed')).toBe('error');
    expect(formatJsonPretty({ ok: true })).toBe('{\n  "ok": true\n}');
    expect(formatCaseTypeLabel('positive')).toBe('正向');
    expect(formatCaseTypeLabel('boundary')).toBe('边界');
    expect(formatCaseTypeLabel('negative')).toBe('异常');
    expect(formatCaseTypeLabel('security')).toBe('安全');
    expect(formatCaseTypeLabel('performance')).toBe('性能');
    expect(formatCaseTypeLabel('idempotency')).toBe('幂等');
    expect(getCaseTypeTagType('security')).toBe('info');
    expect(getCaseTypeTagType('performance')).toBe('warning');
    expect(getCaseTypeTagType('idempotency')).toBe('default');
    expect(formatCoverageCategoryLabel('idempotency')).toBe('幂等与并发');
    expect(formatCoverageCategoryLabel('business')).toBe('业务规则');
    expect(formatModuleLabel('default')).toBe('默认模块');
    expect(formatModuleLabel('auth')).toBe('认证鉴权');
    expect(formatTagLabel('orders')).toBe('订单管理');
    expect(formatEndpointSummary('Create a new order')).toBe('创建新订单');
    expect(formatRunStatusLabel('completed')).toBe('已完成');
    expect(formatRunStatusLabel('cancelled')).toBe('已取消');
    expect(getRunStatusTagType('cancelled')).toBe('default');
    expect(formatRunStatusLabel('timed_out')).toBe('已超时');
    expect(formatRunStatusLabel('interrupted')).toBe('已中断');
    expect(getRunStatusTagType('timed_out')).toBe('error');
    expect(getRunStatusTagType('interrupted')).toBe('warning');
    expect(formatReviewStatusLabel('draft')).toBe('待审核草稿');
    expect(formatReviewStatusLabel('approved')).toBe('已通过');
    expect(formatReviewStatusLabel('rejected')).toBe('已驳回');
    expect(getReviewStatusTagType('draft')).toBe('warning');
    expect(getReviewStatusTagType('approved')).toBe('success');
    expect(getReviewStatusTagType('rejected')).toBe('error');
  });
});
