import { afterEach, describe, expect, it, vi } from 'vitest';
import { AxiosError, AxiosHeaders } from 'axios';
import { ApiClientError, apiClient, extractApiErrorMessage } from '@/api/client';
import { batchReviewCases } from '@/api/cases';
import { createSuite, updateSuite } from '@/api/suites';
import { extractHighRiskReviewDetail } from '@/utils/caseRisk';
import {
  applySourceDataToFormState,
  buildPayloadFromForm,
  createEmptyCaseFormState,
  parseYamlToPayload,
} from '@/utils/caseFormCodec';
import type {
  TestCaseBatchReviewRequest,
  TestSuiteCreate,
  TestSuiteRead,
} from '@/api/types';
import {
  buildSuiteSubmitPayload,
  createDefaultSuiteForm,
  hydrateSuiteFormFromRow,
} from '@/views/SuitesView.vue';

describe('Phase 23 high-risk 409 error parsing and suite policy types', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('extracts message from FastAPI object detail and preserves raw data on ApiClientError', () => {
    const rawDetail = {
      code: 'HIGH_RISK_CASES_REQUIRE_ACK',
      message: '检测到 1 条高危破坏性写操作',
      high_risk_cases: [
        {
          id: 9,
          case_code: 'TC_PWD_1',
          name: 'PUT /api/user/password',
          risk_reasons: ['可能修改账号密码或轮转凭据（R1）'],
        },
      ],
    };
    const axiosErr = new AxiosError(
      'Conflict',
      'ERR_BAD_REQUEST',
      { headers: new AxiosHeaders() },
      undefined,
      {
        status: 409,
        statusText: 'Conflict',
        headers: {},
        config: { headers: new AxiosHeaders() },
        data: { detail: rawDetail },
      },
    );

    expect(extractApiErrorMessage(axiosErr)).toBe('检测到 1 条高危破坏性写操作');

    const wrapped = new ApiClientError('检测到 1 条高危破坏性写操作', 409, rawDetail);
    const parsed = extractHighRiskReviewDetail(wrapped);
    expect(parsed).not.toBeNull();
    expect(parsed?.code).toBe('HIGH_RISK_CASES_REQUIRE_ACK');
    expect(parsed?.high_risk_cases).toHaveLength(1);
    expect(parsed?.high_risk_cases[0].id).toBe(9);
  });

  it('returns null for non-409 or unrelated ApiClientError', () => {
    expect(extractHighRiskReviewDetail(new ApiClientError('bad', 400))).toBeNull();
    expect(
      extractHighRiskReviewDetail(new ApiClientError('other', 409, { code: 'OTHER' })),
    ).toBeNull();
    expect(extractHighRiskReviewDetail(new Error('plain'))).toBeNull();
  });

  it('serializes fail_fast and dependents_only suite policies and parses high-risk ack through production helpers', async () => {
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValue({ data: {} } as never);
    const putSpy = vi.spyOn(apiClient, 'put').mockResolvedValue({ data: {} } as never);

    const dependentsOnlyPayload: TestSuiteCreate = {
      name: '仅跳过依赖套件',
      case_ids: [1, 2],
      setup_failure_policy: 'dependents_only',
    };
    await createSuite(7, dependentsOnlyPayload);
    expect(postSpy).toHaveBeenCalledWith('/api/v1/projects/7/suites', dependentsOnlyPayload);

    const failFastPayload: TestSuiteCreate = {
      name: '快速失败套件',
      case_ids: [1],
      setup_failure_policy: 'fail_fast',
    };
    await createSuite(7, failFastPayload);
    expect(postSpy).toHaveBeenCalledWith('/api/v1/projects/7/suites', failFastPayload);

    await updateSuite(9, { setup_failure_policy: 'dependents_only' });
    expect(putSpy).toHaveBeenCalledWith('/api/v1/suites/9', {
      setup_failure_policy: 'dependents_only',
    });
    await updateSuite(9, { setup_failure_policy: 'fail_fast' });
    expect(putSpy).toHaveBeenCalledWith('/api/v1/suites/9', {
      setup_failure_policy: 'fail_fast',
    });

    // 缺省策略由后端默认 fail_fast 承接，前端序列化不得伪造成其他策略值
    const defaultPolicyPayload: TestSuiteCreate = { name: '默认失败策略套件', case_ids: [1] };
    await createSuite(7, defaultPolicyPayload);
    expect(postSpy).toHaveBeenLastCalledWith('/api/v1/projects/7/suites', {
      name: '默认失败策略套件',
      case_ids: [1],
    });

    // 高危写操作确认态经生产 API 助手原样透传给后端
    const ackPayload: TestCaseBatchReviewRequest = {
      case_ids: [9],
      review_status: 'approved',
      acknowledge_high_risk: true,
    };
    await batchReviewCases(7, ackPayload);
    expect(postSpy).toHaveBeenLastCalledWith(
      '/api/v1/projects/7/cases/batch-review',
      ackPayload,
    );

    // 409 高危确认解析：空白文案回落默认提示并过滤非法高危项
    const parsedFallback = extractHighRiskReviewDetail(
      new ApiClientError('conflict', 409, {
        code: 'HIGH_RISK_CASES_REQUIRE_ACK',
        message: '   ',
        high_risk_cases: [
          { id: 0, case_code: 'INVALID' },
          { id: 3, case_code: 'TC_3', name: '删除订单', risk_reasons: ['R1'] },
        ],
      }),
    );
    expect(parsedFallback).not.toBeNull();
    expect(parsedFallback?.message).toBe(
      '所选待审批用例包含高危破坏性写操作，请确认风险后再继续。',
    );
    expect(parsedFallback?.high_risk_cases).toEqual([
      { id: 3, case_code: 'TC_3', name: '删除订单', risk_reasons: ['R1'] },
    ]);
  });

  it('preserves review_status across caseFormCodec form state and YAML payloads', () => {
    const form = createEmptyCaseFormState();
    expect(form.review_status).toBe('approved');
    form.name = '修改密码用例';
    form.review_status = 'draft';
    const payload = buildPayloadFromForm(form);
    expect(payload.review_status).toBe('draft');

    const restored = createEmptyCaseFormState();
    applySourceDataToFormState(restored, payload);
    expect(restored.review_status).toBe('draft');

    const fromYaml = parseYamlToPayload(
      'name: 审核用例\nreview_status: approved\nrequest:\n  method: PUT\n  path: /api/user/password\n',
      { endpoint_id: null, is_ai_generated: false, review_status: 'draft' },
    );
    expect(fromYaml.review_status).toBe('approved');

    const fallbackYaml = parseYamlToPayload(
      'name: 草稿用例\nrequest:\n  method: GET\n  path: /api/ping\n',
      { endpoint_id: null, is_ai_generated: true, review_status: 'draft' },
    );
    expect(fallbackYaml.review_status).toBe('draft');
  });
});

describe('FINAL-P2-130 SuitesView 套件表单默认/回填/提交载荷', () => {
  it('新建默认表单的 setup_failure_policy 严格为 fail_fast 且每次返回独立副本', () => {
    const form = createDefaultSuiteForm();
    expect(form).toEqual({
      name: '',
      case_ids: [],
      setup_suite_id: null,
      persist_cookies: false,
      setup_failure_policy: 'fail_fast',
      parallelism: 1,
    });
    form.case_ids.push(1);
    expect(createDefaultSuiteForm().case_ids).toEqual([]);
  });

  it('编辑回填保留 dependents_only 并在缺省或 undefined 时回退 fail_fast', () => {
    const row: TestSuiteRead = {
      id: 11,
      project_id: 7,
      name: '带前置套件',
      case_ids: [1, 2],
      setup_suite_id: 3,
      persist_cookies: true,
      setup_failure_policy: 'dependents_only',
      parallelism: 4,
      created_at: '2026-01-01T00:00:00Z',
    };
    const hydrated = hydrateSuiteFormFromRow(row);
    expect(hydrated).toEqual({
      name: '带前置套件',
      case_ids: [1, 2],
      setup_suite_id: 3,
      persist_cookies: true,
      setup_failure_policy: 'dependents_only',
      parallelism: 4,
    });
    hydrated.case_ids.push(9);
    expect(row.case_ids).toEqual([1, 2]);

    const rowWithoutPolicy: TestSuiteRead = { ...row };
    delete rowWithoutPolicy.setup_failure_policy;
    expect(hydrateSuiteFormFromRow(rowWithoutPolicy).setup_failure_policy).toBe('fail_fast');
    expect(
      hydrateSuiteFormFromRow({ ...row, setup_failure_policy: undefined }).setup_failure_policy,
    ).toBe('fail_fast');

    const minimal: TestSuiteRead = {
      id: 12,
      project_id: 7,
      name: '最小套件',
      case_ids: [],
      created_at: '2026-01-01T00:00:00Z',
    };
    const hydratedMinimal = hydrateSuiteFormFromRow(minimal);
    expect(hydratedMinimal.setup_suite_id).toBeNull();
    expect(hydratedMinimal.persist_cookies).toBe(false);
    expect(hydratedMinimal.parallelism).toBe(1);
    expect(hydratedMinimal.setup_failure_policy).toBe('fail_fast');
  });

  it('buildSuiteSubmitPayload 对 dependents_only 与 fail_fast 均精确输出到提交载荷', () => {
    const dependentsPayload = buildSuiteSubmitPayload({
      name: '  仅跳过依赖套件  ',
      case_ids: [1, 2],
      setup_suite_id: 5,
      persist_cookies: true,
      setup_failure_policy: 'dependents_only',
      parallelism: 3,
    });
    expect(dependentsPayload).toEqual({
      name: '仅跳过依赖套件',
      case_ids: [1, 2],
      setup_suite_id: 5,
      persist_cookies: true,
      setup_failure_policy: 'dependents_only',
      parallelism: 3,
    });

    const failFastPayload = buildSuiteSubmitPayload({
      ...createDefaultSuiteForm(),
      name: '快速失败套件',
      setup_failure_policy: 'fail_fast',
    });
    expect(failFastPayload).toEqual({
      name: '快速失败套件',
      case_ids: [],
      setup_suite_id: null,
      persist_cookies: false,
      setup_failure_policy: 'fail_fast',
      parallelism: 1,
    });
  });
});
