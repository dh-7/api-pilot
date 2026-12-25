import { describe, expect, it } from 'vitest';
import { AxiosError, AxiosHeaders } from 'axios';
import { ApiClientError, extractApiErrorMessage } from '@/api/client';
import { extractHighRiskReviewDetail } from '@/utils/caseRisk';
import {
  applySourceDataToFormState,
  buildPayloadFromForm,
  createEmptyCaseFormState,
  parseYamlToPayload,
} from '@/utils/caseFormCodec';
import type { SetupFailurePolicy } from '@/api/types';

describe('Phase 23 high-risk 409 error parsing and suite policy types', () => {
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

  it('supports fail_fast and dependents_only setup failure policies', () => {
    const policies: SetupFailurePolicy[] = ['fail_fast', 'dependents_only'];
    expect(policies).toContain('dependents_only');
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
