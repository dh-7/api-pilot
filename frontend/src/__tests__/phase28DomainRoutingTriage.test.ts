import { afterEach, describe, expect, it, vi } from 'vitest';
import { createPinia, setActivePinia } from 'pinia';
import { apiClient } from '@/api/client';
import { triageDraftCases } from '@/api/cases';
import { getEndpointDomainContext, updateEndpointDomainContext } from '@/api/endpoints';
import { getLlmTaskRoutes, updateLlmTaskRoutes } from '@/api/llmConfigs';
import { getProjectDomainContext, updateProjectDomainContext } from '@/api/projects';
import { createRepairProposalAsync } from '@/api/repairs';
import type {
  AiGenerationJobRead,
  DomainContextSpec,
  DraftTriageResponse,
} from '@/api/types';
import { useAiJobsStore } from '@/stores/aiJobs';
import {
  DOMAIN_CONTEXT_CODE_SUMMARY_MAX_CHARS,
  DOMAIN_CONTEXT_MAX_TOTAL_CHARS,
  estimateDomainContextChars,
  formatTaskRouteSourceLabel,
  hasDomainContextContent,
  normalizeDomainContext,
  summarizeDomainContextCounts,
  validateDomainContextSpec,
} from '@/utils/domainContext';
import {
  collectApprovableSafeCaseIds,
  filterTriageItems,
  getTrialStatusLabel,
  getTriageBucketLabel,
} from '@/utils/draftTriage';

function makeRepairJob(overrides: Partial<AiGenerationJobRead> = {}): AiGenerationJobRead {
  return {
    id: 88,
    project_id: 12,
    job_type: 'repair_proposal',
    title: '自愈提案 · 工单状态转换',
    status: 'running',
    current_stage: 'repairing',
    stage_message: '正在调用大模型生成受控修复补丁...',
    progress_completed: 0,
    progress_total: 1,
    request_payload: { case_result_id: 501, run_id: 33 },
    result_summary: {},
    created_at: '2026-12-27T10:00:00Z',
    updated_at: '2026-12-27T10:00:00Z',
    ...overrides,
  };
}

describe('Phase 28 domain context helpers', () => {
  it('normalizes, deduplicates, counts, and validates domain context spec', () => {
    const raw: DomainContextSpec = {
      business_rules: ['  closed 为终态不可回退  ', 'closed 为终态不可回退', '   '],
      state_machines: [
        {
          entity: ' Ticket ',
          states: ['open', 'closed', 'open'],
          transitions: ['open -> closed'],
          forbidden_transitions: ['closed -> open (409)', ''],
          notes: '  终态护栏  ',
        },
      ],
      error_codes: [
        { code: ' ERR_CLOSED ', http_status: 409, meaning: ' 工单已关闭 ', when: '终态修改' },
      ],
      role_matrix: ['admin: 全部权限', 'admin: 全部权限'],
      code_summary: '  if ticket.status == "closed": raise 409  ',
    };

    const normalized = normalizeDomainContext(raw);
    expect(normalized.business_rules).toEqual(['closed 为终态不可回退']);
    expect(normalized.state_machines).toHaveLength(1);
    expect(normalized.state_machines[0].entity).toBe('Ticket');
    expect(normalized.state_machines[0].states).toEqual(['open', 'closed']);
    expect(normalized.state_machines[0].forbidden_transitions).toEqual(['closed -> open (409)']);
    expect(normalized.error_codes[0].code).toBe('ERR_CLOSED');
    expect(normalized.role_matrix).toEqual(['admin: 全部权限']);
    expect(normalized.code_summary).toBe('if ticket.status == "closed": raise 409');
    expect(hasDomainContextContent(normalized)).toBe(true);
    expect(summarizeDomainContextCounts(normalized).totalItems).toBe(5);
    expect(estimateDomainContextChars(normalized)).toBeGreaterThan(80);
    expect(validateDomainContextSpec(normalized)).toBeNull();
  });

  it('rejects invalid state machines, error codes, and oversized payloads', () => {
    expect(
      validateDomainContextSpec({
        business_rules: [],
        state_machines: [
          {
            entity: '   ',
            states: ['open'],
            transitions: [],
            forbidden_transitions: [],
            notes: null,
          },
        ],
        error_codes: [],
        role_matrix: [],
        code_summary: null,
      }),
    ).toContain('实体名称不能为空');

    expect(
      validateDomainContextSpec({
        business_rules: [],
        state_machines: [],
        error_codes: [{ code: 'E1', http_status: 999, meaning: 'bad', when: null }],
        role_matrix: [],
        code_summary: null,
      }),
    ).toContain('100~599');

    expect(
      validateDomainContextSpec({
        business_rules: [],
        state_machines: [],
        error_codes: [],
        role_matrix: [],
        code_summary: 'x'.repeat(DOMAIN_CONTEXT_CODE_SUMMARY_MAX_CHARS + 1),
      }),
    ).toContain(String(DOMAIN_CONTEXT_CODE_SUMMARY_MAX_CHARS));

    const hugeRules = Array.from(
      { length: 40 },
      (_, idx) => `rule-${idx}-${'a'.repeat(420)}`,
    );
    expect(
      validateDomainContextSpec({
        business_rules: hugeRules,
        state_machines: [],
        error_codes: [],
        role_matrix: [],
        code_summary: null,
      }),
    ).toContain(String(DOMAIN_CONTEXT_MAX_TOTAL_CHARS));
  });

  it('formats task route fallback source labels in Chinese', () => {
    expect(formatTaskRouteSourceLabel('task_route')).toBe('任务专属绑定');
    expect(formatTaskRouteSourceLabel('db_default')).toBe('回退全局默认');
    expect(formatTaskRouteSourceLabel('env_fallback')).toBe('回退环境变量');
  });
});

describe('Phase 28 safe draft triage helpers', () => {
  const sampleResponse: DraftTriageResponse = {
    project_id: 1,
    env_id: 2,
    env_name: 'Staging',
    total_evaluated: 4,
    executed_count: 3,
    skipped_high_risk_count: 1,
    duration_ms: 420,
    summary: { ready_to_approve: 2, needs_review: 1, high_risk_manual: 1 },
    ready_to_approve_ids: [101, 102],
    needs_review_ids: [103],
    high_risk_manual_ids: [104],
    items: [
      {
        case_id: 101,
        case_code: 'TC-001',
        name: '查询工单列表',
        module: 'ticket',
        case_type: 'positive',
        review_status: 'draft',
        bucket: 'ready_to_approve',
        risk_level: 'none',
        risk_reasons: [],
        trial_status: 'passed',
        duration_ms: 35,
        http_status: 200,
        error_msg: null,
        failed_assertions: [],
        quality_warnings: [],
        triage_reasons: ['低风险且试跑通过'],
      },
      {
        case_id: 102,
        case_code: 'TC-002',
        name: '已通过的历史用例',
        module: 'ticket',
        case_type: 'positive',
        review_status: 'approved',
        bucket: 'ready_to_approve',
        risk_level: 'none',
        risk_reasons: [],
        trial_status: 'passed',
        duration_ms: 28,
        http_status: 200,
        error_msg: null,
        failed_assertions: [],
        quality_warnings: [],
        triage_reasons: ['低风险且试跑通过'],
      },
      {
        case_id: 103,
        case_code: 'TC-003',
        name: '非法状态转换断言失败',
        module: 'ticket',
        case_type: 'negative',
        review_status: 'draft',
        bucket: 'needs_review',
        risk_level: 'none',
        risk_reasons: [],
        trial_status: 'failed',
        duration_ms: 52,
        http_status: 200,
        error_msg: 'Expected 409, got 200',
        failed_assertions: [{ type: 'status_code', expected: 409, actual: 200 }],
        quality_warnings: [{ rule: 'H4', severity: 'severe', message: '缺少业务错误码断言' }],
        triage_reasons: ['试跑失败', '存在严重卫生告警'],
      },
      {
        case_id: 104,
        case_code: 'TC-004',
        name: '删除种子管理员账号',
        module: 'admin',
        case_type: 'security',
        review_status: 'draft',
        bucket: 'high_risk_manual',
        risk_level: 'high',
        risk_reasons: ['R1: DELETE /users/1 命中种子数据删除高危规则'],
        trial_status: 'skipped',
        duration_ms: 0,
        http_status: null,
        error_msg: null,
        failed_assertions: [],
        quality_warnings: [],
        triage_reasons: ['高危写操作自动跳过试跑'],
      },
    ],
  };

  it('filters three buckets accurately and excludes high-risk or approved cases from safe approve list', () => {
    expect(filterTriageItems(sampleResponse.items, 'all')).toHaveLength(4);
    expect(filterTriageItems(sampleResponse.items, 'ready_to_approve').map((i) => i.case_id)).toEqual([
      101, 102,
    ]);
    expect(filterTriageItems(sampleResponse.items, 'needs_review').map((i) => i.case_id)).toEqual([
      103,
    ]);
    expect(filterTriageItems(sampleResponse.items, 'high_risk_manual').map((i) => i.case_id)).toEqual([
      104,
    ]);

    expect(collectApprovableSafeCaseIds(sampleResponse)).toEqual([101]);
    expect(getTriageBucketLabel('ready_to_approve')).toBe('安全可批准');
    expect(getTriageBucketLabel('needs_review')).toBe('需重点核查');
    expect(getTriageBucketLabel('high_risk_manual')).toBe('高危人工确认');
    expect(getTrialStatusLabel('skipped')).toBe('已跳过');
  });
});

describe('Phase 28 async repair store & API clients', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('tracks async repair_proposal lifecycle and updates lastRepairCompletedStamp', async () => {
    vi.useFakeTimers();
    setActivePinia(createPinia());
    const store = useAiJobsStore();

    const postSpy = vi
      .spyOn(apiClient, 'post')
      .mockResolvedValueOnce({ data: makeRepairJob({ status: 'pending', current_stage: 'queued' }) });
    vi.spyOn(apiClient, 'get')
      .mockResolvedValueOnce({
        data: [makeRepairJob({ status: 'running', current_stage: 'repairing' })],
      })
      .mockResolvedValue({
        data: [
          makeRepairJob({
            status: 'completed',
            current_stage: 'done',
            result_summary: {
              proposal_id: 77,
              case_result_id: 501,
              case_id: 19,
              target_scope: 'assertions_only',
              summary: '修正 409 错误码断言',
            },
          }),
        ],
      });

    await store.submitRepairProposalJob(501, { llm_config_id: 3 }, { openDrawer: false });
    expect(postSpy).toHaveBeenCalledWith('/api/v1/case-results/501/repair-proposals/async', {
      llm_config_id: 3,
    });
    expect(store.drawerOpen).toBe(false);
    expect(store.activeCount).toBe(1);

    await vi.advanceTimersByTimeAsync(1600);
    expect(store.activeCount).toBe(1);
    await vi.advanceTimersByTimeAsync(1600);
    expect(store.activeCount).toBe(0);
    expect(store.lastRepairCompletedStamp).toBeGreaterThan(0);
    expect(store.lastCompletedRepairJob?.result_summary?.proposal_id).toBe(77);
  });

  it('calls exact REST endpoints for domain context, task routes, async repair, and draft triage', async () => {
    const getSpy = vi.spyOn(apiClient, 'get').mockResolvedValue({ data: {} });
    const putSpy = vi.spyOn(apiClient, 'put').mockResolvedValue({ data: {} });
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValue({ data: {} });

    const ctx: DomainContextSpec = {
      business_rules: ['r1'],
      state_machines: [],
      error_codes: [],
      role_matrix: [],
      code_summary: null,
    };

    await getProjectDomainContext(7);
    await updateProjectDomainContext(7, ctx);
    await getEndpointDomainContext(11);
    await updateEndpointDomainContext(11, ctx);
    await getLlmTaskRoutes();
    await updateLlmTaskRoutes({
      routes: [{ task_type: 'repair', llm_config_id: 2, max_tokens: 2048 }],
    });
    await createRepairProposalAsync(99, { llm_config_id: 2 });
    await triageDraftCases(7, { env_id: 3, case_ids: [1, 2] });

    expect(getSpy).toHaveBeenCalledWith('/api/v1/projects/7/domain-context');
    expect(putSpy).toHaveBeenCalledWith('/api/v1/projects/7/domain-context', ctx);
    expect(getSpy).toHaveBeenCalledWith('/api/v1/endpoints/11/domain-context');
    expect(putSpy).toHaveBeenCalledWith('/api/v1/endpoints/11/domain-context', ctx);
    expect(getSpy).toHaveBeenCalledWith('/api/v1/llm-configs/task-routes');
    expect(putSpy).toHaveBeenCalledWith('/api/v1/llm-configs/task-routes', {
      routes: [{ task_type: 'repair', llm_config_id: 2, max_tokens: 2048 }],
    });
    expect(postSpy).toHaveBeenCalledWith('/api/v1/case-results/99/repair-proposals/async', {
      llm_config_id: 2,
    });
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/projects/7/cases/triage-trial',
      { env_id: 3, case_ids: [1, 2] },
      { timeout: 130000 },
    );
  });
});
