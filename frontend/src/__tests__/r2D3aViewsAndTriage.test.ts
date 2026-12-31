import { describe, expect, it, vi } from 'vitest';
import { ref } from 'vue';
import { ApiClientError } from '@/api/client';
import type {
  DraftTriageItem,
  DraftTriageResponse,
  ProjectLLMUsageSummary,
  ProjectMemberRead,
  ProjectRole,
} from '@/api/types';
import { useTablePage } from '@/composables/useTablePage';
import {
  buildRetentionCleanupConfirmContent,
  validateCreateUserForm,
} from '@/views/AdminOpsView.vue';
import { createLatestRequestGuard } from '@/views/CasesView.vue';
import {
  createProjectAccessController,
  isForbiddenAccessError,
  resolveProjectAccessPermissions,
  runWithRefLock,
} from '@/views/ProjectAccessView.vue';
import { collectApprovableSafeCaseIds } from '@/utils/draftTriage';

function makeTriageItem(overrides: Partial<DraftTriageItem> = {}): DraftTriageItem {
  return {
    case_id: 1,
    case_code: 'TC-001',
    name: '查询工单列表',
    module: 'ticket',
    case_type: 'positive',
    review_status: 'draft',
    bucket: 'ready_to_approve',
    risk_level: 'none',
    risk_reasons: [],
    trial_status: 'passed',
    duration_ms: 12,
    http_status: 200,
    error_msg: null,
    failed_assertions: [],
    quality_warnings: [],
    triage_reasons: [],
    ...overrides,
  };
}

function makeTriageResponse(items: DraftTriageItem[]): DraftTriageResponse {
  return {
    project_id: 1,
    env_id: 2,
    env_name: 'Staging',
    total_evaluated: items.length,
    executed_count: items.length,
    skipped_high_risk_count: 0,
    duration_ms: 120,
    summary: { ready_to_approve: items.length, needs_review: 0, high_risk_manual: 0 },
    ready_to_approve_ids: items.map((item) => item.case_id),
    needs_review_ids: [],
    high_risk_manual_ids: [],
    items,
  };
}

function makeMember(userId: number, role: ProjectRole): ProjectMemberRead {
  return {
    id: userId + 100,
    project_id: 3,
    user_id: userId,
    username: `user_${userId}`,
    email: null,
    is_superadmin: false,
    role,
    created_at: '2026-01-01T00:00:00Z',
  };
}

function makeUsage(projectId: number): ProjectLLMUsageSummary {
  return {
    project_id: projectId,
    total_calls: 0,
    success_calls: 0,
    error_calls: 0,
    prompt_tokens: 0,
    completion_tokens: 0,
    total_tokens: 0,
    today_tokens: 0,
    daily_token_quota: 0,
    quota_remaining: null,
    avg_latency_ms: 0,
    by_operation: [],
    recent_logs: [],
  };
}

describe('R2-D3a FINAL-P2-085 草稿分流安全批准纵深校验', () => {
  it('排除未通过试跑或含严重告警的条目并保留全部达标项', () => {
    const items: DraftTriageItem[] = [
      makeTriageItem({ case_id: 11 }),
      makeTriageItem({ case_id: 12, trial_status: 'failed' }),
      makeTriageItem({
        case_id: 13,
        quality_warnings: [
          { rule: 'H4', severity: 'severe', message: '缺少业务错误码断言' },
        ],
      }),
      makeTriageItem({
        case_id: 14,
        quality_warnings: [{ rule: 'H1', severity: 'info', message: '提示级告警' }],
      }),
      makeTriageItem({ case_id: 15, risk_level: 'high' }),
      makeTriageItem({ case_id: 16, review_status: 'approved' }),
      makeTriageItem({ case_id: 17, trial_status: 'skipped' }),
    ];

    expect(collectApprovableSafeCaseIds(makeTriageResponse(items))).toEqual([11, 14]);
    expect(collectApprovableSafeCaseIds(null)).toEqual([]);
  });
});

describe('R2-D3a FINAL-P2-088 新建用户前端校验对齐后端 UserCreate', () => {
  it('拒绝不满足用户名长度与密码复杂度要求的输入', () => {
    expect(validateCreateUserForm('a', 'Abcd1234')).toContain('用户名');
    expect(validateCreateUserForm(' a ', 'Abcd1234')).toContain('用户名');
    expect(validateCreateUserForm('qa', 'Abcd123')).toContain('8 位');
    expect(validateCreateUserForm('qa', 'Abcdefgh')).toContain('字母');
    expect(validateCreateUserForm('qa', '12345678')).toContain('字母');
    // 全角字母不能冒充 ASCII 字母
    expect(validateCreateUserForm('qa', 'ＡＢＣＤ1234')).toContain('字母');
  });

  it('放行合法用户名与密码组合', () => {
    expect(validateCreateUserForm('qa', 'Abcd1234')).toBeNull();
    expect(validateCreateUserForm('  qa  ', 'a1b2c3d4')).toBeNull();
  });
});

describe('R2-D3a FINAL-P2-090 分页越界回退', () => {
  it('total=0 且页码大于 1 时回退第 1 页并触发重拉', () => {
    const { pagination, clampPageIfOutOfRange } = useTablePage(20);
    pagination.page = 3;
    expect(clampPageIfOutOfRange(0, 0)).toBe(true);
    expect(pagination.page).toBe(1);
  });

  it('total=0 且已在第 1 页时返回 false，兼容既有空项目语义', () => {
    const { pagination, clampPageIfOutOfRange } = useTablePage(20);
    expect(pagination.page).toBe(1);
    expect(clampPageIfOutOfRange(0, 0)).toBe(false);
    expect(pagination.page).toBe(1);
  });

  it('total>0 时跳回有效末页', () => {
    const { pagination, clampPageIfOutOfRange } = useTablePage(20);
    pagination.page = 4;
    expect(clampPageIfOutOfRange(41, 0)).toBe(true);
    expect(pagination.page).toBe(3);
  });
});

describe('R2-D3a FINAL-P1-69 项目权限门禁与 Tokens 403 区分', () => {
  it('推导当前项目角色与 canManageAccess', () => {
    expect(
      resolveProjectAccessPermissions({ authEnabled: true, isSuperadmin: true, userId: 9 }, []),
    ).toEqual({ currentProjectRole: 'admin', canManageAccess: true });
    expect(
      resolveProjectAccessPermissions({ authEnabled: false, isSuperadmin: false, userId: null }, []),
    ).toEqual({ currentProjectRole: 'admin', canManageAccess: true });
    expect(
      resolveProjectAccessPermissions(
        { authEnabled: true, isSuperadmin: false, userId: 7 },
        [makeMember(7, 'admin')],
      ),
    ).toEqual({ currentProjectRole: 'admin', canManageAccess: true });
    expect(
      resolveProjectAccessPermissions(
        { authEnabled: true, isSuperadmin: false, userId: 7 },
        [makeMember(7, 'maintainer')],
      ),
    ).toEqual({ currentProjectRole: 'maintainer', canManageAccess: false });
    expect(
      resolveProjectAccessPermissions(
        { authEnabled: true, isSuperadmin: false, userId: 7 },
        [makeMember(7, 'viewer')],
      ),
    ).toEqual({ currentProjectRole: 'viewer', canManageAccess: false });
    expect(
      resolveProjectAccessPermissions(
        { authEnabled: true, isSuperadmin: false, userId: 7 },
        [makeMember(8, 'admin')],
      ),
    ).toEqual({ currentProjectRole: null, canManageAccess: false });
  });

  it('无管理权限时跳过 Token 请求并显式进入 tokensForbidden 提示态', async () => {
    const listTokens = vi.fn(async () => []);
    const updateMemberRole = vi.fn(async () => undefined);
    const removeMember = vi.fn(async () => undefined);
    const member = makeMember(7, 'viewer');
    const controller = createProjectAccessController({
      getPid: () => 3,
      listMembers: async () => [member],
      listAuditLogs: async () => [],
      fetchLlmUsage: async () => makeUsage(3),
      listTokens,
      updateMemberRole,
      removeMember,
      canManageAccess: () => false,
    });

    await controller.loadAll();

    expect(listTokens).not.toHaveBeenCalled();
    expect(controller.tokensForbidden.value).toBe(true);
    expect(controller.tokens.value).toEqual([]);
    await expect(controller.handleChangeMemberRole(member, 'admin')).resolves.toBe(false);
    await expect(controller.handleRemoveMember(member)).resolves.toBe(false);
    expect(updateMemberRole).not.toHaveBeenCalled();
    expect(removeMember).not.toHaveBeenCalled();
  });

  it('后端返回 403 时显式识别为 tokensForbidden 而非静默空列表', async () => {
    const notifyError = vi.fn();
    const controller = createProjectAccessController({
      getPid: () => 3,
      listMembers: async () => [makeMember(7, 'admin')],
      listAuditLogs: async () => [],
      fetchLlmUsage: async () => makeUsage(3),
      listTokens: async () => {
        throw new ApiClientError('Forbidden', 403);
      },
      updateMemberRole: async () => undefined,
      removeMember: async () => undefined,
      notify: { error: notifyError },
    });

    await controller.loadAll();

    expect(controller.tokensForbidden.value).toBe(true);
    expect(controller.tokens.value).toEqual([]);
    expect(notifyError).not.toHaveBeenCalled();
    expect(isForbiddenAccessError(new ApiClientError('Forbidden', 403))).toBe(true);
    expect(isForbiddenAccessError({ status: 403 })).toBe(true);
    expect(isForbiddenAccessError({ response: { status: 403 } })).toBe(true);
    expect(isForbiddenAccessError(new Error('boom'))).toBe(false);
  });
});

describe('R2-D3a FINAL-P1-76 Token 签发提交锁', () => {
  it('并发点击仅执行一次任务，结束后自动释放锁', async () => {
    const lock = ref(false);
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let calls = 0;
    const task = async (): Promise<string> => {
      calls += 1;
      await gate;
      return 'issued';
    };

    const first = runWithRefLock(lock, task);
    expect(lock.value).toBe(true);
    const second = runWithRefLock(lock, task);
    await expect(second).resolves.toBeUndefined();
    expect(calls).toBe(1);

    release();
    await expect(first).resolves.toBe('issued');
    expect(lock.value).toBe(false);
  });

  it('任务抛错时仍释放锁', async () => {
    const lock = ref(false);
    await expect(
      runWithRefLock(lock, async () => {
        throw new Error('network');
      }),
    ).rejects.toThrow('network');
    expect(lock.value).toBe(false);
  });
});

describe('R2-D3a FINAL-P2-087 清理二次确认文案', () => {
  it('普通阈值提示删除 runs 目录、审计日志与 LLM 用量记录', () => {
    const content = buildRetentionCleanupConfirmContent({
      max_days: 30,
      max_runs_per_suite: 200,
    });
    expect(content).toContain('永久删除');
    expect(content).toContain('runs/ 磁盘目录');
    expect(content).toContain('审计日志');
    expect(content).toContain('LLM 用量记录');
    expect(content).not.toContain('max_days=0');
  });

  it('max_days=0 时追加不可恢复高危警告', () => {
    const content = buildRetentionCleanupConfirmContent({
      max_days: 0,
      max_runs_per_suite: 50,
    });
    expect(content).toContain('max_days=0 将对所有终态运行按每套件上限截断清理且不可恢复');
    expect(content).toContain('每套件最多保留 50 条');
  });
});

describe('R2-D3a FINAL-P2-089 请求序号守卫', () => {
  it('仅最新序号且目标仍有效时接受响应，invalidate 作废在途请求', () => {
    const activeTargets = new Set<number>([1, 2]);
    const guard = createLatestRequestGuard<number>((target) => activeTargets.has(target));
    const first = guard.begin(1);
    expect(guard.isCurrent(first, 1)).toBe(true);
    expect(guard.isCurrent(first, 2)).toBe(false);

    const second = guard.begin(2);
    expect(guard.isCurrent(first, 1)).toBe(false);
    expect(guard.isCurrent(second, 2)).toBe(true);

    activeTargets.delete(2);
    expect(guard.isCurrent(second, 2)).toBe(false);

    const third = guard.begin(1);
    expect(guard.isCurrent(third, 1)).toBe(true);
    guard.invalidate();
    expect(guard.isCurrent(third, 1)).toBe(false);
  });

  it('未提供有效性回调时仍按序号与目标隔离旧响应', () => {
    const guard = createLatestRequestGuard<string>();
    const token = guard.begin('case-42');
    expect(guard.isCurrent(token, 'case-42')).toBe(true);
    expect(guard.isCurrent(token, 'case-43')).toBe(false);

    const next = guard.begin('case-43');
    expect(guard.isCurrent(token, 'case-42')).toBe(false);
    expect(guard.isCurrent(next, 'case-43')).toBe(true);
  });
});
