import { describe, expect, it } from 'vitest';
import type {
  ApiTokenRead,
  AuditLogRead,
  EnvironmentRead,
  MigrationStatusResponse,
  ProjectDomainContextRead,
  ProjectFlakyReport,
  ProjectLLMUsageSummary,
  ProjectMemberRead,
  ProjectRead,
  ProjectTrendsReport,
  ScheduleRead,
  TestRunRead,
  TestSuiteRead,
  UserRead,
} from '@/api/types';
import { createQuickDebugSendGuard } from '@/views/QuickDebugView.vue';
import { createProjectAccessController } from '@/views/ProjectAccessView.vue';
import { createProjectOverviewGuard } from '@/views/ProjectOverviewView.vue';
import { createQualityOpsGuard } from '@/views/QualityOpsView.vue';
import { loadAdminOpsSections } from '@/views/AdminOpsView.vue';
import adminOpsSource from '@/views/AdminOpsView.vue?raw';

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (reason?: unknown) => void;
}

function deferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function deferredQueue<T>() {
  const items: Array<Deferred<T>> = [];
  return {
    enqueue(): Deferred<T> {
      const item = deferred<T>();
      items.push(item);
      return item;
    },
    next(): Promise<T> {
      const item = items.shift();
      if (!item) {
        throw new Error('unexpected API call');
      }
      return item.promise;
    },
  };
}

function makeMember(projectId: number, userId: number): ProjectMemberRead {
  return {
    id: projectId * 100 + userId,
    project_id: projectId,
    user_id: userId,
    username: `user_${projectId}_${userId}`,
    email: null,
    is_superadmin: false,
    role: 'viewer',
    created_at: '2026-01-01T00:00:00Z',
  };
}

function makeAudit(id: number, projectId: number | null): AuditLogRead {
  return {
    id,
    project_id: projectId,
    actor_user_id: 1,
    actor_username: 'admin',
    action: 'case.update',
    resource_type: 'case',
    resource_id: null,
    detail: {},
    ip_address: null,
    request_id: null,
    created_at: '2026-01-01T00:00:00Z',
  };
}

function makeToken(projectId: number, id: number): ApiTokenRead {
  return {
    id,
    project_id: projectId,
    user_id: 1,
    name: `tok_${id}`,
    token_prefix: 'apx',
    role: 'viewer',
    expires_at: null,
    last_used_at: null,
    created_at: '2026-01-01T00:00:00Z',
  };
}

function makeUsage(projectId: number | null): ProjectLLMUsageSummary {
  return {
    project_id: projectId,
    total_calls: 2,
    success_calls: 2,
    error_calls: 0,
    prompt_tokens: 10,
    completion_tokens: 5,
    total_tokens: 15,
    today_tokens: 3,
    daily_token_quota: 0,
    quota_remaining: null,
    avg_latency_ms: 12,
    by_operation: [],
    recent_logs: [],
  };
}

function makeProject(pid: number, rules: string[] = []): ProjectRead {
  return {
    id: pid,
    name: `项目 ${pid}`,
    description: null,
    domain_context: {
      business_rules: rules,
      state_machines: [],
      error_codes: [],
      role_matrix: [],
      code_summary: null,
    },
    created_at: '2026-01-01T00:00:00Z',
  };
}

function makeDomainRead(pid: number, rules: string[]): ProjectDomainContextRead {
  return {
    project_id: pid,
    domain_context: {
      business_rules: rules,
      state_machines: [],
      error_codes: [],
      role_matrix: [],
      code_summary: null,
    },
    stats: {
      business_rules_count: rules.length,
      state_machines_count: 0,
      error_codes_count: 0,
      role_matrix_count: 0,
      has_code_summary: false,
      total_chars: 0,
      max_total_chars: 16000,
    },
  };
}

function makeRun(id: number): TestRunRead {
  return {
    id,
    suite_id: 1,
    env_id: 1,
    status: 'completed',
    total: 1,
    passed: 1,
    failed: 0,
    skipped: 0,
    duration_ms: 10,
    started_at: '2026-01-01T00:00:00Z',
    finished_at: '2026-01-01T00:00:00Z',
  };
}

function makeSchedule(projectId: number, id: number): ScheduleRead {
  return {
    id,
    project_id: projectId,
    suite_id: 1,
    env_id: 1,
    name: `任务 ${id}`,
    cron_expr: '0 2 * * *',
    timezone: 'UTC',
    enabled: true,
    notify_webhook_url: null,
    last_run_id: null,
    last_triggered_at: null,
    next_run_at: null,
    created_at: '2026-01-01T00:00:00Z',
  };
}

function makeSuite(projectId: number, id: number): TestSuiteRead {
  return {
    id,
    project_id: projectId,
    name: `测试集 ${id}`,
    case_ids: [],
    created_at: '2026-01-01T00:00:00Z',
  };
}

function makeEnvironment(projectId: number, id: number): EnvironmentRead {
  return {
    id,
    project_id: projectId,
    name: `环境 ${id}`,
    base_url: 'http://localhost:8000',
    global_vars: {},
    created_at: '2026-01-01T00:00:00Z',
  };
}

function makeTrends(projectId: number): ProjectTrendsReport {
  return {
    project_id: projectId,
    days: 30,
    total_runs: 1,
    overall_pass_rate: 100,
    avg_duration_ms: 10,
    daily: [],
    recent_runs: [],
  };
}

function makeFlaky(projectId: number): ProjectFlakyReport {
  return {
    project_id: projectId,
    analyzed_cases: 0,
    flaky_count: 0,
    watch_count: 0,
    cases: [],
  };
}

describe('R1-WP16 前端核心视图在途锁、序号守卫与降级', () => {
  it('QuickDebug 在途锁拦截并发发送并在完成后解锁', async () => {
    const guard = createQuickDebugSendGuard();
    const inflight = deferred<boolean>();
    let sent = 0;
    const handleSend = async (): Promise<boolean> => {
      if (!guard.tryStart()) return false;
      sent += 1;
      try {
        await inflight.promise;
        return true;
      } finally {
        guard.finish();
      }
    };

    const first = handleSend();
    const second = handleSend();
    expect(sent).toBe(1);
    expect(guard.inFlight).toBe(true);

    inflight.resolve(true);
    await expect(first).resolves.toBe(true);
    await expect(second).resolves.toBe(false);
    expect(guard.inFlight).toBe(false);

    await expect(handleSend()).resolves.toBe(true);
    expect(sent).toBe(2);
  });

  it('ProjectAccess 切换项目立即清空旧数据、丢弃迟到响应并拒绝跨项目成员操作', async () => {
    let pid = 1;
    const membersQ = deferredQueue<ProjectMemberRead[]>();
    const auditsQ = deferredQueue<AuditLogRead[]>();
    const usageQ = deferredQueue<ProjectLLMUsageSummary>();
    const tokensQ = deferredQueue<ApiTokenRead[]>();
    let updateCalls = 0;
    let removeCalls = 0;

    const controller = createProjectAccessController({
      getPid: () => pid,
      listMembers: () => membersQ.next(),
      listAuditLogs: () => auditsQ.next(),
      fetchLlmUsage: () => usageQ.next(),
      listTokens: () => tokensQ.next(),
      updateMemberRole: async () => {
        updateCalls += 1;
      },
      removeMember: async () => {
        removeCalls += 1;
      },
    });

    const memberA = makeMember(1, 10);
    const tokenA = makeToken(1, 100);
    // 1) 填充项目 1
    const aMembers = membersQ.enqueue();
    const aAudits = auditsQ.enqueue();
    const aUsage = usageQ.enqueue();
    const aTokens = tokensQ.enqueue();
    const loadA = controller.loadAll();
    aMembers.resolve([memberA]);
    aAudits.resolve([makeAudit(1, 1)]);
    aUsage.resolve(makeUsage(1));
    aTokens.resolve([tokenA]);
    await loadA;
    expect(controller.members.value).toEqual([memberA]);
    expect(controller.tokens.value).toEqual([tokenA]);
    expect(controller.llmUsage.value?.project_id).toBe(1);

    // 2) 项目 1 发起在途刷新，随后切换到项目 2
    const staleMembers = membersQ.enqueue();
    const staleAudits = auditsQ.enqueue();
    const staleUsage = usageQ.enqueue();
    const staleLoad = controller.loadAll();
    controller.newlyIssuedToken.value = 'apx_secret_once';

    pid = 2;
    const memberB = makeMember(2, 20);
    const tokenB = makeToken(2, 200);
    const bMembers = membersQ.enqueue();
    const bAudits = auditsQ.enqueue();
    const bUsage = usageQ.enqueue();
    const bTokens = tokensQ.enqueue();
    const loadB = controller.handleProjectChange();

    // 切换后立即清空旧项目所有列表与一次性 Token
    expect(controller.members.value).toEqual([]);
    expect(controller.auditLogs.value).toEqual([]);
    expect(controller.llmUsage.value).toBeNull();
    expect(controller.tokens.value).toEqual([]);
    expect(controller.newlyIssuedToken.value).toBe('');

    bMembers.resolve([memberB]);
    bAudits.resolve([makeAudit(2, 2)]);
    bUsage.resolve(makeUsage(2));
    bTokens.resolve([tokenB]);
    await loadB;
    expect(controller.members.value).toEqual([memberB]);
    expect(controller.members.value[0]?.project_id).toBe(2);
    expect(controller.tokens.value).toEqual([tokenB]);

    // 迟到的项目 1 响应被序号守卫丢弃
    staleMembers.resolve([memberA]);
    staleAudits.resolve([makeAudit(1, 1)]);
    staleUsage.resolve(makeUsage(1));
    await staleLoad;
    expect(controller.members.value).toEqual([memberB]);
    expect(controller.auditLogs.value.map((item) => item.project_id)).toEqual([2]);
    expect(controller.llmUsage.value?.project_id).toBe(2);

    // 旧项目成员行不可对当前新项目执行改角色/移除
    await expect(controller.handleChangeMemberRole(memberA, 'admin')).resolves.toBe(false);
    await expect(controller.handleRemoveMember(memberA)).resolves.toBe(false);
    expect(updateCalls).toBe(0);
    expect(removeCalls).toBe(0);
  });

  it('ProjectOverview 切换项目关闭领域抽屉、清空旧概览并禁止跨项目保存草稿', async () => {
    let pid = 1;
    const projectQ = deferredQueue<ProjectRead>();
    const epQ = deferredQueue<{ total: number }>();
    const caseQ = deferredQueue<{ total: number }>();
    const suiteQ = deferredQueue<{ total: number }>();
    const runsQ = deferredQueue<{ items: TestRunRead[] }>();
    const domainQ = deferredQueue<ProjectDomainContextRead>();
    let updateDomainCalls = 0;

    const guard = createProjectOverviewGuard({
      getPid: () => pid,
      getProject: () => projectQ.next(),
      listEndpointsPaged: () => epQ.next(),
      listCasesPaged: () => caseQ.next(),
      listSuitesPaged: () => suiteQ.next(),
      listProjectRunsPaged: () => runsQ.next(),
      getDomainContext: () => domainQ.next(),
      updateDomainContext: async () => {
        updateDomainCalls += 1;
        return makeDomainRead(pid, ['saved']);
      },
    });

    // 1) 加载项目 1 概览
    const projA = projectQ.enqueue();
    const epA = epQ.enqueue();
    const caseA = caseQ.enqueue();
    const suiteA = suiteQ.enqueue();
    const runsA = runsQ.enqueue();
    const loadA = guard.loadOverview();
    projA.resolve(makeProject(1, ['A rule']));
    epA.resolve({ total: 11 });
    caseA.resolve({ total: 22 });
    suiteA.resolve({ total: 33 });
    runsA.resolve({ items: [makeRun(1)] });
    await loadA;
    expect(guard.project.value?.id).toBe(1);
    expect(guard.endpointCount.value).toBe(11);
    expect(guard.caseCount.value).toBe(22);
    expect(guard.suiteCount.value).toBe(33);
    expect(guard.runs.value).toHaveLength(1);

    // 2) 打开并加载项目 1 领域上下文
    const domainA = domainQ.enqueue();
    const openA = guard.openDomainContextDrawer();
    expect(guard.domainDrawerVisible.value).toBe(true);
    expect(guard.domainTargetPid.value).toBe(1);
    domainA.resolve(makeDomainRead(1, ['A rule']));
    await openA;
    expect(guard.domainDraft.value.business_rules).toEqual(['A rule']);

    // 3) 目标 pid 漂移时拒绝把 A 草稿保存到 B
    pid = 2;
    await expect(guard.handleSaveDomainContext()).resolves.toBe(false);
    expect(updateDomainCalls).toBe(0);
    pid = 1;

    // 4) 发起在途概览刷新与领域上下文加载，随后真正切换项目
    const projA2 = projectQ.enqueue();
    const epA2 = epQ.enqueue();
    const caseA2 = caseQ.enqueue();
    const suiteA2 = suiteQ.enqueue();
    const runsA2 = runsQ.enqueue();
    const staleOverview = guard.loadOverview();
    const domainLate = domainQ.enqueue();
    const openLate = guard.openDomainContextDrawer();
    expect(guard.domainDraft.value.business_rules).toEqual(['A rule']);

    pid = 2;
    const projB = projectQ.enqueue();
    const epB = epQ.enqueue();
    const caseB = caseQ.enqueue();
    const suiteB = suiteQ.enqueue();
    const runsB = runsQ.enqueue();
    const loadB = guard.handleProjectChange();

    // 切换后立即关闭抽屉并清空概览/草稿
    expect(guard.domainDrawerVisible.value).toBe(false);
    expect(guard.domainTargetPid.value).toBeNull();
    expect(guard.domainDraft.value.business_rules).toEqual([]);
    expect(guard.project.value).toBeNull();
    expect(guard.endpointCount.value).toBe(0);
    expect(guard.caseCount.value).toBe(0);
    expect(guard.suiteCount.value).toBe(0);
    expect(guard.runs.value).toEqual([]);
    await expect(guard.handleSaveDomainContext()).resolves.toBe(false);
    expect(updateDomainCalls).toBe(0);

    // 项目 1 迟到的概览/领域响应均被丢弃
    projA2.resolve(makeProject(1));
    epA2.resolve({ total: 99 });
    caseA2.resolve({ total: 99 });
    suiteA2.resolve({ total: 99 });
    runsA2.resolve({ items: [makeRun(99)] });
    domainLate.resolve(makeDomainRead(1, ['A late']));
    await staleOverview;
    await openLate;
    expect(guard.project.value).toBeNull();
    expect(guard.domainDraft.value.business_rules).toEqual([]);

    // 5) 项目 2 概览正常落地
    projB.resolve(makeProject(2));
    epB.resolve({ total: 5 });
    caseB.resolve({ total: 6 });
    suiteB.resolve({ total: 7 });
    runsB.resolve({ items: [] });
    await loadB;
    expect(guard.project.value?.id).toBe(2);
    expect(guard.endpointCount.value).toBe(5);

    // 6) 领域加载中禁止保存
    const domainB = domainQ.enqueue();
    const openB = guard.openDomainContextDrawer();
    expect(guard.domainTargetPid.value).toBe(2);
    await expect(guard.handleSaveDomainContext()).resolves.toBe(false);
    expect(updateDomainCalls).toBe(0);
    domainB.resolve(makeDomainRead(2, ['B rule']));
    await openB;
    expect(guard.domainDraft.value.business_rules).toEqual(['B rule']);
  });

  it('QualityOps 双击触发/并发启停仅发一次请求，切项目清空旧列表并丢弃迟到响应', async () => {
    let pid = 1;
    const schedulesQ = deferredQueue<ScheduleRead[]>();
    const suitesQ = deferredQueue<{ items: TestSuiteRead[] }>();
    const envQ = deferredQueue<EnvironmentRead[]>();
    const trendsQ = deferredQueue<ProjectTrendsReport>();
    const flakyQ = deferredQueue<ProjectFlakyReport>();
    const triggerDeferred = deferred<{ run_id: number }>();
    const updateDeferred = deferred<unknown>();
    let triggerCalls = 0;
    let updateCalls = 0;
    const triggeredRunIds: number[] = [];

    const guard = createQualityOpsGuard({
      getPid: () => pid,
      listSchedules: () => schedulesQ.next(),
      listSuites: () => suitesQ.next(),
      listEnvironments: () => envQ.next(),
      getTrends: () => trendsQ.next(),
      getFlakyCases: () => flakyQ.next(),
      triggerScheduleNow: () => {
        triggerCalls += 1;
        return triggerDeferred.promise;
      },
      updateSchedule: () => {
        updateCalls += 1;
        return updateDeferred.promise;
      },
      onTriggered: (runId) => {
        triggeredRunIds.push(runId);
      },
    });

    const scheduleA = makeSchedule(1, 10);
    // 1) 填充项目 1
    const sA = schedulesQ.enqueue();
    const suA = suitesQ.enqueue();
    const eA = envQ.enqueue();
    const tA = trendsQ.enqueue();
    const fA = flakyQ.enqueue();
    const loadA = guard.loadAll();
    sA.resolve([scheduleA]);
    suA.resolve({ items: [makeSuite(1, 1)] });
    eA.resolve([makeEnvironment(1, 1)]);
    tA.resolve(makeTrends(1));
    fA.resolve(makeFlaky(1));
    await loadA;
    expect(guard.schedules.value).toEqual([scheduleA]);

    // 2) 项目 1 在途刷新尚未返回时切到项目 2
    const staleS = schedulesQ.enqueue();
    const staleSu = suitesQ.enqueue();
    const staleE = envQ.enqueue();
    const staleT = trendsQ.enqueue();
    const staleF = flakyQ.enqueue();
    const staleLoad = guard.loadAll();
    guard.modalVisible.value = true;

    pid = 2;
    const scheduleB = makeSchedule(2, 20);
    const sB = schedulesQ.enqueue();
    const suB = suitesQ.enqueue();
    const eB = envQ.enqueue();
    const tB = trendsQ.enqueue();
    const fB = flakyQ.enqueue();
    const loadB = guard.handleProjectChange();

    expect(guard.schedules.value).toEqual([]);
    expect(guard.suites.value).toEqual([]);
    expect(guard.environments.value).toEqual([]);
    expect(guard.trends.value).toBeNull();
    expect(guard.flaky.value).toBeNull();
    expect(guard.modalVisible.value).toBe(false);

    sB.resolve([scheduleB]);
    suB.resolve({ items: [makeSuite(2, 2)] });
    eB.resolve([makeEnvironment(2, 2)]);
    tB.resolve(makeTrends(2));
    fB.resolve(makeFlaky(2));
    await loadB;
    expect(guard.schedules.value).toEqual([scheduleB]);

    staleS.resolve([scheduleA]);
    staleSu.resolve({ items: [makeSuite(1, 1)] });
    staleE.resolve([makeEnvironment(1, 1)]);
    staleT.resolve(makeTrends(1));
    staleF.resolve(makeFlaky(1));
    await staleLoad;
    expect(guard.schedules.value).toEqual([scheduleB]);
    expect(guard.trends.value?.project_id).toBe(2);

    // 3) 触发按钮双击只发一次请求，旧项目行被拒
    await expect(guard.handleTriggerNow(scheduleA)).resolves.toBe(false);
    const trigger1 = guard.handleTriggerNow(scheduleB);
    const trigger2 = guard.handleTriggerNow(scheduleB);
    expect(triggerCalls).toBe(1);
    expect(guard.triggeringIds.value.has(scheduleB.id)).toBe(true);
    triggerDeferred.resolve({ run_id: 77 });
    await expect(trigger1).resolves.toBe(true);
    await expect(trigger2).resolves.toBe(false);
    expect(guard.triggeringIds.value.has(scheduleB.id)).toBe(false);
    expect(triggeredRunIds).toEqual([77]);

    // 4) 启停开关并发只发一次更新请求，旧项目行被拒
    await expect(guard.handleToggleSchedule(scheduleA, true)).resolves.toBe(false);
    const toggle1 = guard.handleToggleSchedule(scheduleB, false);
    const toggle2 = guard.handleToggleSchedule(scheduleB, false);
    expect(updateCalls).toBe(1);
    expect(guard.togglingIds.value.has(scheduleB.id)).toBe(true);

    // handleToggleSchedule 成功后触发 loadAll，提前准备下一轮列表响应
    const sNext = schedulesQ.enqueue();
    const suNext = suitesQ.enqueue();
    const eNext = envQ.enqueue();
    const tNext = trendsQ.enqueue();
    const fNext = flakyQ.enqueue();
    updateDeferred.resolve(undefined);
    sNext.resolve([{ ...scheduleB, enabled: false }]);
    suNext.resolve({ items: [makeSuite(2, 2)] });
    eNext.resolve([makeEnvironment(2, 2)]);
    tNext.resolve(makeTrends(2));
    fNext.resolve(makeFlaky(2));
    await expect(toggle1).resolves.toBe(true);
    await expect(toggle2).resolves.toBe(false);
    expect(guard.togglingIds.value.has(scheduleB.id)).toBe(false);
  });

  it('AdminOps backups 503 降级不影响其余四区块，且迁移版本不再硬编码 V014', async () => {
    const user: UserRead = {
      id: 1,
      username: 'admin',
      email: null,
      is_superadmin: true,
      is_active: true,
      last_login_at: null,
      created_at: '2026-01-01T00:00:00Z',
    };
    const migration: MigrationStatusResponse = {
      head_version: '0012',
      current_version: '0012',
      up_to_date: true,
      total_migrations: 12,
      applied_count: 12,
      applied: [],
    };
    const audit = makeAudit(5, null);
    const usage = makeUsage(null);

    const result = await loadAdminOpsSections({
      listUsers: async () => [user],
      fetchMigrationStatus: async () => migration,
      listBackups: async () => {
        throw new Error('HTTP 503: BACKUP_STORAGE_SHARED=false');
      },
      listPlatformAuditLogs: async () => [audit],
      fetchPlatformLlmUsage: async () => usage,
    });

    expect(result.users).toEqual([user]);
    expect(result.migrations).toEqual(migration);
    expect(result.backups).toBeNull();
    expect(result.auditLogs).toEqual([audit]);
    expect(result.usage).toEqual(usage);
    expect(result.errors.users).toBe('');
    expect(result.errors.migrations).toBe('');
    expect(result.errors.backups).toContain('503');
    expect(result.errors.audits).toBe('');
    expect(result.errors.usage).toBe('');

    // 迁移区块失败时返回 null + 区块错误，供视图展示错误态而非假版本号
    const migrationFailed = await loadAdminOpsSections({
      listUsers: async () => [user],
      fetchMigrationStatus: async () => {
        throw new Error('迁移状态加载失败');
      },
      listBackups: async () => [],
      listPlatformAuditLogs: async () => [audit],
      fetchPlatformLlmUsage: async () => usage,
    });
    expect(migrationFailed.migrations).toBeNull();
    expect(migrationFailed.errors.migrations).toContain('迁移状态加载失败');
    expect(migrationFailed.users).toEqual([user]);

    expect(adminOpsSource).not.toContain('V014');
    expect(adminOpsSource).toContain("head_version ?? '未知'");
    expect(adminOpsSource).toContain('BACKUP_STORAGE_SHARED=false');
  });
});
