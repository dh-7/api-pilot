<script lang="ts">
import { ref as vueRef, type Ref } from 'vue';
import { ApiClientError, extractApiErrorMessage } from '@/api/client';
import type {
  ApiTokenRead as ApiTokenRecord,
  AuditLogRead as AuditLogRecord,
  ProjectLLMUsageSummary as ProjectLLMUsageSummaryRecord,
  ProjectMemberRead as ProjectMemberRecord,
  ProjectRole as ProjectRoleValue,
} from '@/api/types';

export interface ProjectAccessNotify {
  success?: (message: string) => void;
  error?: (message: string) => void;
}

export interface ProjectAccessControllerDeps {
  getPid: () => number;
  listMembers: (pid: number) => Promise<ProjectMemberRecord[]>;
  listAuditLogs: (pid: number, limit: number) => Promise<AuditLogRecord[]>;
  fetchLlmUsage: (pid: number, days: number) => Promise<ProjectLLMUsageSummaryRecord>;
  listTokens: (pid: number) => Promise<ApiTokenRecord[]>;
  updateMemberRole: (pid: number, userId: number, role: ProjectRoleValue) => Promise<unknown>;
  removeMember: (pid: number, userId: number) => Promise<unknown>;
  /** 可选权限谓词；缺省视为允许管理（兼容既有单测与未开启鉴权场景）。 */
  canManageAccess?: () => boolean;
  notify?: ProjectAccessNotify;
}

export interface ProjectAccessIdentity {
  authEnabled: boolean;
  isSuperadmin: boolean;
  userId: number | null | undefined;
}

export interface ProjectAccessPermissions {
  currentProjectRole: ProjectRoleValue | null;
  canManageAccess: boolean;
}

/** 根据鉴权开关、超管身份与当前项目成员表推导有效项目角色及管理权限。 */
export function resolveProjectAccessPermissions(
  identity: ProjectAccessIdentity,
  members: ReadonlyArray<Pick<ProjectMemberRecord, 'user_id' | 'role'>>,
): ProjectAccessPermissions {
  if (!identity.authEnabled) {
    return { currentProjectRole: 'admin', canManageAccess: true };
  }
  if (identity.isSuperadmin) {
    return { currentProjectRole: 'admin', canManageAccess: true };
  }
  const matched =
    identity.userId === null || identity.userId === undefined
      ? undefined
      : members.find((member) => member.user_id === identity.userId);
  const currentProjectRole = matched?.role ?? null;
  return {
    currentProjectRole,
    canManageAccess: currentProjectRole === 'admin',
  };
}

/** 识别 HTTP 403 权限拒绝，兼容 ApiClientError、axios 原始错误与普通状态对象。 */
export function isForbiddenAccessError(error: unknown): boolean {
  if (error instanceof ApiClientError) return error.status === 403;
  if (typeof error !== 'object' || error === null) return false;
  const candidate = error as { status?: unknown; response?: { status?: unknown } };
  return candidate.status === 403 || candidate.response?.status === 403;
}

/** 将布尔 ref 作为提交锁执行异步任务：已锁定直接忽略，结束（含异常）时自动释放。 */
export async function runWithRefLock<T>(
  lock: Ref<boolean>,
  task: () => Promise<T>,
): Promise<T | undefined> {
  if (lock.value) return undefined;
  lock.value = true;
  try {
    return await task();
  } finally {
    lock.value = false;
  }
}

/**
 * 协作与安全审计视图控制器：切换项目立即清空旧列表并递增 loadSeq，
 * 迟到的跨项目响应一律丢弃；成员改角色/移除均绑定行 project_id 与当前 pid。
 */
export function createProjectAccessController(deps: ProjectAccessControllerDeps) {
  let loadSeq = 0;
  const loading = vueRef(false);
  const members = vueRef<ProjectMemberRecord[]>([]);
  const tokens = vueRef<ApiTokenRecord[]>([]);
  const auditLogs = vueRef<AuditLogRecord[]>([]);
  const llmUsage = vueRef<ProjectLLMUsageSummaryRecord | null>(null);
  const newlyIssuedToken = vueRef('');
  const tokensForbidden = vueRef(false);

  function resetForProjectChange(): void {
    loadSeq += 1;
    loading.value = false;
    members.value = [];
    tokens.value = [];
    tokensForbidden.value = false;
    auditLogs.value = [];
    llmUsage.value = null;
    newlyIssuedToken.value = '';
  }

  async function loadAll(): Promise<void> {
    const reqPid = deps.getPid();
    if (!Number.isInteger(reqPid) || reqPid <= 0) return;
    const seq = ++loadSeq;
    const isStale = (): boolean => seq !== loadSeq || deps.getPid() !== reqPid;
    loading.value = true;
    try {
      const [mRes, aRes, uRes] = await Promise.all([
        deps.listMembers(reqPid),
        deps.listAuditLogs(reqPid, 100),
        deps.fetchLlmUsage(reqPid, 30),
      ]);
      if (isStale()) return;
      members.value = mRes;
      auditLogs.value = aRes;
      llmUsage.value = uRes;
      const canManageTokens = deps.canManageAccess?.() ?? true;
      if (!canManageTokens) {
        // 非项目管理员请求必得 403：直接进入只读提示态，避免伪造成“暂无 Token”
        tokens.value = [];
        tokensForbidden.value = true;
      } else {
        tokensForbidden.value = false;
        try {
          const tokenList = await deps.listTokens(reqPid);
          if (isStale()) return;
          tokens.value = tokenList;
        } catch (error) {
          if (isStale()) return;
          tokens.value = [];
          if (isForbiddenAccessError(error)) {
            tokensForbidden.value = true;
          } else {
            tokensForbidden.value = false;
            deps.notify?.error?.(extractApiErrorMessage(error));
          }
        }
      }
    } catch (error) {
      if (!isStale()) deps.notify?.error?.(extractApiErrorMessage(error));
    } finally {
      if (seq === loadSeq) loading.value = false;
    }
  }

  function handleProjectChange(): Promise<void> {
    resetForProjectChange();
    return loadAll();
  }

  async function handleChangeMemberRole(
    row: ProjectMemberRecord,
    role: ProjectRoleValue,
  ): Promise<boolean> {
    const currentPid = deps.getPid();
    if (loading.value || row.project_id !== currentPid) return false;
    if (deps.canManageAccess && !deps.canManageAccess()) return false;
    loading.value = true;
    try {
      await deps.updateMemberRole(currentPid, row.user_id, role);
      if (deps.getPid() !== currentPid) return false;
      deps.notify?.success?.('角色已更新');
      await loadAll();
      return deps.getPid() === currentPid;
    } catch (error) {
      if (deps.getPid() === currentPid) deps.notify?.error?.(extractApiErrorMessage(error));
      return false;
    } finally {
      if (deps.getPid() === currentPid) loading.value = false;
    }
  }

  async function handleRemoveMember(row: ProjectMemberRecord): Promise<boolean> {
    const currentPid = deps.getPid();
    if (loading.value || row.project_id !== currentPid) return false;
    if (deps.canManageAccess && !deps.canManageAccess()) return false;
    loading.value = true;
    try {
      await deps.removeMember(currentPid, row.user_id);
      if (deps.getPid() !== currentPid) return false;
      deps.notify?.success?.('已移除项目成员');
      await loadAll();
      return deps.getPid() === currentPid;
    } catch (error) {
      if (deps.getPid() === currentPid) deps.notify?.error?.(extractApiErrorMessage(error));
      return false;
    } finally {
      if (deps.getPid() === currentPid) loading.value = false;
    }
  }

  return {
    loading,
    members,
    tokens,
    auditLogs,
    llmUsage,
    newlyIssuedToken,
    tokensForbidden,
    loadAll,
    resetForProjectChange,
    handleProjectChange,
    handleChangeMemberRole,
    handleRemoveMember,
  };
}
</script>

<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue';
import { useRoute } from 'vue-router';
import {
  NAlert,
  NButton,
  NDataTable,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NModal,
  NPopconfirm,
  NSelect,
  NSpace,
  NTabPane,
  NTabs,
  NTag,
  NText,
  useMessage,
  type DataTableColumns,
} from 'naive-ui';
import { Copy, KeyRound, Plus, RefreshCw, Trash2 } from 'lucide-vue-next';
import PageHeader from '@/components/common/PageHeader.vue';
import {
  createProjectToken,
  fetchProjectLlmUsage,
  listProjectAuditLogs,
  listProjectMembers,
  listProjectTokens,
  removeProjectMember,
  revokeProjectToken,
  updateProjectMemberRole,
  upsertProjectMember,
} from '@/api/auth';
import { useAsyncAction } from '@/composables/useAsyncAction';
import { useAuthStore } from '@/stores/auth';
import type {
  ApiTokenRead,
  AuditLogRead,
  LLMUsageLogRead,
  ProjectMemberRead,
  ProjectRole,
} from '@/api/types';
import { formatDateTime } from '@/utils/format';

const route = useRoute();
const message = useMessage();
const authStore = useAuthStore();
const { runAction } = useAsyncAction(message);

const pid = computed(() => Number(route.params.pid));
const activeTab = ref('members');

const {
  loading,
  members,
  tokens,
  auditLogs,
  llmUsage,
  newlyIssuedToken,
  tokensForbidden,
  loadAll,
  handleProjectChange,
  handleChangeMemberRole,
  handleRemoveMember,
} = createProjectAccessController({
  getPid: () => pid.value,
  listMembers: listProjectMembers,
  listAuditLogs: listProjectAuditLogs,
  fetchLlmUsage: fetchProjectLlmUsage,
  listTokens: listProjectTokens,
  updateMemberRole: updateProjectMemberRole,
  removeMember: removeProjectMember,
  canManageAccess: () => canManageAccess.value,
  notify: {
    success: (msg) => message.success(msg),
    error: (msg) => message.error(msg),
  },
});

const accessPermissions = computed(() =>
  resolveProjectAccessPermissions(
    {
      authEnabled: authStore.authEnabled,
      isSuperadmin: authStore.isSuperadmin,
      userId: authStore.user?.id,
    },
    members.value,
  ),
);
const currentProjectRole = computed(() => accessPermissions.value.currentProjectRole);
const canManageAccess = computed(() => accessPermissions.value.canManageAccess);

const memberModalOpen = ref(false);
const memberForm = reactive<{ username: string; role: ProjectRole }>({
  username: '',
  role: 'maintainer',
});

const tokenModalOpen = ref(false);
const tokenForm = reactive<{ name: string; role: ProjectRole; expires_in_days: number }>({
  name: '',
  role: 'maintainer',
  expires_in_days: 90,
});
const creatingToken = ref(false);

const roleOptions = [
  { label: 'Admin（项目管理员）', value: 'admin' },
  { label: 'Maintainer（维护者）', value: 'maintainer' },
  { label: 'Viewer（只读观察者）', value: 'viewer' },
];

function roleTagType(role: string): 'error' | 'info' | 'default' {
  if (role === 'admin') return 'error';
  if (role === 'maintainer') return 'info';
  return 'default';
}

async function handleAddMember(): Promise<void> {
  if (!canManageAccess.value) {
    message.warning('仅项目管理员或超级管理员可管理项目成员');
    return;
  }
  if (!memberForm.username.trim()) {
    message.warning('请输入用户名');
    return;
  }
  await runAction(
    async () => {
      await upsertProjectMember(pid.value, {
        username: memberForm.username.trim(),
        role: memberForm.role,
      });
      memberModalOpen.value = false;
      memberForm.username = '';
      await loadAll();
    },
    { successMessage: '成员权限已更新' },
  );
}

async function handleCreateToken(): Promise<void> {
  if (creatingToken.value) return;
  if (!canManageAccess.value) {
    message.warning('仅项目管理员或超级管理员可签发 API Token');
    return;
  }
  if (!tokenForm.name.trim()) {
    message.warning('请输入 Token 名称');
    return;
  }
  await runWithRefLock(creatingToken, async () => {
    await runAction(
      async () => {
        const issued = await createProjectToken(pid.value, {
          name: tokenForm.name.trim(),
          role: tokenForm.role,
          expires_in_days: tokenForm.expires_in_days,
        });
        newlyIssuedToken.value = issued.raw_token;
        tokenForm.name = '';
        tokenModalOpen.value = false;
        await loadAll();
      },
      { successMessage: 'API Token 已签发，请立即妥善保存' },
    );
  });
}

async function handleRevokeToken(tid: number): Promise<void> {
  if (!canManageAccess.value) {
    message.warning('仅项目管理员或超级管理员可吊销 API Token');
    return;
  }
  await runAction(
    async () => {
      await revokeProjectToken(pid.value, tid);
      await loadAll();
    },
    { successMessage: 'API Token 已吊销' },
  );
}

async function copyToken(): Promise<void> {
  if (!newlyIssuedToken.value) return;
  try {
    await navigator.clipboard.writeText(newlyIssuedToken.value);
    message.success('已复制到剪贴板');
  } catch {
    message.warning('复制失败，请手动选中复制');
  }
}

const memberColumns: DataTableColumns<ProjectMemberRead> = [
  { title: '用户名', key: 'username' },
  { title: '邮箱', key: 'email', render: (row) => row.email || '-' },
  {
    title: '项目角色',
    key: 'role',
    render: (row) =>
      h(NSelect, {
        size: 'small',
        value: row.role,
        options: roleOptions,
        disabled: !canManageAccess.value,
        style: { width: '190px' },
        onUpdateValue: (val: ProjectRole) => {
          if (!canManageAccess.value) return;
          void handleChangeMemberRole(row, val);
        },
      }),
  },
  {
    title: '加入时间',
    key: 'created_at',
    render: (row) => formatDateTime(row.created_at),
  },
  {
    title: '操作',
    key: 'actions',
    width: 100,
    render: (row) =>
      h(
        NPopconfirm,
        {
          disabled: !canManageAccess.value,
          onPositiveClick: () => void handleRemoveMember(row),
        },
        {
          default: () => `确认将 ${row.username} 移出本项目？`,
          trigger: () =>
            h(
              NButton,
              {
                size: 'small',
                type: 'error',
                quaternary: true,
                disabled: !canManageAccess.value,
              },
              { icon: () => h(Trash2, { size: 14 }), default: () => '移除' },
            ),
        },
      ),
  },
];

const tokenColumns: DataTableColumns<ApiTokenRead> = [
  { title: '名称', key: 'name' },
  { title: '前缀', key: 'token_prefix', render: (row) => h(NTag, { size: 'small' }, { default: () => `${row.token_prefix}...` }) },
  {
    title: '角色',
    key: 'role',
    render: (row) => h(NTag, { size: 'small', type: roleTagType(row.role) }, { default: () => row.role }),
  },
  { title: '过期时间', key: 'expires_at', render: (row) => formatDateTime(row.expires_at) },
  { title: '最近使用', key: 'last_used_at', render: (row) => formatDateTime(row.last_used_at) },
  {
    title: '操作',
    key: 'actions',
    width: 100,
    render: (row) =>
      h(
        NPopconfirm,
        {
          disabled: !canManageAccess.value,
          onPositiveClick: () => void handleRevokeToken(row.id),
        },
        {
          default: () => `吊销 Token "${row.name}" 后使用该 Token 的 CI 任务将立即失效，确认？`,
          trigger: () =>
            h(
              NButton,
              {
                size: 'small',
                type: 'error',
                quaternary: true,
                disabled: !canManageAccess.value,
              },
              { default: () => '吊销' },
            ),
        },
      ),
  },
];

const auditColumns: DataTableColumns<AuditLogRead> = [
  { title: '时间', key: 'created_at', width: 170, render: (row) => formatDateTime(row.created_at) },
  { title: '操作人', key: 'actor_username', width: 120 },
  { title: '动作', key: 'action', width: 180, render: (row) => h(NTag, { size: 'small', type: 'info' }, { default: () => row.action }) },
  { title: '资源', key: 'resource_type', width: 140, render: (row) => `${row.resource_type}${row.resource_id ? `#${row.resource_id}` : ''}` },
  { title: 'Request ID', key: 'request_id', width: 150, ellipsis: { tooltip: true } },
  { title: '详情', key: 'detail', render: (row) => JSON.stringify(row.detail) },
];

const usageLogColumns: DataTableColumns<LLMUsageLogRead> = [
  { title: '时间', key: 'created_at', width: 170, render: (row) => formatDateTime(row.created_at) },
  { title: '操作类型', key: 'operation_type', width: 140 },
  { title: '模型', key: 'model', render: (row) => `${row.provider}/${row.model}` },
  { title: 'Tokens (P/C/Total)', key: 'total_tokens', render: (row) => `${row.prompt_tokens} / ${row.completion_tokens} / ${row.total_tokens}` },
  { title: '耗时', key: 'latency_ms', width: 95, render: (row) => `${row.latency_ms} ms` },
  {
    title: '状态',
    key: 'status',
    width: 90,
    render: (row) => h(NTag, { size: 'small', type: row.status === 'success' ? 'success' : 'error' }, { default: () => row.status }),
  },
];

onMounted(() => void loadAll());
watch(pid, () => {
  void handleProjectChange();
});
</script>

<template>
  <div class="ap-page">
    <PageHeader
      title="协作与安全审计"
      subtitle="管理项目成员 RBAC 角色、签发项目级 CI API Token，并追踪操作审计日志与 LLM Token 用量。"
    >
      <template #actions>
        <NButton size="small" :loading="loading" @click="loadAll">
          <template #icon><RefreshCw :size="14" /></template>
          刷新
        </NButton>
      </template>
    </PageHeader>

    <NAlert v-if="newlyIssuedToken" type="warning" closable @close="newlyIssuedToken = ''">
      <template #header>新签发的 CI API Token（仅展示一次，请立即保存）</template>
      <NSpace align="center">
        <code class="mono-text">{{ newlyIssuedToken }}</code>
        <NButton size="tiny" type="primary" @click="copyToken">
          <template #icon><Copy :size="12" /></template>
          复制
        </NButton>
      </NSpace>
    </NAlert>

    <NAlert v-if="!canManageAccess" type="info" :bordered="false">
      当前账号在本项目中的角色为 {{ currentProjectRole ?? '未授权成员' }}（只读），仅项目管理员（admin）或超级管理员可添加/调整/移除成员以及签发/吊销 API Token。
    </NAlert>

    <div class="ap-surface">
      <NTabs v-model:value="activeTab" type="line" animated>
        <NTabPane name="members" tab="项目成员 (RBAC)">
          <NSpace vertical :size="12">
            <NSpace justify="space-between" align="center" wrap>
              <NText depth="3">支持 admin（完全管理）、maintainer（用例与运行）、viewer（只读查看）三级角色隔离。</NText>
              <NButton type="primary" size="small" :disabled="!canManageAccess" @click="memberModalOpen = true">
                <template #icon><Plus :size="14" /></template>
                添加成员
              </NButton>
            </NSpace>
            <NDataTable :columns="memberColumns" :data="members" :bordered="false" size="small" />
          </NSpace>
        </NTabPane>

        <NTabPane name="tokens" tab="CI API Token">
          <NSpace vertical :size="12">
            <NSpace justify="space-between" align="center" wrap>
              <NText depth="3">仅作用于本项目的长期 CI 凭据，数据库仅存 SHA-256 摘要，可用于 api-pilot trigger --api-token。</NText>
              <NButton type="primary" size="small" :disabled="!canManageAccess" @click="tokenModalOpen = true">
                <template #icon><KeyRound :size="14" /></template>
                签发 Token
              </NButton>
            </NSpace>
            <NAlert v-if="tokensForbidden" type="warning" :bordered="false">
              仅项目管理员可查看与管理 API Token。
            </NAlert>
            <NDataTable v-else :columns="tokenColumns" :data="tokens" :bordered="false" size="small" />
          </NSpace>
        </NTabPane>

        <NTabPane name="audit" tab="实名审计日志">
          <NDataTable :columns="auditColumns" :data="auditLogs" :bordered="false" size="small" :pagination="{ pageSize: 15 }" />
        </NTabPane>

        <NTabPane name="llm-usage" tab="LLM Token 用量">
          <NSpace v-if="llmUsage" vertical :size="16">
            <div class="usage-kpi-grid">
              <div class="ap-kpi-card">
                <div class="ap-kpi-head"><span>近 30 天调用次数</span></div>
                <div class="ap-kpi-value">{{ llmUsage.total_calls }}</div>
              </div>
              <div class="ap-kpi-card">
                <div class="ap-kpi-head"><span>近 30 天总 Token</span></div>
                <div class="ap-kpi-value">{{ llmUsage.total_tokens }}</div>
              </div>
              <div class="ap-kpi-card">
                <div class="ap-kpi-head"><span>今日已用 Token</span></div>
                <div class="ap-kpi-value">{{ llmUsage.today_tokens }}</div>
              </div>
              <div class="ap-kpi-card">
                <div class="ap-kpi-head"><span>每日配额剩余</span></div>
                <div class="ap-kpi-value">
                  {{ llmUsage.daily_token_quota > 0 ? (llmUsage.quota_remaining ?? 0) : '不限' }}
                </div>
              </div>
            </div>
            <NDataTable :columns="usageLogColumns" :data="llmUsage.recent_logs" :bordered="false" size="small" :pagination="{ pageSize: 10 }" />
          </NSpace>
        </NTabPane>
      </NTabs>
    </div>

    <NModal v-model:show="memberModalOpen" preset="card" title="添加 / 更新项目成员" style="width: 440px">
      <NForm>
        <NFormItem label="用户名">
          <NInput v-model:value="memberForm.username" placeholder="输入已有平台账号的用户名" />
        </NFormItem>
        <NFormItem label="项目角色">
          <NSelect v-model:value="memberForm.role" :options="roleOptions" />
        </NFormItem>
        <NSpace justify="end">
          <NButton @click="memberModalOpen = false">取消</NButton>
          <NButton type="primary" :disabled="!canManageAccess" @click="handleAddMember">保存</NButton>
        </NSpace>
      </NForm>
    </NModal>

    <NModal v-model:show="tokenModalOpen" preset="card" title="签发项目 CI API Token" style="width: 440px">
      <NForm>
        <NFormItem label="Token 名称">
          <NInput v-model:value="tokenForm.name" placeholder="例如：GitHub Actions Release Pipeline" />
        </NFormItem>
        <NFormItem label="角色权限">
          <NSelect v-model:value="tokenForm.role" :options="roleOptions" />
        </NFormItem>
        <NFormItem label="有效天数">
          <NSpace vertical :size="4" style="width: 100%">
            <NInputNumber v-model:value="tokenForm.expires_in_days" :min="1" :max="365" style="width: 100%" />
            <NText depth="3" style="font-size: 12px">生产环境有效天数上限为 365 天，建议定期轮换。</NText>
          </NSpace>
        </NFormItem>
        <NSpace justify="end">
          <NButton @click="tokenModalOpen = false">取消</NButton>
          <NButton
            type="primary"
            :loading="creatingToken"
            :disabled="creatingToken || !canManageAccess"
            @click="handleCreateToken"
          >
            立即签发
          </NButton>
        </NSpace>
      </NForm>
    </NModal>
  </div>
</template>

<style scoped>
.usage-kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}

@media (max-width: 960px) {
  .usage-kpi-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
</style>