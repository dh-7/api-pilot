<script lang="ts">
import { extractApiErrorMessage } from '@/api/client';
import type {
  AuditLogRead as AuditLogRecord,
  BackupRecordRead as BackupRecordRecord,
  MigrationStatusResponse as MigrationStatusRecord,
  ProjectLLMUsageSummary as ProjectLLMUsageRecord,
  UserRead as UserRecord,
} from '@/api/types';

export type AdminOpsSectionKey = 'users' | 'migrations' | 'backups' | 'audits' | 'usage';

export type AdminOpsSectionErrors = Record<AdminOpsSectionKey, string>;

export interface AdminOpsLoadDeps {
  listUsers: () => Promise<UserRecord[]>;
  fetchMigrationStatus: () => Promise<MigrationStatusRecord>;
  listBackups: () => Promise<BackupRecordRecord[]>;
  listPlatformAuditLogs: (limit?: number) => Promise<AuditLogRecord[]>;
  fetchPlatformLlmUsage: (days?: number) => Promise<ProjectLLMUsageRecord>;
}

export interface AdminOpsSectionsResult {
  users: UserRecord[] | null;
  migrations: MigrationStatusRecord | null;
  backups: BackupRecordRecord[] | null;
  auditLogs: AuditLogRecord[] | null;
  usage: ProjectLLMUsageRecord | null;
  errors: AdminOpsSectionErrors;
}

export function createAdminOpsSectionErrors(): AdminOpsSectionErrors {
  return { users: '', migrations: '', backups: '', audits: '', usage: '' };
}

export function readAdminOpsErrorMessage(error: unknown): string {
  return extractApiErrorMessage(error);
}

export interface RetentionCleanupParams {
  max_days: number;
  max_runs_per_suite: number;
}

/** 对齐后端 UserCreate：用户名 trim 后至少 2 字符，密码至少 8 位且同时含 ASCII 字母与数字。 */
export function validateCreateUserForm(username: string, password: string): string | null {
  if (username.trim().length < 2) {
    return '用户名至少需要 2 个字符';
  }
  if (password.length < 8) {
    return '密码至少需要 8 位';
  }
  if (!/[A-Za-z]/.test(password) || !/[0-9]/.test(password)) {
    return '密码必须同时包含至少 1 个字母和 1 个数字';
  }
  return null;
}

/** 生成历史运行产物清理二次确认文案；max_days=0 时追加不可恢复高危警告。 */
export function buildRetentionCleanupConfirmContent(params: RetentionCleanupParams): string {
  const base =
    '本次清理将永久删除超期/超量运行批次及其 runs/ 磁盘目录，并按系统全局策略清理过期审计日志与 LLM 用量记录。';
  if (params.max_days === 0) {
    return (
      `${base}\n\n高危警告：max_days=0 将对所有终态运行按每套件上限截断清理且不可恢复` +
      `（每套件最多保留 ${params.max_runs_per_suite} 条）。`
    );
  }
  return (
    `${base}\n\n本次策略：仅保留最近 ${params.max_days} 天内且每套件最多 ` +
    `${params.max_runs_per_suite} 条运行记录。`
  );
}

/**
 * 管理后台 5 个区块独立加载：任一区块（如 worker + 非共享盘下 backups 503）
 * 失败仅收敛到对应 errors 字段，其余区块照常返回数据。
 */
export async function loadAdminOpsSections(deps: AdminOpsLoadDeps): Promise<AdminOpsSectionsResult> {
  const [usersRes, migrationsRes, backupsRes, auditsRes, usageRes] = await Promise.allSettled([
    Promise.resolve().then(() => deps.listUsers()),
    Promise.resolve().then(() => deps.fetchMigrationStatus()),
    Promise.resolve().then(() => deps.listBackups()),
    Promise.resolve().then(() => deps.listPlatformAuditLogs(100)),
    Promise.resolve().then(() => deps.fetchPlatformLlmUsage(30)),
  ]);
  const errors = createAdminOpsSectionErrors();
  const result: AdminOpsSectionsResult = {
    users: null,
    migrations: null,
    backups: null,
    auditLogs: null,
    usage: null,
    errors,
  };
  if (usersRes.status === 'fulfilled') {
    result.users = usersRes.value;
  } else {
    errors.users = extractApiErrorMessage(usersRes.reason);
  }
  if (migrationsRes.status === 'fulfilled') {
    result.migrations = migrationsRes.value;
  } else {
    errors.migrations = extractApiErrorMessage(migrationsRes.reason);
  }
  if (backupsRes.status === 'fulfilled') {
    result.backups = backupsRes.value;
  } else {
    errors.backups = extractApiErrorMessage(backupsRes.reason);
  }
  if (auditsRes.status === 'fulfilled') {
    result.auditLogs = auditsRes.value;
  } else {
    errors.audits = extractApiErrorMessage(auditsRes.reason);
  }
  if (usageRes.status === 'fulfilled') {
    result.usage = usageRes.value;
  } else {
    errors.usage = extractApiErrorMessage(usageRes.reason);
  }
  return result;
}
</script>

<script setup lang="ts">
import { h, onMounted, reactive, ref } from 'vue';
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NForm,
  NFormItem,
  NGi,
  NGrid,
  NInput,
  NInputNumber,
  NModal,
  NPopconfirm,
  NSpace,
  NSwitch,
  NTabPane,
  NTabs,
  NTag,
  NText,
  useDialog,
  useMessage,
  type DataTableColumns,
} from 'naive-ui';
import { DatabaseBackup, Download, Plus, RefreshCw, ShieldAlert, Trash2 } from 'lucide-vue-next';
import PageHeader from '@/components/common/PageHeader.vue';
import {
  createBackup,
  createUser,
  deleteUser,
  downloadBackupBlob,
  fetchMigrationStatus,
  fetchPlatformLlmUsage,
  listBackups,
  listPlatformAuditLogs,
  listUsers,
  runRetentionCleanup,
  updateUser,
} from '@/api/admin';
import { useAsyncAction } from '@/composables/useAsyncAction';
import type {
  AuditLogRead,
  BackupRecordRead,
  MigrationStatusResponse,
  ProjectLLMUsageSummary,
  UserRead,
} from '@/api/types';
import { downloadBlobFile, formatDateTime } from '@/utils/format';

const message = useMessage();
const dialog = useDialog();
const loading = ref(false);
const { runAction } = useAsyncAction(message);
const activeTab = ref('users');

const users = ref<UserRead[]>([]);
const migrations = ref<MigrationStatusResponse | null>(null);
const backups = ref<BackupRecordRead[]>([]);
const auditLogs = ref<AuditLogRead[]>([]);
const platformUsage = ref<ProjectLLMUsageSummary | null>(null);

const sectionErrors = ref<AdminOpsSectionErrors>(createAdminOpsSectionErrors());
const sectionLoading = reactive<Record<AdminOpsSectionKey, boolean>>({
  users: false,
  migrations: false,
  backups: false,
  audits: false,
  usage: false,
});
let loadSeq = 0;

const userModalOpen = ref(false);
const userForm = reactive({
  username: '',
  email: '',
  password: '',
  is_superadmin: false,
});

const cleanupForm = reactive({
  max_days: 30,
  max_runs_per_suite: 200,
});
const backingUp = ref(false);
const cleaning = ref(false);

const sectionLoaders: Record<AdminOpsSectionKey, () => Promise<void>> = {
  users: async () => {
    users.value = await listUsers();
  },
  migrations: async () => {
    migrations.value = await fetchMigrationStatus();
  },
  backups: async () => {
    backups.value = await listBackups();
  },
  audits: async () => {
    auditLogs.value = await listPlatformAuditLogs(100);
  },
  usage: async () => {
    platformUsage.value = await fetchPlatformLlmUsage(30);
  },
};

async function loadAll(): Promise<void> {
  const seq = ++loadSeq;
  loading.value = true;
  try {
    const result = await loadAdminOpsSections({
      listUsers,
      fetchMigrationStatus,
      listBackups,
      listPlatformAuditLogs,
      fetchPlatformLlmUsage,
    });
    if (seq !== loadSeq) return;
    if (result.users !== null) users.value = result.users;
    if (result.migrations !== null) migrations.value = result.migrations;
    if (result.backups !== null) backups.value = result.backups;
    if (result.auditLogs !== null) auditLogs.value = result.auditLogs;
    if (result.usage !== null) platformUsage.value = result.usage;
    sectionErrors.value = result.errors;
  } finally {
    if (seq === loadSeq) loading.value = false;
  }
}

function setSectionError(key: AdminOpsSectionKey, message: string): void {
  const next: AdminOpsSectionErrors = { ...sectionErrors.value };
  next[key] = message;
  sectionErrors.value = next;
}

async function retrySection(key: AdminOpsSectionKey): Promise<void> {
  if (sectionLoading[key]) return;
  sectionLoading[key] = true;
  try {
    await sectionLoaders[key]();
    setSectionError(key, '');
  } catch (error) {
    setSectionError(key, readAdminOpsErrorMessage(error));
  } finally {
    sectionLoading[key] = false;
  }
}

async function handleCreateUser(): Promise<void> {
  const validationError = validateCreateUserForm(userForm.username, userForm.password);
  if (validationError) {
    message.warning(validationError);
    return;
  }
  await runAction(async () => {
    await createUser({
      username: userForm.username.trim(),
      email: userForm.email.trim() || null,
      password: userForm.password,
      is_superadmin: userForm.is_superadmin,
    });
    userModalOpen.value = false;
    Object.assign(userForm, { username: '', email: '', password: '', is_superadmin: false });
    await loadAll();
  }, { successMessage: '用户已创建' });
}

async function handleToggleActive(row: UserRead, active: boolean): Promise<void> {
  await runAction(async () => {
    await updateUser(row.id, { is_active: active });
    await loadAll();
  }, { successMessage: `用户 ${row.username} 已${active ? '启用' : '停用'}` });
}

async function handleDeleteUser(row: UserRead): Promise<void> {
  await runAction(async () => {
    await deleteUser(row.id);
    await loadAll();
  }, { successMessage: `已删除用户 ${row.username}` });
}

async function handleCreateBackup(): Promise<void> {
  await runAction(
    async () => {
      const rec = await createBackup();
      message.success(`在线热备份创建成功：${rec.filename}`);
      await loadAll();
    },
    { loadingRef: backingUp },
  );
}

async function handleDownloadBackup(filename: string): Promise<void> {
  await runAction(async () => {
    downloadBlobFile(filename, await downloadBackupBlob(filename));
  });
}

async function handleRetentionCleanup(
  maxDays = cleanupForm.max_days,
  maxRunsPerSuite = cleanupForm.max_runs_per_suite,
): Promise<void> {
  if (cleaning.value) return;
  await runAction(
    async () => {
      const res = await runRetentionCleanup({
        max_days: maxDays,
        max_runs_per_suite: maxRunsPerSuite,
      });
      message.success(
        `清理完成：移除 ${res.deleted_runs} 条批次、${res.deleted_run_dirs} 个运行目录、` +
          `${res.deleted_audit_logs ?? 0} 条审计日志与 ${res.deleted_llm_usage_logs ?? 0} 条 LLM 记录`,
      );
      await loadAll();
    },
    { loadingRef: cleaning },
  );
}

function confirmRetentionCleanup(): void {
  if (cleaning.value) return;
  const maxDays = cleanupForm.max_days ?? 0;
  const maxRunsPerSuite = cleanupForm.max_runs_per_suite ?? 1;
  dialog.warning({
    title: maxDays === 0 ? '高危：确认执行全量截断清理' : '确认执行历史运行产物清理',
    content: buildRetentionCleanupConfirmContent({
      max_days: maxDays,
      max_runs_per_suite: maxRunsPerSuite,
    }),
    positiveText: maxDays === 0 ? '确认永久清理（不可恢复）' : '确认清理',
    negativeText: '取消',
    onPositiveClick: () => {
      void handleRetentionCleanup(maxDays, maxRunsPerSuite);
    },
  });
}

const userColumns: DataTableColumns<UserRead> = [
  { title: 'ID', key: 'id', width: 70 },
  { title: '用户名', key: 'username' },
  { title: '邮箱', key: 'email', render: (r) => r.email || '-' },
  {
    title: '超管',
    key: 'is_superadmin',
    width: 90,
    render: (r) =>
      h(NTag, { size: 'small', type: r.is_superadmin ? 'error' : 'default' }, { default: () => (r.is_superadmin ? 'Superadmin' : '普通用户') }),
  },
  {
    title: '启用状态',
    key: 'is_active',
    width: 100,
    render: (r) =>
      h(NSwitch, {
        value: r.is_active,
        onUpdateValue: (val: boolean) => void handleToggleActive(r, val),
      }),
  },
  { title: '最近登录', key: 'last_login_at', render: (r) => formatDateTime(r.last_login_at) },
  {
    title: '操作',
    key: 'actions',
    width: 100,
    render: (r) =>
      h(
        NPopconfirm,
        { onPositiveClick: () => void handleDeleteUser(r) },
        {
          default: () => `确认永久删除用户 ${r.username}？`,
          trigger: () =>
            h(
              NButton,
              { size: 'small', type: 'error', quaternary: true },
              { icon: () => h(Trash2, { size: 14 }), default: () => '删除' },
            ),
        },
      ),
  },
];

const backupColumns: DataTableColumns<BackupRecordRead> = [
  { title: '备份归档文件', key: 'filename' },
  {
    title: '大小',
    key: 'size_bytes',
    width: 120,
    render: (r) => `${(r.size_bytes / 1024).toFixed(1)} KB`,
  },
  { title: '创建时间', key: 'created_at', width: 190, render: (r) => formatDateTime(r.created_at) },
  {
    title: '操作',
    key: 'actions',
    width: 110,
    render: (r) =>
      h(
        NButton,
        { size: 'small', type: 'primary', quaternary: true, onClick: () => void handleDownloadBackup(r.filename) },
        { icon: () => h(Download, { size: 14 }), default: () => '下载' },
      ),
  },
];

const auditColumns: DataTableColumns<AuditLogRead> = [
  { title: '时间', key: 'created_at', width: 170, render: (r) => formatDateTime(r.created_at) },
  { title: '操作人', key: 'actor_username', width: 120 },
  { title: '动作', key: 'action', width: 180, render: (r) => h(NTag, { size: 'small', type: 'info' }, { default: () => r.action }) },
  { title: '项目', key: 'project_id', width: 80, render: (r) => (r.project_id ? `#${r.project_id}` : '-') },
  { title: '详情', key: 'detail', render: (r) => JSON.stringify(r.detail) },
];

onMounted(() => void loadAll());
</script>

<template>
  <div class="ap-page">
    <PageHeader
      title="系统运维控制台"
      subtitle="超级管理员专属面板：用户管理、数据库迁移状态、在线热备份、运行产物清理与全站审计。"
    >
      <template #actions>
        <NButton size="small" :loading="loading" @click="loadAll">
          <template #icon><RefreshCw :size="14" /></template>
          刷新
        </NButton>
      </template>
    </PageHeader>

    <div class="ap-surface">
      <NTabs v-model:value="activeTab" type="line" animated>
        <NTabPane name="users" tab="用户管理">
          <NSpace vertical :size="12">
            <NSpace justify="space-between" align="center" wrap>
              <NText depth="3">管理平台用户账号、停用离职账号或授予超级管理员权限。</NText>
              <NButton type="primary" size="small" @click="userModalOpen = true">
                <template #icon><Plus :size="14" /></template>
                新建用户
              </NButton>
            </NSpace>
            <NAlert v-if="sectionErrors.users" type="error" :bordered="false">
              <NSpace justify="space-between" align="center" wrap>
                <span>用户列表加载失败：{{ sectionErrors.users }}</span>
                <NButton size="tiny" :loading="sectionLoading.users" @click="retrySection('users')">
                  重试
                </NButton>
              </NSpace>
            </NAlert>
            <NDataTable :columns="userColumns" :data="users" :bordered="false" :scroll-x="720" size="small" />
          </NSpace>
        </NTabPane>

        <NTabPane name="ops" tab="在线热备份 & 产物清理">
          <NSpace vertical :size="16">
            <NGrid cols="1 m:3" :x-gap="12" :y-gap="12" responsive="screen">
              <NGi>
                <NCard size="small" title="数据库 Schema 版本">
                  <NSpace v-if="sectionErrors.migrations" vertical :size="6">
                    <NAlert type="error" :bordered="false" size="small">
                      迁移状态加载失败：{{ sectionErrors.migrations }}
                    </NAlert>
                    <NSpace justify="end">
                      <NButton
                        size="tiny"
                        :loading="sectionLoading.migrations"
                        @click="retrySection('migrations')"
                      >
                        重试
                      </NButton>
                    </NSpace>
                  </NSpace>
                  <NSpace v-else align="center" justify="space-between">
                    <NTag :type="migrations?.up_to_date ? 'success' : 'warning'" :bordered="false" class="mono-text">
                      {{ migrations?.current_version ?? '-' }} / {{ migrations?.head_version ?? '未知' }}
                    </NTag>
                    <NText depth="3">已应用 {{ migrations?.applied_count ?? 0 }} 项迁移</NText>
                  </NSpace>
                </NCard>
              </NGi>
              <NGi>
                <NCard size="small" title="SQLite 在线热备份">
                  <NSpace vertical :size="8">
                    <NText depth="3">基于 sqlite3.backup() 零停机打包 DB 与 cases/ 目录。</NText>
                    <NButton type="primary" size="small" :loading="backingUp" @click="handleCreateBackup">
                      <template #icon><DatabaseBackup :size="14" /></template>
                      立即热备份
                    </NButton>
                  </NSpace>
                </NCard>
              </NGi>
              <NGi>
                <NCard size="small" title="历史运行产物清理 (Retention)">
                  <NSpace align="center" :size="8" wrap>
                    <NInputNumber v-model:value="cleanupForm.max_days" :min="0" :max="3650" size="small" style="width: 130px">
                      <template #suffix>天</template>
                    </NInputNumber>
                    <NInputNumber v-model:value="cleanupForm.max_runs_per_suite" :min="1" :max="10000" size="small" style="width: 155px">
                      <template #suffix>条/集</template>
                    </NInputNumber>
                    <NButton type="warning" size="small" :loading="cleaning" :disabled="cleaning" @click="confirmRetentionCleanup">
                      <template #icon><ShieldAlert :size="14" /></template>
                      执行清理
                    </NButton>
                  </NSpace>
                </NCard>
              </NGi>
            </NGrid>

            <NAlert type="info" :bordered="false">
              恢复命令：<code>uv run api-pilot restore-backup &lt;archive.tar.gz&gt; --dry-run</code>（校验通过后去掉 <code>--dry-run</code> 执行还原）。恢复加密凭据需同时保管好 <code>APIPILOT_ENCRYPTION_KEY</code>（或 <code>APIPILOT_SECRET_KEY</code>）。
            </NAlert>

            <NAlert v-if="sectionErrors.backups" type="warning" :bordered="false">
              <template #header>备份列表暂不可用（已降级）</template>
              <NSpace vertical :size="8">
                <span>
                  当前实例可能位于 worker 节点且未启用共享备份存储（BACKUP_STORAGE_SHARED=false），在线备份列表暂不可用；用户、迁移、审计与 LLM 用量区块不受影响。
                </span>
                <NText depth="3" style="font-size: 12px">{{ sectionErrors.backups }}</NText>
                <NSpace>
                  <NButton
                    size="tiny"
                    :loading="sectionLoading.backups"
                    @click="retrySection('backups')"
                  >
                    重试
                  </NButton>
                </NSpace>
              </NSpace>
            </NAlert>
            <NDataTable v-else :columns="backupColumns" :data="backups" :bordered="false" :scroll-x="720" size="small" />
          </NSpace>
        </NTabPane>

        <NTabPane name="platform-audit" tab="全局审计 & LLM 账单">
          <NSpace vertical :size="16">
            <NAlert v-if="sectionErrors.usage" type="error" :bordered="false">
              <NSpace justify="space-between" align="center" wrap>
                <span>平台 LLM 用量加载失败：{{ sectionErrors.usage }}</span>
                <NButton size="tiny" :loading="sectionLoading.usage" @click="retrySection('usage')">
                  重试
                </NButton>
              </NSpace>
            </NAlert>
            <div v-if="platformUsage && !sectionErrors.usage" class="admin-kpi-grid">
              <div class="ap-kpi-card">
                <div class="ap-kpi-head"><span>全站 30 天 LLM 调用</span></div>
                <div class="ap-kpi-value">{{ platformUsage.total_calls }}</div>
              </div>
              <div class="ap-kpi-card">
                <div class="ap-kpi-head"><span>全站 30 天总 Token</span></div>
                <div class="ap-kpi-value">{{ platformUsage.total_tokens }}</div>
              </div>
              <div class="ap-kpi-card">
                <div class="ap-kpi-head"><span>今日消耗 Token</span></div>
                <div class="ap-kpi-value">{{ platformUsage.today_tokens }}</div>
              </div>
              <div class="ap-kpi-card">
                <div class="ap-kpi-head"><span>平均响应耗时</span></div>
                <div class="ap-kpi-value">{{ platformUsage.avg_latency_ms }}<span class="kpi-unit">ms</span></div>
              </div>
            </div>
            <NAlert v-if="sectionErrors.audits" type="error" :bordered="false">
              <NSpace justify="space-between" align="center" wrap>
                <span>平台审计日志加载失败：{{ sectionErrors.audits }}</span>
                <NButton size="tiny" :loading="sectionLoading.audits" @click="retrySection('audits')">
                  重试
                </NButton>
              </NSpace>
            </NAlert>
            <NDataTable :columns="auditColumns" :data="auditLogs" :bordered="false" :scroll-x="860" size="small" :pagination="{ pageSize: 15 }" />
          </NSpace>
        </NTabPane>
      </NTabs>
    </div>

    <NModal v-model:show="userModalOpen" preset="card" title="新建平台用户" style="width: 440px">
      <NForm>
        <NFormItem label="用户名">
          <NInput v-model:value="userForm.username" placeholder="至少 2 个字符" />
        </NFormItem>
        <NFormItem label="邮箱（可选）">
          <NInput v-model:value="userForm.email" placeholder="name@example.com" />
        </NFormItem>
        <NFormItem label="初始密码">
          <NInput v-model:value="userForm.password" type="password" show-password-on="click" placeholder="至少 8 位，须同时包含字母和数字" />
        </NFormItem>
        <NFormItem label="授予超级管理员权限">
          <NSwitch v-model:value="userForm.is_superadmin" />
        </NFormItem>
        <NSpace justify="end">
          <NButton @click="userModalOpen = false">取消</NButton>
          <NButton type="primary" @click="handleCreateUser">创建</NButton>
        </NSpace>
      </NForm>
    </NModal>
  </div>
</template>

<style scoped>
.admin-kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}

.kpi-unit {
  font-size: 13px;
  font-weight: 500;
  color: var(--ap-text-3);
  margin-left: 3px;
}

@media (max-width: 960px) {
  .admin-kpi-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
</style>