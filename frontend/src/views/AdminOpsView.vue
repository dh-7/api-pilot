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
  NStatistic,
  NSwitch,
  NTabPane,
  NTabs,
  NTag,
  NText,
  useMessage,
  type DataTableColumns,
} from 'naive-ui';
import { DatabaseBackup, Download, Plus, RefreshCw, ShieldAlert, Trash2, Wrench } from 'lucide-vue-next';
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
import { extractApiErrorMessage } from '@/api/client';
import type {
  AuditLogRead,
  BackupRecordRead,
  MigrationStatusResponse,
  ProjectLLMUsageSummary,
  UserRead,
} from '@/api/types';
import { formatDateTime } from '@/utils/format';

const message = useMessage();
const loading = ref(false);
const activeTab = ref('users');

const users = ref<UserRead[]>([]);
const migrations = ref<MigrationStatusResponse | null>(null);
const backups = ref<BackupRecordRead[]>([]);
const auditLogs = ref<AuditLogRead[]>([]);
const platformUsage = ref<ProjectLLMUsageSummary | null>(null);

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

async function loadAll(): Promise<void> {
  loading.value = true;
  try {
    const [uList, mig, bakList, audits, usage] = await Promise.all([
      listUsers(),
      fetchMigrationStatus(),
      listBackups(),
      listPlatformAuditLogs(100),
      fetchPlatformLlmUsage(30),
    ]);
    users.value = uList;
    migrations.value = mig;
    backups.value = bakList;
    auditLogs.value = audits;
    platformUsage.value = usage;
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    loading.value = false;
  }
}

async function handleCreateUser(): Promise<void> {
  if (!userForm.username.trim() || userForm.password.length < 6) {
    message.warning('用户名不能为空且密码不少于 6 位');
    return;
  }
  try {
    await createUser({
      username: userForm.username.trim(),
      email: userForm.email.trim() || null,
      password: userForm.password,
      is_superadmin: userForm.is_superadmin,
    });
    message.success('用户已创建');
    userModalOpen.value = false;
    userForm.username = '';
    userForm.email = '';
    userForm.password = '';
    userForm.is_superadmin = false;
    await loadAll();
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  }
}

async function handleToggleActive(row: UserRead, active: boolean): Promise<void> {
  try {
    await updateUser(row.id, { is_active: active });
    message.success(`用户 ${row.username} 已${active ? '启用' : '停用'}`);
    await loadAll();
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  }
}

async function handleDeleteUser(row: UserRead): Promise<void> {
  try {
    await deleteUser(row.id);
    message.success(`已删除用户 ${row.username}`);
    await loadAll();
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  }
}

async function handleCreateBackup(): Promise<void> {
  backingUp.value = true;
  try {
    const rec = await createBackup();
    message.success(`在线热备份创建成功：${rec.filename}`);
    await loadAll();
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    backingUp.value = false;
  }
}

async function handleDownloadBackup(filename: string): Promise<void> {
  try {
    const blob = await downloadBackupBlob(filename);
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  }
}

async function handleRetentionCleanup(): Promise<void> {
  cleaning.value = true;
  try {
    const res = await runRetentionCleanup({
      max_days: cleanupForm.max_days,
      max_runs_per_suite: cleanupForm.max_runs_per_suite,
    });
    message.success(
      `清理完成：移除 ${res.deleted_runs} 条批次、${res.deleted_run_dirs} 个运行目录、` +
        `${res.deleted_audit_logs ?? 0} 条审计日志与 ${res.deleted_llm_usage_logs ?? 0} 条 LLM 记录`,
    );
    await loadAll();
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    cleaning.value = false;
  }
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
  <NSpace vertical :size="16">
    <NCard :bordered="true">
      <template #header>
        <NSpace align="center" :size="8">
          <Wrench :size="18" />
          <span>系统运维与超级管理员控制台</span>
        </NSpace>
      </template>
      <template #header-extra>
        <NButton size="small" :loading="loading" @click="loadAll">
          <template #icon><RefreshCw :size="14" /></template>
          刷新
        </NButton>
      </template>

      <NTabs v-model:value="activeTab" type="line" animated>
        <NTabPane name="users" tab="用户管理">
          <NSpace vertical :size="12">
            <NSpace justify="space-between" align="center">
              <NText depth="3">管理平台用户账号、停用离职账号或授予超级管理员权限。</NText>
              <NButton type="primary" size="small" @click="userModalOpen = true">
                <template #icon><Plus :size="14" /></template>
                新建用户
              </NButton>
            </NSpace>
            <NDataTable :columns="userColumns" :data="users" :bordered="false" size="small" />
          </NSpace>
        </NTabPane>

        <NTabPane name="ops" tab="在线热备份 & 产物清理">
          <NSpace vertical :size="16">
            <NGrid :cols="3" :x-gap="12" :y-gap="12" responsive="screen">
              <NGi>
                <NCard size="small" title="数据库 Schema 版本">
                  <NSpace align="center" justify="space-between">
                    <NTag :type="migrations?.up_to_date ? 'success' : 'warning'">
                      {{ migrations?.current_version ?? 'N/A' }} / {{ migrations?.head_version ?? 'V007' }}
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
                    <NButton type="warning" size="small" :loading="cleaning" @click="handleRetentionCleanup">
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

            <NDataTable :columns="backupColumns" :data="backups" :bordered="false" size="small" />
          </NSpace>
        </NTabPane>

        <NTabPane name="platform-audit" tab="全局审计 & LLM 账单">
          <NSpace vertical :size="16">
            <NGrid v-if="platformUsage" :cols="4" :x-gap="12" :y-gap="12" responsive="screen">
              <NGi><NCard size="small"><NStatistic label="全站 30 天 LLM 调用" :value="platformUsage.total_calls" /></NCard></NGi>
              <NGi><NCard size="small"><NStatistic label="全站 30 天总 Token" :value="platformUsage.total_tokens" /></NCard></NGi>
              <NGi><NCard size="small"><NStatistic label="今日消耗 Token" :value="platformUsage.today_tokens" /></NCard></NGi>
              <NGi><NCard size="small"><NStatistic label="平均响应耗时 (ms)" :value="platformUsage.avg_latency_ms" /></NCard></NGi>
            </NGrid>
            <NDataTable :columns="auditColumns" :data="auditLogs" :bordered="false" size="small" :pagination="{ pageSize: 15 }" />
          </NSpace>
        </NTabPane>
      </NTabs>
    </NCard>

    <NModal v-model:show="userModalOpen" preset="card" title="新建平台用户" style="width: 440px">
      <NForm>
        <NFormItem label="用户名">
          <NInput v-model:value="userForm.username" placeholder="至少 2 位字符" />
        </NFormItem>
        <NFormItem label="邮箱（可选）">
          <NInput v-model:value="userForm.email" placeholder="name@example.com" />
        </NFormItem>
        <NFormItem label="初始密码">
          <NInput v-model:value="userForm.password" type="password" show-password-on="click" placeholder="至少 6 位密码" />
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
  </NSpace>
</template>