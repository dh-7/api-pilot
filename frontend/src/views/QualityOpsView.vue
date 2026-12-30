<script lang="ts">
import { ref as vueRef } from 'vue';
import { extractApiErrorMessage } from '@/api/client';
import type {
  EnvironmentRead as EnvironmentRecord,
  ProjectFlakyReport as ProjectFlakyReportRecord,
  ProjectTrendsReport as ProjectTrendsReportRecord,
  ScheduleRead as ScheduleRecord,
  TestSuiteRead as TestSuiteRecord,
} from '@/api/types';

export interface QualityOpsNotify {
  success?: (message: string) => void;
  error?: (message: string) => void;
}

export interface QualityOpsScheduleRow {
  id: number;
  project_id?: number;
}

export interface QualityOpsGuardDeps {
  getPid: () => number;
  getTrendDays?: () => number;
  listSchedules: (pid: number) => Promise<ScheduleRecord[]>;
  listSuites: (
    pid: number,
    options: { limit: number; offset: number },
  ) => Promise<{ items: TestSuiteRecord[] }>;
  listEnvironments: (pid: number) => Promise<EnvironmentRecord[]>;
  getTrends: (
    pid: number,
    params: { days: number },
  ) => Promise<ProjectTrendsReportRecord>;
  getFlakyCases: (pid: number) => Promise<ProjectFlakyReportRecord>;
  triggerScheduleNow: (scheduleId: number) => Promise<{ run_id: number }>;
  updateSchedule: (scheduleId: number, payload: { enabled: boolean }) => Promise<unknown>;
  notify?: QualityOpsNotify;
  onTriggered?: (runId: number) => void;
}

/**
 * 质量运营视图状态守卫：切换项目立即清空旧任务/套件/环境/趋势/Flaky 列表并作废在途加载；
 * 触发与启停均按 scheduleId 加在途锁，阻止双击重放与并发切换。
 */
export function createQualityOpsGuard(deps: QualityOpsGuardDeps) {
  let loadSeq = 0;
  const loading = vueRef(false);
  const schedules = vueRef<ScheduleRecord[]>([]);
  const suites = vueRef<TestSuiteRecord[]>([]);
  const environments = vueRef<EnvironmentRecord[]>([]);
  const trends = vueRef<ProjectTrendsReportRecord | null>(null);
  const flaky = vueRef<ProjectFlakyReportRecord | null>(null);
  const modalVisible = vueRef(false);
  const triggeringIds = vueRef<Set<number>>(new Set());
  const togglingIds = vueRef<Set<number>>(new Set());

  function resetForProjectChange(): void {
    loadSeq += 1;
    loading.value = false;
    schedules.value = [];
    suites.value = [];
    environments.value = [];
    trends.value = null;
    flaky.value = null;
    modalVisible.value = false;
    triggeringIds.value = new Set();
    togglingIds.value = new Set();
  }

  async function loadAll(): Promise<void> {
    const reqPid = deps.getPid();
    if (!Number.isInteger(reqPid) || reqPid <= 0) return;
    const seq = ++loadSeq;
    const isStale = (): boolean => seq !== loadSeq || deps.getPid() !== reqPid;
    loading.value = true;
    try {
      const days = deps.getTrendDays?.() ?? 30;
      const [schedRes, suiteRes, envRes, trendRes, flakyRes] = await Promise.all([
        deps.listSchedules(reqPid),
        deps.listSuites(reqPid, { limit: 500, offset: 0 }),
        deps.listEnvironments(reqPid),
        deps.getTrends(reqPid, { days }),
        deps.getFlakyCases(reqPid),
      ]);
      if (isStale()) return;
      schedules.value = schedRes;
      suites.value = suiteRes.items;
      environments.value = envRes;
      trends.value = trendRes;
      flaky.value = flakyRes;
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

  async function handleToggleSchedule(
    row: QualityOpsScheduleRow,
    enabled: boolean,
  ): Promise<boolean> {
    const currentPid = deps.getPid();
    if (row.project_id !== undefined && row.project_id !== currentPid) return false;
    if (togglingIds.value.has(row.id)) return false;
    togglingIds.value.add(row.id);
    try {
      await deps.updateSchedule(row.id, { enabled });
      if (deps.getPid() !== currentPid) return false;
      deps.notify?.success?.(enabled ? '已启用定时任务' : '已暂停定时任务');
      await loadAll();
      return deps.getPid() === currentPid;
    } catch (error) {
      if (deps.getPid() === currentPid) deps.notify?.error?.(extractApiErrorMessage(error));
      return false;
    } finally {
      togglingIds.value.delete(row.id);
    }
  }

  async function handleTriggerNow(row: QualityOpsScheduleRow): Promise<boolean> {
    const currentPid = deps.getPid();
    if (row.project_id !== undefined && row.project_id !== currentPid) return false;
    if (triggeringIds.value.has(row.id)) return false;
    triggeringIds.value.add(row.id);
    try {
      const res = await deps.triggerScheduleNow(row.id);
      if (deps.getPid() !== currentPid) return false;
      deps.notify?.success?.(`已触发回归 Run #${res.run_id}`);
      deps.onTriggered?.(res.run_id);
      return true;
    } catch (error) {
      if (deps.getPid() === currentPid) deps.notify?.error?.(extractApiErrorMessage(error));
      return false;
    } finally {
      triggeringIds.value.delete(row.id);
    }
  }

  return {
    loading,
    schedules,
    suites,
    environments,
    trends,
    flaky,
    modalVisible,
    triggeringIds,
    togglingIds,
    loadAll,
    resetForProjectChange,
    handleProjectChange,
    handleToggleSchedule,
    handleTriggerNow,
  };
}
</script>

<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  NAlert,
  NButton,
  NDataTable,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NPopconfirm,
  NSelect,
  NSpace,
  NSpin,
  NSwitch,
  NTabPane,
  NTabs,
  NTag,
  useMessage,
  type DataTableColumns,
  type SelectOption,
} from 'naive-ui';
import { Activity, AlertTriangle, BellRing, Clock, Pencil, Play, Plus, RefreshCw, Trash2 } from 'lucide-vue-next';
import { getProjectFlakyCases, getProjectTrends } from '@/api/analytics';
import { useAsyncAction } from '@/composables/useAsyncAction';
import { useWindowWidth } from '@/composables/useWindowWidth';
import { listEnvironments } from '@/api/environments';
import {
  createProjectSchedule,
  deleteProjectSchedule,
  listProjectSchedules,
  testScheduleNotify,
  triggerScheduleNow,
  updateProjectSchedule,
} from '@/api/schedules';
import { listSuitesPaged } from '@/api/suites';
import type {
  DailyTrendBucket,
  FlakyCaseItem,
  ScheduleRead,
} from '@/api/types';
import PageHeader from '@/components/common/PageHeader.vue';
import { useProjectStore } from '@/stores/project';
import { formatDateTime } from '@/utils/format';

const route = useRoute();
const router = useRouter();
const message = useMessage();
const { runAction } = useAsyncAction(message);
const projectStore = useProjectStore();
const windowWidth = useWindowWidth();
const isActionsFixed = computed(() => windowWidth.value >= 768);

const pid = computed(() => Number(route.params.pid));
const trendDays = ref(30);

const {
  loading,
  schedules,
  suites,
  environments,
  trends,
  flaky,
  modalVisible,
  triggeringIds,
  togglingIds,
  loadAll,
  handleProjectChange,
  handleToggleSchedule,
  handleTriggerNow,
} = createQualityOpsGuard({
  getPid: () => pid.value,
  getTrendDays: () => trendDays.value,
  listSchedules: listProjectSchedules,
  listSuites: listSuitesPaged,
  listEnvironments,
  getTrends: getProjectTrends,
  getFlakyCases: getProjectFlakyCases,
  triggerScheduleNow,
  updateSchedule: updateProjectSchedule,
  notify: {
    success: (msg) => message.success(msg),
    error: (msg) => message.error(msg),
  },
  onTriggered: (runId) => {
    void router.push(`/projects/${pid.value}/runs/${runId}`);
  },
});

const saving = ref(false);
const testingNotify = ref(false);
const editingScheduleId = ref<number | null>(null);
const notifyOnlyOnFail = ref(false);
const form = reactive({
  name: '',
  suite_id: null as number | null,
  env_id: null as number | null,
  cron_expr: '0 2 * * *',
  enabled: true,
  timezone: 'Asia/Shanghai',
  notify_webhook_url: '',
});

const detectedNotifyChannel = computed<'feishu' | 'dingtalk' | 'wecom' | 'generic' | null>(() => {
  const raw = form.notify_webhook_url.trim();
  if (!raw) return null;
  try {
    const u = new URL(raw);
    const fragParams = new URLSearchParams(u.hash.replace(/^#/, ''));
    const fmt = (fragParams.get('format') || '').toLowerCase();
    if (fmt === 'feishu' || fmt === 'dingtalk' || fmt === 'wecom' || fmt === 'generic') {
      return fmt;
    }
    const host = u.hostname.toLowerCase();
    if (host.includes('feishu.cn') || host.includes('larksuite.com')) return 'feishu';
    if (host.includes('dingtalk.com')) return 'dingtalk';
    if (host.includes('weixin.qq.com')) return 'wecom';
    return 'generic';
  } catch {
    return null;
  }
});

const notifyChannelLabel = computed(() => {
  switch (detectedNotifyChannel.value) {
    case 'feishu':
      return '飞书卡片';
    case 'dingtalk':
      return '钉钉 Markdown';
    case 'wecom':
      return '企业微信 Markdown';
    case 'generic':
      return '通用 Webhook JSON';
    default:
      return '';
  }
});

function syncNotifyFragment(rawUrl: string, onlyFail: boolean): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return '';
  const [base, hash = ''] = trimmed.split('#', 2);
  const params = new URLSearchParams(hash);
  if (onlyFail) {
    params.set('on', 'fail');
  } else {
    params.delete('on');
  }
  const qs = params.toString();
  return qs ? `${base}#${qs}` : base;
}

function handleOnlyFailToggle(val: boolean): void {
  notifyOnlyOnFail.value = val;
  if (form.notify_webhook_url.trim()) {
    form.notify_webhook_url = syncNotifyFragment(form.notify_webhook_url, val);
  }
}

function openCreateModal(): void {
  editingScheduleId.value = null;
  form.name = '';
  form.suite_id = suites.value[0]?.id ?? null;
  form.env_id = projectStore.activeEnvId ?? environments.value[0]?.id ?? null;
  form.cron_expr = '0 2 * * *';
  form.timezone = 'Asia/Shanghai';
  form.enabled = true;
  form.notify_webhook_url = '';
  notifyOnlyOnFail.value = false;
  modalVisible.value = true;
}

function openEditModal(row: ScheduleRead): void {
  editingScheduleId.value = row.id;
  form.name = row.name;
  form.suite_id = row.suite_id;
  form.env_id = row.env_id;
  form.cron_expr = row.cron_expr;
  form.timezone = row.timezone || 'UTC';
  form.enabled = row.enabled;
  const rawUrl = row.notify_webhook_url || '';
  form.notify_webhook_url = rawUrl;
  const hash = rawUrl.includes('#') ? rawUrl.split('#', 2)[1] : '';
  notifyOnlyOnFail.value = new URLSearchParams(hash).get('on') === 'fail';
  modalVisible.value = true;
}

async function handleTestNotify(): Promise<void> {
  const url = form.notify_webhook_url.trim();
  if (!url && !editingScheduleId.value) {
    message.warning('请先填写结果通知 Webhook URL');
    return;
  }
  await runAction(
    async () => {
      const payload = url
        ? { webhook_url: syncNotifyFragment(url, notifyOnlyOnFail.value) }
        : { schedule_id: editingScheduleId.value };
      const res = await testScheduleNotify(pid.value, payload);
      if (res.ok) {
        message.success(`测试通知已送达（渠道：${res.channel}，HTTP ${res.http_status ?? 200}）`);
      } else {
        message.error(
          `测试通知失败（渠道：${res.channel}，错误码：${res.provider_code ?? '-'}）：${res.error_summary ?? '未知错误'}`,
        );
      }
    },
    { loadingRef: testingNotify },
  );
}

const timezoneOptions: SelectOption[] = [
  { label: 'Asia/Shanghai (北京时间)', value: 'Asia/Shanghai' },
  { label: 'UTC (标准协调时)', value: 'UTC' },
  { label: 'America/New_York (美东)', value: 'America/New_York' },
  { label: 'Europe/London (伦敦)', value: 'Europe/London' },
  { label: 'Asia/Tokyo (东京)', value: 'Asia/Tokyo' },
];

const suiteMap = computed<Record<number, string>>(() =>
  Object.fromEntries(suites.value.map((s) => [s.id, s.name])),
);
const envMap = computed<Record<number, string>>(() =>
  Object.fromEntries(environments.value.map((e) => [e.id, e.name])),
);
const suiteOptions = computed<SelectOption[]>(() =>
  suites.value.map((s) => ({ label: s.name, value: s.id })),
);
const envOptions = computed<SelectOption[]>(() =>
  environments.value.map((e) => ({ label: `${e.name} (${e.base_url})`, value: e.id })),
);

async function handleSaveSchedule(): Promise<void> {
  if (!form.name.trim() || !form.suite_id || !form.env_id) {
    message.warning('请完整填写任务名称、测试集与运行环境');
    return;
  }
  const payload = {
    name: form.name.trim(),
    suite_id: form.suite_id,
    env_id: form.env_id,
    cron_expr: form.cron_expr.trim(),
    timezone: form.timezone.trim() || 'UTC',
    enabled: form.enabled,
    notify_webhook_url: form.notify_webhook_url.trim()
      ? syncNotifyFragment(form.notify_webhook_url, notifyOnlyOnFail.value)
      : null,
  };
  await runAction(
    async () => {
      if (editingScheduleId.value !== null) {
        await updateProjectSchedule(editingScheduleId.value, payload);
        message.success('定时回归任务已更新');
      } else {
        await createProjectSchedule(pid.value, payload);
        message.success('定时回归任务已创建');
      }
      modalVisible.value = false;
      await loadAll();
    },
    { loadingRef: saving },
  );
}

async function handleDeleteSchedule(sid: number): Promise<void> {
  await runAction(
    async () => {
      await deleteProjectSchedule(sid);
      await loadAll();
    },
    { successMessage: '定时任务已删除' },
  );
}

const scheduleColumns = computed<DataTableColumns<ScheduleRead>>(() => [
  { title: '名称', key: 'name', width: 170 },
  {
    title: '测试集',
    key: 'suite_id',
    render: (row) => suiteMap.value[row.suite_id] ?? `Suite #${row.suite_id}`,
  },
  {
    title: '环境',
    key: 'env_id',
    width: 140,
    render: (row) => envMap.value[row.env_id] ?? `Env #${row.env_id}`,
  },
  {
    title: 'Cron / 时区',
    key: 'cron_expr',
    width: 170,
    render: (row) =>
      h('span', { class: 'mono-text' }, `${row.cron_expr} (${row.timezone || 'UTC'})`),
  },
  {
    title: '启用',
    key: 'enabled',
    width: 80,
    render: (row) =>
      h(NSwitch, {
        value: row.enabled,
        size: 'small',
        loading: togglingIds.value.has(row.id),
        disabled: togglingIds.value.has(row.id),
        onUpdateValue: (val: boolean) => void handleToggleSchedule(row, val),
      }),
  },
  {
    title: '下次执行',
    key: 'next_run_at',
    width: 165,
    render: (row) => formatDateTime(row.next_run_at),
  },
  {
    title: '操作',
    key: 'actions',
    width: 210,
    fixed: isActionsFixed.value ? 'right' : undefined,
    render: (row) =>
      h(NSpace, { size: 6 }, () => [
        h(
          NButton,
          {
            size: 'tiny',
            type: 'primary',
            secondary: true,
            loading: triggeringIds.value.has(row.id),
            disabled: triggeringIds.value.has(row.id),
            onClick: () => void handleTriggerNow(row),
          },
          { icon: () => h(Play, { size: 12 }), default: () => '触发' },
        ),
        h(
          NButton,
          { size: 'tiny', secondary: true, onClick: () => openEditModal(row) },
          { icon: () => h(Pencil, { size: 12 }), default: () => '编辑' },
        ),
        h(
          NPopconfirm,
          { onPositiveClick: () => void handleDeleteSchedule(row.id) },
          {
            trigger: () =>
              h(
                NButton,
                { size: 'tiny', type: 'error', quaternary: true },
                { icon: () => h(Trash2, { size: 12 }), default: () => '删除' },
              ),
            default: () => '确认删除该定时回归任务？',
          },
        ),
      ]),
  },
]);

const dailyColumns: DataTableColumns<DailyTrendBucket> = [
  { title: '日期', key: 'date', width: 120 },
  { title: '批次数', key: 'run_count', width: 85 },
  { title: '通过 / 总用例', key: 'passed_cases', render: (r) => `${r.passed_cases} / ${r.total_cases}` },
  { title: '失败', key: 'failed_cases', width: 80 },
  { title: '跳过', key: 'skipped_cases', width: 80 },
  {
    title: '通过率',
    key: 'pass_rate',
    width: 100,
    render: (r) =>
      h(
        NTag,
        { type: r.pass_rate >= 90 ? 'success' : r.pass_rate >= 70 ? 'warning' : 'error', size: 'small' },
        () => `${r.pass_rate}%`,
      ),
  },
  { title: '平均耗时', key: 'avg_duration_ms', width: 110, render: (r) => `${r.avg_duration_ms} ms` },
];

const flakyColumns: DataTableColumns<FlakyCaseItem> = [
  { title: '用例名称', key: 'case_name', ellipsis: { tooltip: true } },
  {
    title: '稳定度',
    key: 'stability',
    width: 95,
    render: (r) =>
      h(
        NTag,
        {
          type: r.stability === 'flaky' ? 'error' : r.stability === 'watch' ? 'warning' : 'success',
          size: 'small',
        },
        () => (r.stability === 'flaky' ? 'Flaky' : r.stability === 'watch' ? '观察' : '稳定'),
      ),
  },
  { title: 'Flaky 评分', key: 'flaky_score', width: 100 },
  { title: '样本数', key: 'executions', width: 80 },
  { title: '状态翻转', key: 'transitions', width: 90 },
  { title: '重试恢复', key: 'retry_recovered_count', width: 90 },
  {
    title: '近期轨迹',
    key: 'recent_statuses',
    width: 220,
    render: (r) =>
      h(
        NSpace,
        { size: 4 },
        () =>
          r.recent_statuses.map((st) =>
            h(
              NTag,
              {
                size: 'tiny',
                type: st === 'passed' ? 'success' : st === 'skipped' ? 'default' : 'error',
              },
              () => (st === 'passed' ? 'P' : st === 'skipped' ? 'S' : 'F'),
            ),
          ),
      ),
  },
];

watch(pid, () => {
  void handleProjectChange();
});

onMounted(() => {
  void loadAll();
});
</script>

<template>
  <NSpin :show="loading">
    <div class="ap-page">
      <PageHeader
        title="质量运营与定时回归"
        subtitle="编排 Cron 定时回归与飞书 / 钉钉 / 企业微信通知，追踪近 30 天通过率趋势与 Flaky 不稳定用例。"
      >
        <template #actions>
          <NButton
            size="small"
            quaternary
            :loading="loading"
            aria-label="刷新质量运营数据"
            title="刷新"
            @click="loadAll"
          >
            <template #icon><RefreshCw :size="14" /></template>
          </NButton>
          <NButton size="small" type="primary" @click="openCreateModal">
            <template #icon><Plus :size="14" /></template>
            新建定时回归
          </NButton>
        </template>
      </PageHeader>

      <div class="ops-kpi-grid">
        <div class="ap-kpi-card">
          <div class="ap-kpi-head">
            <span>近 30 天运行批次</span>
            <span class="ap-kpi-icon is-accent"><Activity :size="15" /></span>
          </div>
          <div class="ap-kpi-value">{{ trends?.total_runs ?? 0 }}</div>
        </div>
        <div class="ap-kpi-card">
          <div class="ap-kpi-head">
            <span>整体通过率</span>
            <span class="ap-kpi-icon is-success"><Activity :size="15" /></span>
          </div>
          <div class="ap-kpi-value">{{ trends?.overall_pass_rate ?? 0 }}%</div>
        </div>
        <div class="ap-kpi-card">
          <div class="ap-kpi-head">
            <span>Flaky 不稳定用例</span>
            <span class="ap-kpi-icon" :class="(flaky?.flaky_count ?? 0) > 0 ? 'is-warning' : ''">
              <AlertTriangle :size="15" />
            </span>
          </div>
          <div class="ap-kpi-value">{{ flaky?.flaky_count ?? 0 }}</div>
        </div>
        <div class="ap-kpi-card">
          <div class="ap-kpi-head">
            <span>活跃定时任务</span>
            <span class="ap-kpi-icon is-accent"><Clock :size="15" /></span>
          </div>
          <div class="ap-kpi-value">{{ schedules.filter((s) => s.enabled).length }}</div>
        </div>
      </div>

      <div class="ap-surface">
        <NTabs type="line">
          <NTabPane name="schedules" tab="定时回归调度">
            <NAlert type="info" style="margin-bottom: 12px">
              内置轻量化单机 5 段 Cron 调度器（支持 IANA 时区与夏令时校准、<code>ENABLE_SCHEDULER=true</code> 后台常驻，自带防重入锁与 SSRF 通知防护）。
            </NAlert>
            <NDataTable
              :columns="scheduleColumns"
              :data="schedules"
              :row-key="(r: ScheduleRead) => r.id"
              :scroll-x="880"
              size="small"
            />
          </NTabPane>

          <NTabPane name="trends" tab="执行趋势分析">
            <NDataTable
              :columns="dailyColumns"
              :data="trends?.daily ?? []"
              :row-key="(r: DailyTrendBucket) => r.date"
              :scroll-x="720"
              size="small"
            />
          </NTabPane>

          <NTabPane name="flaky" tab="Flaky 不稳定用例雷达">
            <NDataTable
              :columns="flakyColumns"
              :data="flaky?.cases ?? []"
              :row-key="(r: FlakyCaseItem) => `${r.case_id ?? 'x'}-${r.case_name}`"
              :scroll-x="820"
              size="small"
            />
          </NTabPane>
        </NTabs>
      </div>
    </div>

    <NModal
      v-model:show="modalVisible"
      preset="card"
      :title="editingScheduleId !== null ? '编辑定时回归任务' : '新建定时回归任务'"
      style="width: 540px; max-width: 95vw"
    >
      <NForm label-placement="top" size="small">
        <NFormItem label="任务名称" required>
          <NInput v-model:value="form.name" placeholder="例如：每日凌晨核心回归" />
        </NFormItem>
        <NFormItem label="目标测试集" required>
          <NSelect v-model:value="form.suite_id" :options="suiteOptions" placeholder="选择测试集" />
        </NFormItem>
        <NFormItem label="目标运行环境" required>
          <NSelect v-model:value="form.env_id" :options="envOptions" placeholder="选择环境" />
        </NFormItem>
        <NFormItem label="5 段 Cron 表达式（分 时 日 月 周）" required>
          <NInput v-model:value="form.cron_expr" class="mono-text" placeholder="*/30 * * * *" />
        </NFormItem>
        <NFormItem label="调度时区 (IANA Timezone)">
          <NSelect
            v-model:value="form.timezone"
            filterable
            tag
            :options="timezoneOptions"
            placeholder="例如 Asia/Shanghai 或 UTC"
          />
        </NFormItem>
        <NFormItem label="结果通知 Webhook URL（可选，自动识别飞书 / 钉钉 / 企业微信）">
          <NSpace vertical :size="6" style="width: 100%">
            <NSpace :size="8" style="width: 100%" :wrap="false">
              <NInput
                v-model:value="form.notify_webhook_url"
                placeholder="https://open.feishu.cn/open-apis/bot/v2/hook/..."
              />
              <NButton
                size="small"
                secondary
                :loading="testingNotify"
                @click="handleTestNotify"
              >
                <template #icon><BellRing :size="13" /></template>
                测试推送
              </NButton>
            </NSpace>
            <NSpace align="center" :size="8" wrap>
              <NTag v-if="detectedNotifyChannel" size="tiny" type="info">
                已识别：{{ notifyChannelLabel }}
              </NTag>
              <NSwitch
                :value="notifyOnlyOnFail"
                size="small"
                @update:value="handleOnlyFailToggle"
              />
              <span style="font-size: 12px; opacity: 0.75">仅失败或异常时推送</span>
            </NSpace>
            <span v-if="detectedNotifyChannel === 'dingtalk'" style="font-size: 12px; opacity: 0.72">
              钉钉自定义机器人请启用「自定义关键词：ApiPilot」或 IP 白名单（暂不支持加签密钥入库）。
            </span>
          </NSpace>
        </NFormItem>
        <NFormItem label="立即启用">
          <NSwitch v-model:value="form.enabled" />
        </NFormItem>
      </NForm>
      <template #footer>
        <NSpace justify="end">
          <NButton @click="modalVisible = false">取消</NButton>
          <NButton type="primary" :loading="saving" @click="handleSaveSchedule">
            {{ editingScheduleId !== null ? '保存修改' : '创建' }}
          </NButton>
        </NSpace>
      </template>
    </NModal>
  </NSpin>
</template>

<style scoped>
.ops-kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}

@media (max-width: 960px) {
  .ops-kpi-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 560px) {
  .ops-kpi-grid {
    grid-template-columns: 1fr;
  }
}
</style>
