<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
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
  NModal,
  NPopconfirm,
  NSelect,
  NSpace,
  NSpin,
  NStatistic,
  NSwitch,
  NTabPane,
  NTabs,
  NTag,
  useMessage,
  type DataTableColumns,
  type SelectOption,
} from 'naive-ui';
import { BellRing, Pencil, Play, Plus, RefreshCw, Trash2 } from 'lucide-vue-next';
import { getProjectFlakyCases, getProjectTrends } from '@/api/analytics';
import { extractApiErrorMessage } from '@/api/client';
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
  EnvironmentRead,
  FlakyCaseItem,
  ProjectFlakyReport,
  ProjectTrendsReport,
  ScheduleRead,
  TestSuiteRead,
} from '@/api/types';
import { useProjectStore } from '@/stores/project';
import { formatDateTime } from '@/utils/format';

const route = useRoute();
const router = useRouter();
const message = useMessage();
const projectStore = useProjectStore();

const pid = computed(() => Number(route.params.pid));
const loading = ref(false);
const schedules = ref<ScheduleRead[]>([]);
const suites = ref<TestSuiteRead[]>([]);
const environments = ref<EnvironmentRead[]>([]);
const trends = ref<ProjectTrendsReport | null>(null);
const flaky = ref<ProjectFlakyReport | null>(null);
const trendDays = ref(30);

const modalVisible = ref(false);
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
  testingNotify.value = true;
  try {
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
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    testingNotify.value = false;
  }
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

async function loadAll(): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) return;
  loading.value = true;
  try {
    const [schedRes, suiteRes, envRes, trendRes, flakyRes] = await Promise.all([
      listProjectSchedules(pid.value),
      listSuitesPaged(pid.value, { limit: 500, offset: 0 }),
      listEnvironments(pid.value),
      getProjectTrends(pid.value, { days: trendDays.value }),
      getProjectFlakyCases(pid.value),
    ]);
    schedules.value = schedRes;
    suites.value = suiteRes.items;
    environments.value = envRes;
    trends.value = trendRes;
    flaky.value = flakyRes;
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    loading.value = false;
  }
}

async function handleSaveSchedule(): Promise<void> {
  if (!form.name.trim() || !form.suite_id || !form.env_id) {
    message.warning('请完整填写任务名称、测试集与运行环境');
    return;
  }
  const finalWebhook = form.notify_webhook_url.trim()
    ? syncNotifyFragment(form.notify_webhook_url, notifyOnlyOnFail.value)
    : null;
  saving.value = true;
  try {
    if (editingScheduleId.value !== null) {
      await updateProjectSchedule(editingScheduleId.value, {
        name: form.name.trim(),
        suite_id: form.suite_id,
        env_id: form.env_id,
        cron_expr: form.cron_expr.trim(),
        timezone: form.timezone.trim() || 'UTC',
        enabled: form.enabled,
        notify_webhook_url: finalWebhook,
      });
      message.success('定时回归任务已更新');
    } else {
      await createProjectSchedule(pid.value, {
        name: form.name.trim(),
        suite_id: form.suite_id,
        env_id: form.env_id,
        cron_expr: form.cron_expr.trim(),
        timezone: form.timezone.trim() || 'UTC',
        enabled: form.enabled,
        notify_webhook_url: finalWebhook,
      });
      message.success('定时回归任务已创建');
    }
    modalVisible.value = false;
    await loadAll();
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    saving.value = false;
  }
}

async function handleToggleSchedule(row: ScheduleRead, enabled: boolean): Promise<void> {
  try {
    await updateProjectSchedule(row.id, { enabled });
    message.success(enabled ? '已启用定时任务' : '已暂停定时任务');
    await loadAll();
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  }
}

async function handleTriggerNow(row: ScheduleRead): Promise<void> {
  try {
    const res = await triggerScheduleNow(row.id);
    message.success(`已触发回归 Run #${res.run_id}`);
    void router.push(`/projects/${pid.value}/runs/${res.run_id}`);
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  }
}

async function handleDeleteSchedule(sid: number): Promise<void> {
  try {
    await deleteProjectSchedule(sid);
    message.success('定时任务已删除');
    await loadAll();
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  }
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
    fixed: 'right',
    render: (row) =>
      h(NSpace, { size: 6 }, () => [
        h(
          NButton,
          { size: 'tiny', type: 'primary', secondary: true, onClick: () => void handleTriggerNow(row) },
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
  void loadAll();
});

onMounted(() => {
  void loadAll();
});
</script>

<template>
  <NSpin :show="loading">
    <NSpace vertical :size="16">
      <NCard title="质量运营与定时回归中心">
        <template #header-extra>
          <NSpace :size="8">
            <NButton size="small" type="primary" @click="openCreateModal">
              <template #icon><Plus :size="14" /></template>
              新建定时回归
            </NButton>
            <NButton size="small" @click="loadAll">
              <template #icon><RefreshCw :size="14" /></template>
              刷新
            </NButton>
          </NSpace>
        </template>

        <NGrid cols="2 m:4" :x-gap="12" :y-gap="12" responsive="screen">
          <NGi>
            <NCard size="small" embedded>
              <NStatistic label="近 30 天运行批次" :value="trends?.total_runs ?? 0" />
            </NCard>
          </NGi>
          <NGi>
            <NCard size="small" embedded>
              <NStatistic label="整体通过率" :value="`${trends?.overall_pass_rate ?? 0}%`" />
            </NCard>
          </NGi>
          <NGi>
            <NCard size="small" embedded>
              <NStatistic label="Flaky 不稳定用例" :value="flaky?.flaky_count ?? 0" />
            </NCard>
          </NGi>
          <NGi>
            <NCard size="small" embedded>
              <NStatistic label="活跃定时任务" :value="schedules.filter((s) => s.enabled).length" />
            </NCard>
          </NGi>
        </NGrid>
      </NCard>

      <NCard>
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
      </NCard>
    </NSpace>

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
