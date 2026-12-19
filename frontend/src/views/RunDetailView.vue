<script setup lang="ts">
import { computed, h, onMounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NDrawer,
  NDrawerContent,
  NGi,
  NGrid,
  NProgress,
  NRadioButton,
  NRadioGroup,
  NSelect,
  NSpace,
  NSpin,
  NStatistic,
  NSwitch,
  NTag,
  useMessage,
  type DataTableColumns,
  type SelectOption,
} from 'naive-ui';
import { ArrowLeft, Download, RefreshCw, RotateCcw, Sparkles, Square } from 'lucide-vue-next';
import { extractApiErrorMessage } from '@/api/client';
import { listEnvironments } from '@/api/environments';
import { listLlmConfigs } from '@/api/llmConfigs';
import {
  applyRepairProposal,
  createRepairProposal,
  listCaseRepairProposals,
  listCaseRevisions,
  rejectRepairProposal,
  rollbackCaseToVersion,
  verifyRepairProposal,
} from '@/api/repairs';
import {
  cancelRun,
  compareRun,
  diagnoseCaseResult,
  diagnoseRunFailedCasesAsync,
  fetchRunHtmlReport,
  fetchRunJunitXml,
  getCaseResultDetail,
  listRunCaseResults,
  rerunIncompleteRun,
} from '@/api/runs';
import type {
  AssertionResultItem,
  CaseResultRead,
  CaseRevisionRead,
  EnvironmentRead,
  LLMConfigRead,
  RepairProposalRead,
  RunComparisonRead,
} from '@/api/types';
import CodeEditor from '@/components/common/CodeEditor.vue';
import DiagnosisCard from '@/components/runs/DiagnosisCard.vue';
import { useRunPolling } from '@/composables/useRunPolling';
import { useAiJobsStore } from '@/stores/aiJobs';
import { appendSsrfGuidance } from '@/utils/ssrfHint';
import {
  downloadTextFile,
  formatDateTime,
  formatJsonPretty,
  formatRunStatusLabel,
  getRunStatusTagType,
} from '@/utils/format';

const route = useRoute();
const router = useRouter();
const message = useMessage();
const aiJobsStore = useAiJobsStore();

const pid = computed(() => Number(route.params.pid));
const rid = computed(() => Number(route.params.rid));

const { data: runDetail, isLoading, isFetching, isPolling, error, refetch } = useRunPolling(rid);

const llmConfigs = ref<LLMConfigRead[]>([]);
const selectedLlmConfigId = ref<number | null>(null);
const diagnosingId = ref<number | null>(null);
const cancelling = ref(false);
const rerunning = ref(false);
const batchDiagnosing = ref(false);
const exportingReport = ref<'junit' | 'html' | null>(null);
const statusFilter = ref<'all' | 'failed' | 'skipped'>('all');
const comparison = ref<RunComparisonRead | null>(null);

const drawerVisible = ref(false);
const selectedResultId = ref<number | null>(null);
const selectedResult = ref<CaseResultRead | null>(null);
const detailLoading = ref(false);

const caseResultsPage = ref<CaseResultRead[]>([]);
const caseResultsTotal = ref(0);
const caseResultsLoading = ref(false);
const resultPage = ref(1);
const resultPageSize = ref(50);

const environments = ref<EnvironmentRead[]>([]);
const repairProposals = ref<RepairProposalRead[]>([]);
const caseRevisions = ref<CaseRevisionRead[]>([]);
const repairLoading = ref(false);
const verifyEnvId = ref<number | null>(null);
const replayPrerequisites = ref(true);

const envOptions = computed<SelectOption[]>(() =>
  environments.value.map((e) => ({ label: `${e.name} (${e.base_url})`, value: e.id })),
);

const canGenerateRepair = computed<boolean>(() => {
  const cr = selectedResult.value;
  if (!cr || !cr.case_id) return false;
  if (cr.status !== 'failed' && cr.status !== 'error') return false;
  const cat = cr.diagnosis_category;
  return cat === 'outdated_case' || cat === 'contract_change' || cat === 'invalid_test_data';
});

async function loadRepairAndRevisions(caseId: number | null): Promise<void> {
  if (!caseId) {
    repairProposals.value = [];
    caseRevisions.value = [];
    return;
  }
  try {
    const [propsRes, revsRes] = await Promise.all([
      listCaseRepairProposals(caseId),
      listCaseRevisions(caseId),
    ]);
    repairProposals.value = propsRes;
    caseRevisions.value = revsRes;
  } catch {
    repairProposals.value = [];
    caseRevisions.value = [];
  }
}

async function handleCreateRepairProposal(): Promise<void> {
  const cr = selectedResult.value;
  if (!cr) return;
  repairLoading.value = true;
  try {
    await createRepairProposal(cr.id, { llm_config_id: selectedLlmConfigId.value });
    message.success('已生成受控 AI 修复提案，请审核 Diff 并执行隔离验证');
    await loadRepairAndRevisions(cr.case_id);
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    repairLoading.value = false;
  }
}

async function handleVerifyProposal(prop: RepairProposalRead): Promise<void> {
  const targetEnv = verifyEnvId.value ?? runDetail.value?.env_id ?? environments.value[0]?.id ?? null;
  if (!targetEnv) {
    message.warning('请先选择用于隔离验证的目标环境');
    return;
  }
  repairLoading.value = true;
  try {
    const res = await verifyRepairProposal(prop.id, {
      env_id: targetEnv,
      replay_prerequisites: replayPrerequisites.value,
    });
    if (res.status === 'verified') {
      message.success('隔离回归验证通过！现在可以人工确认应用');
    } else {
      message.warning('隔离验证未通过，请查看验证详情或拒绝该提案');
    }
    await loadRepairAndRevisions(prop.case_id);
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    repairLoading.value = false;
  }
}

async function handleApplyProposal(prop: RepairProposalRead): Promise<void> {
  repairLoading.value = true;
  try {
    await applyRepairProposal(prop.id, { operator: 'web-user', note: '已通过前端 Diff 审核并应用' });
    message.success('修复补丁已应用，原版本已自动归档可随时回滚');
    await loadRepairAndRevisions(prop.case_id);
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    repairLoading.value = false;
  }
}

async function handleRejectProposal(prop: RepairProposalRead): Promise<void> {
  repairLoading.value = true;
  try {
    await rejectRepairProposal(prop.id, { operator: 'web-user', reason: '人工审核拒绝' });
    message.info('已拒绝该修复提案');
    await loadRepairAndRevisions(prop.case_id);
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    repairLoading.value = false;
  }
}

async function handleRollbackRevision(rev: CaseRevisionRead): Promise<void> {
  repairLoading.value = true;
  try {
    const res = await rollbackCaseToVersion(rev.case_id, rev.version);
    message.success(`已回滚至 v${res.restored_from_version}（新版本号 v${res.new_version}）`);
    await loadRepairAndRevisions(rev.case_id);
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    repairLoading.value = false;
  }
}

function buildStatusQueryParam(): string | undefined {
  if (statusFilter.value === 'failed') return 'failed,error';
  if (statusFilter.value === 'skipped') return 'skipped';
  return undefined;
}

async function loadCaseResultsPage(): Promise<void> {
  if (!Number.isInteger(rid.value) || rid.value <= 0) {
    caseResultsPage.value = [];
    caseResultsTotal.value = 0;
    return;
  }
  caseResultsLoading.value = true;
  try {
    const res = await listRunCaseResults(rid.value, {
      status: buildStatusQueryParam(),
      includePayload: false,
      limit: resultPageSize.value,
      offset: (resultPage.value - 1) * resultPageSize.value,
    });
    caseResultsPage.value = res.items;
    caseResultsTotal.value = res.total;
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    caseResultsLoading.value = false;
  }
}

const paginationConfig = computed(() => ({
  page: resultPage.value,
  pageSize: resultPageSize.value,
  itemCount: caseResultsTotal.value,
  showSizePicker: true,
  pageSizes: [20, 50, 100, 200],
  onChange: (page: number) => {
    resultPage.value = page;
    void loadCaseResultsPage();
  },
  onUpdatePageSize: (size: number) => {
    resultPageSize.value = size;
    resultPage.value = 1;
    void loadCaseResultsPage();
  },
}));

const unresolvedVars = computed<string[]>(() => {
  const raw = selectedResult.value?.actual_request?.unresolved_vars;
  return Array.isArray(raw) ? raw.map(String) : [];
});

const loadMetrics = computed<Record<string, unknown> | null>(() => {
  const raw = selectedResult.value?.actual_response?.load_metrics;
  return raw && typeof raw === 'object' && !Array.isArray(raw)
    ? (raw as Record<string, unknown>)
    : null;
});

const llmOptions = computed<SelectOption[]>(() =>
  llmConfigs.value.map((cfg) => ({
    label: `${cfg.name} (${cfg.model})${cfg.is_default ? ' [默认]' : ''}`,
    value: cfg.id,
  })),
);

const passRatePercent = computed(() => {
  if (!runDetail.value || runDetail.value.total === 0) {
    return 0;
  }
  return Math.round((runDetail.value.passed / runDetail.value.total) * 100);
});

const passRateText = computed(() => {
  if (!runDetail.value || runDetail.value.total === 0) {
    return '-';
  }
  return `${passRatePercent.value}%`;
});

const failedCaseCount = computed<number>(() => runDetail.value?.failed ?? 0);

const skippedCaseCount = computed<number>(() => runDetail.value?.skipped ?? 0);

const totalCaseCount = computed<number>(() => runDetail.value?.total ?? caseResultsTotal.value);

const canRerunIncomplete = computed<boolean>(() => {
  if (isPolling.value || !runDetail.value) return false;
  return (
    failedCaseCount.value > 0 ||
    runDetail.value.status === 'timed_out' ||
    runDetail.value.status === 'interrupted'
  );
});

async function loadComparison(): Promise<void> {
  if (!Number.isInteger(rid.value) || rid.value <= 0 || isPolling.value || !runDetail.value) {
    return;
  }
  try {
    comparison.value = await compareRun(rid.value);
  } catch {
    comparison.value = null;
  }
}

async function handleRerunIncomplete(): Promise<void> {
  rerunning.value = true;
  try {
    const res = await rerunIncompleteRun(rid.value);
    message.success(`已创建增量重跑批次 #${res.run_id}`);
    void router.push(`/projects/${pid.value}/runs/${res.run_id}`);
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    rerunning.value = false;
  }
}

async function handleCancelRun(): Promise<void> {
  cancelling.value = true;
  try {
    await cancelRun(rid.value);
    await refetch();
    message.success('已中止当前测试运行');
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    cancelling.value = false;
  }
}

async function handleBatchDiagnose(): Promise<void> {
  batchDiagnosing.value = true;
  try {
    const job = await diagnoseRunFailedCasesAsync(rid.value, {
      llm_config_id: selectedLlmConfigId.value,
      force: false,
    });
    aiJobsStore.upsertJob(job);
    aiJobsStore.openDrawer();
    message.success(`已提交异步批量诊断任务 #${job.id}，可在右侧任务中心查看实时进度`);
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    batchDiagnosing.value = false;
  }
}

async function handleExportJunit(): Promise<void> {
  exportingReport.value = 'junit';
  try {
    const xml = await fetchRunJunitXml(rid.value);
    downloadTextFile(`run_${rid.value}_junit.xml`, xml, 'application/xml;charset=utf-8');
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    exportingReport.value = null;
  }
}

async function handleExportHtml(): Promise<void> {
  exportingReport.value = 'html';
  try {
    const htmlDoc = await fetchRunHtmlReport(rid.value);
    downloadTextFile(`run_${rid.value}_report.html`, htmlDoc, 'text/html;charset=utf-8');
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    exportingReport.value = null;
  }
}

async function handleDiagnose(cr: CaseResultRead): Promise<void> {
  diagnosingId.value = cr.id;
  try {
    const updated = await diagnoseCaseResult(cr.id, {
      llm_config_id: selectedLlmConfigId.value,
    });
    if (selectedResult.value?.id === cr.id) {
      selectedResult.value = updated;
    }
    caseResultsPage.value = caseResultsPage.value.map((item) =>
      item.id === cr.id
        ? {
            ...updated,
            actual_request: item.actual_request,
            actual_response: item.actual_response,
          }
        : item,
    );
    message.success('AI 根因诊断已完成并持久化');
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    diagnosingId.value = null;
  }
}

async function openResultDrawer(row: CaseResultRead): Promise<void> {
  selectedResultId.value = row.id;
  selectedResult.value = row;
  drawerVisible.value = true;
  verifyEnvId.value = runDetail.value?.env_id ?? environments.value[0]?.id ?? null;
  detailLoading.value = true;
  try {
    const [full] = await Promise.all([
      getCaseResultDetail(row.id),
      loadRepairAndRevisions(row.case_id),
    ]);
    if (selectedResultId.value === row.id) {
      selectedResult.value = full;
    }
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    if (selectedResultId.value === row.id) {
      detailLoading.value = false;
    }
  }
}

const resultColumns = computed<DataTableColumns<CaseResultRead>>(() => [
  { title: 'ID', key: 'id', width: 64 },
  {
    title: '用例名称',
    key: 'case_name',
    ellipsis: { tooltip: true },
    render: (row) => h('span', { style: { fontWeight: '600' } }, row.case_name),
  },
  {
    title: '状态',
    key: 'status',
    width: 96,
    render: (row) =>
      h(NTag, { type: getRunStatusTagType(row.status), size: 'small' }, () => formatRunStatusLabel(row.status)),
  },
  {
    title: '耗时',
    key: 'duration_ms',
    width: 95,
    render: (row) => `${row.duration_ms} ms`,
  },
  {
    title: '错误摘要',
    key: 'error_msg',
    ellipsis: { tooltip: true },
    render: (row) => row.error_msg || '-',
  },
  {
    title: 'AI 诊断',
    key: 'ai_diagnosis',
    width: 95,
    render: (row) =>
      row.ai_diagnosis
        ? h(NTag, { type: 'info', size: 'tiny', bordered: false }, () => '已诊断')
        : h('span', { style: { opacity: '0.5' } }, '-'),
  },
  {
    title: '操作',
    key: 'actions',
    width: 175,
    fixed: 'right',
    render: (row) =>
      h(NSpace, { size: 6 }, () => [
        h(NButton, { size: 'tiny', secondary: true, onClick: () => openResultDrawer(row) }, () => '快照'),
        row.status === 'failed' || row.status === 'error'
          ? h(
              NButton,
              {
                size: 'tiny',
                type: 'primary',
                secondary: true,
                loading: diagnosingId.value === row.id,
                onClick: () => handleDiagnose(row),
              },
              () => 'AI 诊断',
            )
          : null,
      ]),
  },
]);

const assertionColumns: DataTableColumns<AssertionResultItem> = [
  { title: '类型', key: 'type', width: 145 },
  { title: '目标路径', key: 'target', render: (row) => h('span', { class: 'mono-text' }, row.target || '-') },
  {
    title: '预期值',
    key: 'expected',
    render: (row) => h('span', { class: 'mono-text' }, JSON.stringify(row.expected)),
  },
  {
    title: '实际值',
    key: 'actual',
    render: (row) => h('span', { class: 'mono-text' }, JSON.stringify(row.actual)),
  },
  {
    title: '结果',
    key: 'passed',
    width: 80,
    render: (row) =>
      h(NTag, { type: row.passed ? 'success' : 'error', size: 'tiny' }, () => (row.passed ? '通过' : '失败')),
  },
];

watch(
  () => [
    rid.value,
    runDetail.value?.status,
    runDetail.value?.passed,
    runDetail.value?.failed,
    runDetail.value?.skipped,
  ] as const,
  (newVals, oldVals) => {
    const newRid = newVals[0];
    const oldRid = oldVals?.[0] ?? 0;
    if (newRid !== oldRid) {
      resultPage.value = 1;
    }
    if (runDetail.value) {
      void loadCaseResultsPage();
    }
    if (!isPolling.value && runDetail.value) {
      void loadComparison();
    }
  },
  { immediate: true },
);

watch(
  () => aiJobsStore.lastDiagnoseCompletedStamp,
  () => {
    if (runDetail.value) {
      void loadCaseResultsPage();
      if (selectedResultId.value !== null && drawerVisible.value) {
        void getCaseResultDetail(selectedResultId.value).then((full) => {
          if (selectedResultId.value === full.id) {
            selectedResult.value = full;
          }
        }).catch(() => undefined);
      }
    }
  },
);

watch(statusFilter, () => {
  resultPage.value = 1;
  void loadCaseResultsPage();
});

onMounted(async () => {
  try {
    const [llms, envs] = await Promise.all([
      listLlmConfigs(),
      Number.isInteger(pid.value) && pid.value > 0 ? listEnvironments(pid.value) : Promise.resolve([]),
    ]);
    llmConfigs.value = llms;
    environments.value = envs;
  } catch {
    llmConfigs.value = [];
    environments.value = [];
  }
});
</script>

<template>
  <NSpin :show="isLoading && !runDetail">
    <NSpace vertical :size="16">
      <NAlert v-if="error" type="error">
        {{ extractApiErrorMessage(error) }}
      </NAlert>

      <NCard :title="`执行报告 · Run #${rid}`">
        <template #header-extra>
          <NSpace align="center" :size="8">
            <NTag v-if="runDetail" :type="getRunStatusTagType(runDetail.status)" size="small">
              {{ formatRunStatusLabel(runDetail.status) }}
            </NTag>
            <NButton
              v-if="isPolling"
              size="small"
              type="error"
              secondary
              :loading="cancelling"
              @click="handleCancelRun"
            >
              <template #icon><Square :size="14" /></template>
              中止运行
            </NButton>
            <NButton
              v-if="canRerunIncomplete"
              size="small"
              type="warning"
              secondary
              :loading="rerunning"
              @click="handleRerunIncomplete"
            >
              <template #icon><RotateCcw :size="14" /></template>
              仅重跑未完成/失败用例
            </NButton>
            <NButton
              v-if="!isPolling && runDetail"
              size="small"
              secondary
              :loading="exportingReport === 'junit'"
              @click="handleExportJunit"
            >
              <template #icon><Download :size="14" /></template>
              JUnit XML
            </NButton>
            <NButton
              v-if="!isPolling && runDetail"
              size="small"
              secondary
              :loading="exportingReport === 'html'"
              @click="handleExportHtml"
            >
              <template #icon><Download :size="14" /></template>
              HTML 报告
            </NButton>
            <NButton size="small" @click="router.push(`/projects/${pid}/runs`)">
              <template #icon><ArrowLeft :size="14" /></template>
              返回列表
            </NButton>
            <NButton
              size="small"
              :loading="isFetching || caseResultsLoading"
              @click="
                () => {
                  void refetch();
                  void loadCaseResultsPage();
                }
              "
            >
              <template #icon><RefreshCw :size="14" /></template>
              刷新
            </NButton>
          </NSpace>
        </template>

        <NAlert v-if="isPolling" type="info" style="margin-bottom: 16px">
          测试集正在后台 Pytest 子进程流式执行中，页面每 1.5 秒自动同步最新用例结果...
        </NAlert>
        <NAlert
          v-else-if="runDetail?.status === 'timed_out' || runDetail?.status === 'interrupted'"
          type="warning"
          style="margin-bottom: 16px"
        >
          当前运行已{{ formatRunStatusLabel(runDetail.status) }}，中断前已完成用例结果均已实时保存，可点击上方「仅重跑未完成/失败用例」继续增量验证。
        </NAlert>

        <NGrid v-if="runDetail" cols="2 m:5" :x-gap="12" :y-gap="12" responsive="screen">
          <NGi>
            <NCard size="small" embedded><NStatistic label="总用例数" :value="runDetail.total" /></NCard>
          </NGi>
          <NGi>
            <NCard size="small" embedded><NStatistic label="通过" :value="runDetail.passed" /></NCard>
          </NGi>
          <NGi>
            <NCard size="small" embedded><NStatistic label="失败 / 异常" :value="runDetail.failed" /></NCard>
          </NGi>
          <NGi>
            <NCard size="small" embedded><NStatistic label="通过率" :value="passRateText" /></NCard>
          </NGi>
          <NGi>
            <NCard size="small" embedded>
              <NStatistic label="总耗时" :value="`${runDetail.duration_ms} ms`" />
            </NCard>
          </NGi>
        </NGrid>

        <div v-if="runDetail" style="margin-top: 14px">
          <NProgress
            type="line"
            :percentage="passRatePercent"
            :status="runDetail.failed > 0 ? 'error' : 'success'"
            :height="8"
            :show-indicator="false"
          />
          <div class="run-meta">
            <span>Suite #{{ runDetail.suite_id }}</span>
            <span>Env {{ runDetail.env_id ? `#${runDetail.env_id}` : '-' }}</span>
            <span v-if="runDetail.worker_id">Worker: {{ runDetail.worker_id }}</span>
            <span>开始: {{ formatDateTime(runDetail.started_at) }}</span>
            <span>结束: {{ formatDateTime(runDetail.finished_at) }}</span>
          </div>
          <NAlert
            v-if="comparison && comparison.base_run_id"
            type="default"
            :bordered="true"
            style="margin-top: 12px"
          >
            <NSpace :size="16" wrap>
              <span>历史对比基准: <strong>Run #{{ comparison.base_run_id }}</strong></span>
              <span>
                新增回归失败:
                <NTag size="tiny" :type="comparison.regressed_count > 0 ? 'error' : 'default'">
                  {{ comparison.regressed_count }}
                </NTag>
              </span>
              <span>
                已修复通过:
                <NTag size="tiny" :type="comparison.fixed_count > 0 ? 'success' : 'default'">
                  {{ comparison.fixed_count }}
                </NTag>
              </span>
              <span>持续失败: <strong>{{ comparison.persistent_failure_count }}</strong></span>
              <span>新增用例: <strong>{{ comparison.new_case_count }}</strong></span>
              <span>
                耗时变化:
                <strong>{{ comparison.duration_delta_ms > 0 ? '+' : '' }}{{ comparison.duration_delta_ms }} ms</strong>
              </span>
            </NSpace>
          </NAlert>
        </div>
      </NCard>

      <NCard title="逐条用例执行结果">
        <template #header-extra>
          <NSpace align="center" :size="10">
            <NRadioGroup v-model:value="statusFilter" size="small">
              <NRadioButton value="all">全部 ({{ totalCaseCount }})</NRadioButton>
              <NRadioButton value="failed">
                仅失败/异常 ({{ failedCaseCount }})
              </NRadioButton>
              <NRadioButton v-if="skippedCaseCount > 0" value="skipped">
                跳过 ({{ skippedCaseCount }})
              </NRadioButton>
            </NRadioGroup>
            <NSelect
              v-model:value="selectedLlmConfigId"
              :options="llmOptions"
              clearable
              size="small"
              placeholder="诊断默认 LLM"
              style="width: 220px"
            />
            <NButton
              v-if="!isPolling && failedCaseCount > 0"
              size="small"
              type="primary"
              :loading="batchDiagnosing"
              @click="handleBatchDiagnose"
            >
              <template #icon><Sparkles :size="14" /></template>
              一键诊断全部失败用例
            </NButton>
          </NSpace>
        </template>

        <NDataTable
          remote
          :loading="caseResultsLoading"
          :columns="resultColumns"
          :data="caseResultsPage"
          :pagination="paginationConfig"
          :row-key="(row: CaseResultRead) => row.id"
          :scroll-x="960"
        />
      </NCard>
    </NSpace>

    <NDrawer v-model:show="drawerVisible" width="960" style="max-width: 96vw">
      <NDrawerContent :title="selectedResult ? `${selectedResult.case_name} · 快照与诊断` : '执行快照'">
        <NSpin :show="detailLoading">
        <NSpace v-if="selectedResult" vertical :size="16">
          <NAlert v-if="unresolvedVars.length > 0" type="error" title="检测到未解析模板变量">
            以下变量在执行时未能替换，可能来自上游提取失败或环境未定义：
            <span class="mono-text">{{ unresolvedVars.join(', ') }}</span>
          </NAlert>

          <NAlert v-if="selectedResult.error_msg" type="warning" title="失败原因">
            <span style="white-space: pre-line">{{ appendSsrfGuidance(selectedResult.error_msg) }}</span>
          </NAlert>

          <DiagnosisCard
            :diagnosis="selectedResult.ai_diagnosis"
            :diagnosis-category="selectedResult.diagnosis_category"
            :status="selectedResult.status"
            :loading="diagnosingId === selectedResult.id"
            @trigger="handleDiagnose(selectedResult)"
          />

          <NCard
            v-if="selectedResult.case_id && (canGenerateRepair || repairProposals.length > 0 || caseRevisions.length > 0)"
            size="small"
            title="受控 AI 自愈与版本回滚"
          >
            <template #header-extra>
              <NSpace align="center" :size="8">
                <NSelect
                  v-model:value="verifyEnvId"
                  :options="envOptions"
                  size="tiny"
                  placeholder="验证环境"
                  style="width: 170px"
                />
                <NSwitch v-model:value="replayPrerequisites" size="small" />
                <span style="font-size: 12px">前置链路回放</span>
                <NButton
                  v-if="canGenerateRepair"
                  size="tiny"
                  type="primary"
                  :loading="repairLoading"
                  @click="handleCreateRepairProposal"
                >
                  生成修复提案
                </NButton>
              </NSpace>
            </template>

            <NSpace vertical :size="10">
              <NCard
                v-for="prop in repairProposals"
                :key="prop.id"
                size="small"
                embedded
                :title="`提案 #${prop.id} · ${prop.summary}`"
              >
                <template #header-extra>
                  <NSpace align="center" :size="6">
                    <NTag
                      size="tiny"
                      :type="
                        prop.status === 'verified' || prop.status === 'applied'
                          ? 'success'
                          : prop.status === 'verification_failed' || prop.status === 'rejected'
                            ? 'error'
                            : 'warning'
                      "
                    >
                      {{ prop.status }}
                    </NTag>
                    <NButton
                      v-if="prop.status === 'draft' || prop.status === 'verification_failed'"
                      size="tiny"
                      type="info"
                      secondary
                      :loading="repairLoading"
                      @click="handleVerifyProposal(prop)"
                    >
                      隔离验证
                    </NButton>
                    <NButton
                      v-if="prop.status === 'verified'"
                      size="tiny"
                      type="success"
                      :loading="repairLoading"
                      @click="handleApplyProposal(prop)"
                    >
                      确认应用
                    </NButton>
                    <NButton
                      v-if="prop.status !== 'applied' && prop.status !== 'rejected'"
                      size="tiny"
                      type="error"
                      quaternary
                      :loading="repairLoading"
                      @click="handleRejectProposal(prop)"
                    >
                      拒绝
                    </NButton>
                  </NSpace>
                </template>
                <pre class="diff-block">{{ prop.unified_diff || '(无文本差异)' }}</pre>
              </NCard>

              <div v-if="caseRevisions.length > 0">
                <div style="font-size: 12px; font-weight: 600; margin-bottom: 6px">
                  历史版本快照 ({{ caseRevisions.length }})
                </div>
                <NSpace :size="6" wrap>
                  <NButton
                    v-for="rev in caseRevisions"
                    :key="rev.id"
                    size="tiny"
                    secondary
                    :loading="repairLoading"
                    @click="handleRollbackRevision(rev)"
                  >
                    回滚至 v{{ rev.version }} ({{ rev.source }})
                  </NButton>
                </NSpace>
              </div>
            </NSpace>
          </NCard>

          <NCard v-if="loadMetrics" size="small" title="并发压测统计 (load_metrics)">
            <NSpace :size="12" wrap>
              <NTag type="info" size="small">并发数: {{ loadMetrics.concurrency }}</NTag>
              <NTag type="info" size="small">总请求: {{ loadMetrics.total_requests }}</NTag>
              <NTag type="success" size="small">成功数: {{ loadMetrics.success_count }}</NTag>
              <NTag type="warning" size="small">错误率: {{ loadMetrics.error_rate }}</NTag>
              <NTag type="info" size="small">RPS: {{ loadMetrics.rps }}</NTag>
              <NTag type="info" size="small">P95: {{ loadMetrics.p95_ms }} ms</NTag>
              <NTag type="info" size="small">P99: {{ loadMetrics.p99_ms }} ms</NTag>
            </NSpace>
          </NCard>

          <NCard size="small" title="断言明细">
            <NDataTable
              :columns="assertionColumns"
              :data="selectedResult.assertion_results"
              :scroll-x="560"
              size="small"
            />
          </NCard>

          <div class="snapshot-grid">
            <NCard size="small" title="实际发送请求 (actual_request)">
              <CodeEditor
                :model-value="formatJsonPretty(selectedResult.actual_request)"
                language="json"
                readonly
                min-height="160px"
                max-height="340px"
              />
            </NCard>

            <NCard size="small" title="实际返回响应 (actual_response)">
              <CodeEditor
                :model-value="formatJsonPretty(selectedResult.actual_response)"
                language="json"
                readonly
                min-height="160px"
                max-height="340px"
              />
            </NCard>
          </div>
        </NSpace>
        </NSpin>
      </NDrawerContent>
    </NDrawer>
  </NSpin>
</template>

<style scoped>
.run-meta {
  margin-top: 10px;
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  font-size: 12px;
  opacity: 0.72;
}

.snapshot-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
}

.diff-block {
  margin: 0;
  padding: 10px;
  border-radius: 6px;
  background: rgba(128, 128, 128, 0.1);
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12px;
  overflow-x: auto;
  white-space: pre;
}

@media (max-width: 960px) {
  .snapshot-grid {
    grid-template-columns: 1fr;
  }
}
</style>
