<script lang="ts">
import { ref as vueRef, type Ref } from 'vue';
import { extractApiErrorMessage as extractGuardApiErrorMessage } from '@/api/client';
import type {
  CaseResultRead as CaseResultRecord,
  CaseRevisionRead as CaseRevisionRecord,
  EnvironmentRead as EnvironmentRecord,
  RepairProposalRead as RepairProposalRecord,
  RunComparisonRead as RunComparisonRecord,
} from '@/api/types';

export type RunResultStatusFilter = 'all' | 'failed' | 'skipped';

export interface RunDetailPaginationState {
  page: number;
  pageSize: number;
  itemCount: number;
}

export interface RunDetailResultQuery {
  status?: string;
  includePayload: boolean;
  limit: number;
  offset: number;
}

export interface RunDetailStateGuardDeps {
  getPid: () => number;
  getRid: () => number;
  pagination: RunDetailPaginationState;
  getOffset: () => number;
  resetPage: () => void;
  listCaseRepairProposals: (caseId: number) => Promise<RepairProposalRecord[]>;
  listCaseRevisions: (caseId: number) => Promise<CaseRevisionRecord[]>;
  listRunCaseResults: (
    rid: number,
    query: RunDetailResultQuery,
  ) => Promise<{ items: CaseResultRecord[]; total: number }>;
  listEnvironments: (pid: number) => Promise<EnvironmentRecord[]>;
  compareRun?: (rid: number) => Promise<RunComparisonRecord>;
  isPolling?: () => boolean;
  hasRunDetail?: () => boolean;
  caseResultsLoading?: Ref<boolean>;
  notify?: { error?: (message: string) => void };
}

export function buildRunResultStatusQuery(
  filter: RunResultStatusFilter,
): string | undefined {
  if (filter === 'failed') return 'failed,error';
  if (filter === 'skipped') return 'skipped';
  return undefined;
}

/**
 * 运行详情视图竞态守卫控制器：
 * - 抽屉提案/版本加载按 repairLoadSeq + selectedResult.case_id 守卫，切换抽屉立即清空旧数据；
 * - 分页结果按 resultsPageSeq + rid/status/page 条件守卫，乱序迟到响应静默丢弃；
 * - 切换 rid 彻底重置抽屉/提案/版本/对比/筛选/分页；环境加载按 envLoadSeq + reqPid 守卫。
 */
export function createRunDetailStateGuards(deps: RunDetailStateGuardDeps) {
  let repairLoadSeq = 0;
  let resultsPageSeq = 0;
  let envLoadSeq = 0;
  let comparisonSeq = 0;
  let activeRepairCaseId: number | null = null;

  const statusFilter = vueRef<RunResultStatusFilter>('all');
  const comparison = vueRef<RunComparisonRecord | null>(null);
  const drawerVisible = vueRef(false);
  const selectedResultId = vueRef<number | null>(null);
  const selectedResult = vueRef<CaseResultRecord | null>(null);
  const caseResultsPage = vueRef<CaseResultRecord[]>([]);

  const environments = vueRef<EnvironmentRecord[]>([]);
  const repairProposals = vueRef<RepairProposalRecord[]>([]);
  const caseRevisions = vueRef<CaseRevisionRecord[]>([]);
  const verifyEnvId = vueRef<number | null>(null);

  function setCaseResultsLoading(value: boolean): void {
    if (deps.caseResultsLoading) {
      deps.caseResultsLoading.value = value;
    }
  }

  function beginResultDrawer(row: CaseResultRecord): void {
    // 先作废旧目标在途请求并清空提案/版本，再切换选中结果，杜绝上一条用例残留展示
    repairLoadSeq += 1;
    repairProposals.value = [];
    caseRevisions.value = [];
    activeRepairCaseId = row.case_id ?? null;
    selectedResultId.value = row.id;
    selectedResult.value = row;
    drawerVisible.value = true;
  }

  function isActiveRepairTarget(caseId: number): boolean {
    return (
      drawerVisible.value &&
      activeRepairCaseId === caseId &&
      selectedResult.value?.case_id === caseId
    );
  }

  async function loadRepairAndRevisions(caseId: number | null): Promise<void> {
    if (!caseId) {
      repairLoadSeq += 1;
      activeRepairCaseId = null;
      repairProposals.value = [];
      caseRevisions.value = [];
      return;
    }
    const seq = ++repairLoadSeq;
    const isCurrent = (): boolean =>
      seq === repairLoadSeq && selectedResult.value?.case_id === caseId;
    try {
      const [propsRes, revsRes] = await Promise.all([
        deps.listCaseRepairProposals(caseId),
        deps.listCaseRevisions(caseId),
      ]);
      if (!isCurrent()) return;
      repairProposals.value = propsRes;
      caseRevisions.value = revsRes;
    } catch {
      if (!isCurrent()) return;
      repairProposals.value = [];
      caseRevisions.value = [];
    }
  }

  async function loadCaseResultsPage(): Promise<void> {
    const reqRid = deps.getRid();
    if (!Number.isInteger(reqRid) || reqRid <= 0) {
      resultsPageSeq += 1;
      caseResultsPage.value = [];
      deps.pagination.itemCount = 0;
      setCaseResultsLoading(false);
      return;
    }
    const reqStatus = statusFilter.value;
    const reqPage = deps.pagination.page;
    const reqPageSize = deps.pagination.pageSize;
    const reqOffset = deps.getOffset();
    const seq = ++resultsPageSeq;
    setCaseResultsLoading(true);
    const isStale = (): boolean =>
      seq !== resultsPageSeq ||
      deps.getRid() !== reqRid ||
      statusFilter.value !== reqStatus ||
      deps.pagination.page !== reqPage;
    try {
      const res = await deps.listRunCaseResults(reqRid, {
        status: buildRunResultStatusQuery(reqStatus),
        includePayload: false,
        limit: reqPageSize,
        offset: reqOffset,
      });
      if (isStale()) return;
      caseResultsPage.value = res.items;
      deps.pagination.itemCount = res.total;
    } catch (error) {
      if (isStale()) return;
      deps.notify?.error?.(extractGuardApiErrorMessage(error));
    } finally {
      if (seq === resultsPageSeq) {
        setCaseResultsLoading(false);
      }
    }
  }

  async function loadEnvironments(): Promise<void> {
    const reqPid = deps.getPid();
    const seq = ++envLoadSeq;
    environments.value = [];
    verifyEnvId.value = null;
    if (!Number.isInteger(reqPid) || reqPid <= 0) return;
    try {
      const list = await deps.listEnvironments(reqPid);
      if (seq !== envLoadSeq || deps.getPid() !== reqPid) return;
      environments.value = list;
    } catch {
      if (seq !== envLoadSeq || deps.getPid() !== reqPid) return;
      environments.value = [];
    }
  }

  async function loadComparison(): Promise<void> {
    const reqRid = deps.getRid();
    if (
      !Number.isInteger(reqRid) ||
      reqRid <= 0 ||
      deps.isPolling?.() === true ||
      deps.hasRunDetail?.() === false ||
      !deps.compareRun
    ) {
      return;
    }
    const seq = ++comparisonSeq;
    try {
      const res = await deps.compareRun(reqRid);
      if (seq !== comparisonSeq || deps.getRid() !== reqRid) return;
      comparison.value = res;
    } catch {
      if (seq !== comparisonSeq || deps.getRid() !== reqRid) return;
      comparison.value = null;
    }
  }

  function resetForRunChange(): void {
    resultsPageSeq += 1;
    repairLoadSeq += 1;
    comparisonSeq += 1;
    activeRepairCaseId = null;
    drawerVisible.value = false;
    selectedResultId.value = null;
    selectedResult.value = null;
    repairProposals.value = [];
    caseRevisions.value = [];
    comparison.value = null;
    statusFilter.value = 'all';
    caseResultsPage.value = [];
    deps.pagination.itemCount = 0;
    deps.resetPage();
    setCaseResultsLoading(false);
  }

  return {
    statusFilter,
    comparison,
    drawerVisible,
    selectedResultId,
    selectedResult,
    caseResultsPage,
    environments,
    repairProposals,
    caseRevisions,
    verifyEnvId,
    beginResultDrawer,
    isActiveRepairTarget,
    loadRepairAndRevisions,
    loadCaseResultsPage,
    loadEnvironments,
    loadComparison,
    resetForRunChange,
  };
}
</script>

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
  NDropdown,
  NPopconfirm,
  NProgress,
  NRadioButton,
  NRadioGroup,
  NSelect,
  NSpace,
  NSpin,
  NSwitch,
  NTag,
  useDialog,
  useMessage,
  type DataTableColumns,
  type DropdownOption,
  type SelectOption,
} from 'naive-ui';
import {
  ChevronDown,
  Download,
  RefreshCw,
  RotateCcw,
  Sparkles,
  Square,
} from 'lucide-vue-next';
import { ApiClientError, extractApiErrorMessage } from '@/api/client';
import { useAsyncAction } from '@/composables/useAsyncAction';
import { useRunPolling } from '@/composables/useRunPolling';
import { useTablePage } from '@/composables/useTablePage';
import { useWindowWidth } from '@/composables/useWindowWidth';
import { listEnvironments } from '@/api/environments';
import { listLlmConfigs } from '@/api/llmConfigs';
import {
  applyRepairProposal,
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
  LLMConfigRead,
  RepairProposalRead,
  SseResponseSnapshot,
  WebSocketResponseSnapshot,
} from '@/api/types';
import SseTimelineViewer from '@/components/cases/SseTimelineViewer.vue';
import WsTimelineViewer from '@/components/cases/WsTimelineViewer.vue';
import CodeEditor from '@/components/common/CodeEditor.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import DiagnosisCard from '@/components/runs/DiagnosisCard.vue';
import { isAiJobActive, useAiJobsStore } from '@/stores/aiJobs';
import { extractHighRiskReviewDetail, type HighRiskReviewErrorDetail } from '@/utils/caseRisk';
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
const dialog = useDialog();
const { runAction } = useAsyncAction(message);
const aiJobsStore = useAiJobsStore();
const windowWidth = useWindowWidth();
const isActionsFixed = computed(() => windowWidth.value >= 768);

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
const detailLoading = ref(false);

const {
  pagination: resultPagination,
  loading: caseResultsLoading,
  offset: resultOffset,
  resetPage: resetResultPage,
} = useTablePage(50, [20, 50, 100, 200]);

const {
  statusFilter,
  comparison,
  drawerVisible,
  selectedResultId,
  selectedResult,
  caseResultsPage,
  environments,
  repairProposals,
  caseRevisions,
  verifyEnvId,
  beginResultDrawer,
  isActiveRepairTarget,
  loadRepairAndRevisions,
  loadCaseResultsPage,
  loadEnvironments,
  loadComparison,
  resetForRunChange,
} = createRunDetailStateGuards({
  getPid: () => pid.value,
  getRid: () => rid.value,
  pagination: resultPagination,
  getOffset: resultOffset,
  resetPage: resetResultPage,
  listCaseRepairProposals,
  listCaseRevisions,
  listRunCaseResults,
  listEnvironments,
  compareRun,
  isPolling: () => isPolling.value,
  hasRunDetail: () => Boolean(runDetail.value),
  caseResultsLoading,
  notify: { error: (msg) => message.error(msg) },
});

const repairLoading = ref(false);
const repairSubmitting = ref(false);
const replayPrerequisites = ref(true);

const activeRepairJob = computed(() => {
  const crId = selectedResult.value?.id;
  if (!crId) return null;
  return (
    aiJobsStore.jobs.find(
      (job) =>
        job.job_type === 'repair_proposal' &&
        isAiJobActive(job.status) &&
        Number(job.request_payload?.case_result_id) === crId,
    ) ?? null
  );
});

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

async function handleCreateRepairProposal(): Promise<void> {
  const cr = selectedResult.value;
  if (!cr) return;
  repairSubmitting.value = true;
  try {
    const job = await aiJobsStore.submitRepairProposalJob(
      cr.id,
      { llm_config_id: selectedLlmConfigId.value },
      { openDrawer: false },
    );
    message.success(`已提交异步自愈提案任务 #${job.id}，后台生成中（可继续浏览其他结果）`);
  } catch (err) {
    if (err instanceof ApiClientError && err.status === 409) {
      message.warning('该失败结果已有正在执行中的自愈提案任务，已为您打开任务中心追踪进度');
      void aiJobsStore.refreshJobs();
      aiJobsStore.openDrawer();
      return;
    }
    message.error(extractApiErrorMessage(err));
  } finally {
    repairSubmitting.value = false;
  }
}

async function handleCancelActiveRepairJob(): Promise<void> {
  if (!activeRepairJob.value) return;
  await runAction(async () => {
    await aiJobsStore.cancelJob(activeRepairJob.value!.id);
    message.info(`已发送取消指令：自愈任务 #${activeRepairJob.value!.id}`);
  });
}

async function handleVerifyProposal(prop: RepairProposalRead): Promise<void> {
  if (!isActiveRepairTarget(prop.case_id)) return;
  const targetEnv = verifyEnvId.value ?? runDetail.value?.env_id ?? environments.value[0]?.id ?? null;
  if (!targetEnv) {
    message.warning('请先选择用于隔离验证的目标环境');
    return;
  }
  await runAction(
    async () => {
      const res = await verifyRepairProposal(prop.id, {
        env_id: targetEnv,
        replay_prerequisites: replayPrerequisites.value,
      });
      if (!isActiveRepairTarget(prop.case_id)) return;
      if (res.status === 'verified') {
        message.success('隔离回归验证通过！现在可以人工确认应用');
      } else {
        message.warning('隔离验证未通过，请查看验证详情或拒绝该提案');
      }
      await loadRepairAndRevisions(prop.case_id);
    },
    { loadingRef: repairLoading },
  );
}

function confirmHighRiskAction(
  title: string,
  highRisk: HighRiskReviewErrorDetail,
  positiveText: string,
  onConfirm: () => void,
): void {
  dialog.warning({
    title,
    content: () =>
      h('div', { style: { maxHeight: '280px', overflowY: 'auto' } }, [
        h('p', { style: { marginBottom: '8px' } }, highRisk.message),
        h(
          'ul',
          { style: { margin: '0', paddingLeft: '18px' } },
          highRisk.high_risk_cases.map((item) =>
            h('li', { style: { marginBottom: '6px' } }, [
              h('strong', null, `${item.case_code || `#${item.id}`} · ${item.name}`),
              h(
                'div',
                { style: { fontSize: '12px', opacity: '0.85' } },
                item.risk_reasons.join('；'),
              ),
            ]),
          ),
        ),
      ]),
    positiveText,
    negativeText: '取消',
    onPositiveClick: onConfirm,
  });
}

async function handleApplyProposal(
  prop: RepairProposalRead,
  acknowledgeHighRisk = false,
): Promise<void> {
  if (!isActiveRepairTarget(prop.case_id)) return;
  repairLoading.value = true;
  try {
    await applyRepairProposal(prop.id, {
      operator: 'web-user',
      note: '已通过前端 Diff 审核并应用',
      acknowledge_high_risk: acknowledgeHighRisk,
    });
    if (!isActiveRepairTarget(prop.case_id)) return;
    message.success('修复补丁已应用，原版本已自动归档可随时回滚');
    await loadRepairAndRevisions(prop.case_id);
  } catch (error) {
    if (!isActiveRepairTarget(prop.case_id)) return;
    const highRisk = extractHighRiskReviewDetail(error);
    if (highRisk && !acknowledgeHighRisk) {
      confirmHighRiskAction(
        `应用修复补丁将影响 ${highRisk.high_risk_cases.length} 条高危写操作用例`,
        highRisk,
        '确认已隔离测试库并强制应用',
        () => {
          void handleApplyProposal(prop, true);
        },
      );
      return;
    }
    message.error(extractApiErrorMessage(error));
  } finally {
    repairLoading.value = false;
  }
}

async function handleRejectProposal(prop: RepairProposalRead): Promise<void> {
  if (!isActiveRepairTarget(prop.case_id)) return;
  await runAction(
    async () => {
      await rejectRepairProposal(prop.id, { operator: 'web-user', reason: '人工审核拒绝' });
      if (!isActiveRepairTarget(prop.case_id)) return;
      message.info('已拒绝该修复提案');
      await loadRepairAndRevisions(prop.case_id);
    },
    { loadingRef: repairLoading },
  );
}

async function handleRollbackRevision(
  rev: CaseRevisionRead,
  acknowledgeHighRisk = false,
): Promise<void> {
  if (!isActiveRepairTarget(rev.case_id)) return;
  repairLoading.value = true;
  try {
    const res = await rollbackCaseToVersion(rev.case_id, rev.version, {
      acknowledge_high_risk: acknowledgeHighRisk,
    });
    if (!isActiveRepairTarget(rev.case_id)) return;
    message.success(`已回滚至 v${res.restored_from_version}（新版本号 v${res.new_version}）`);
    await loadRepairAndRevisions(rev.case_id);
  } catch (error) {
    if (!isActiveRepairTarget(rev.case_id)) return;
    const highRisk = extractHighRiskReviewDetail(error);
    if (highRisk && !acknowledgeHighRisk) {
      confirmHighRiskAction(
        `回滚用例将恢复 ${highRisk.high_risk_cases.length} 条高危写操作用例`,
        highRisk,
        '确认已隔离测试库并强制回滚',
        () => {
          void handleRollbackRevision(rev, true);
        },
      );
      return;
    }
    message.error(extractApiErrorMessage(error));
  } finally {
    repairLoading.value = false;
  }
}

const paginationConfig = computed(() => ({
  ...resultPagination,
  onChange: (page: number) => {
    resultPagination.page = page;
    void loadCaseResultsPage();
  },
  onUpdatePageSize: (size: number) => {
    resultPagination.pageSize = size;
    resetResultPage();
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

const sseSnapshot = computed<SseResponseSnapshot | null>(() => {
  const raw = selectedResult.value?.actual_response?.sse;
  return raw && typeof raw === 'object' && !Array.isArray(raw)
    ? (raw as SseResponseSnapshot)
    : null;
});

const wsSnapshot = computed<WebSocketResponseSnapshot | null>(() => {
  const raw = selectedResult.value?.actual_response?.websocket;
  return raw && typeof raw === 'object' && !Array.isArray(raw)
    ? (raw as WebSocketResponseSnapshot)
    : null;
});

const wsHandshakeStatus = computed<number | null>(() => {
  const sc = selectedResult.value?.actual_response?.status_code;
  return typeof sc === 'number' ? sc : null;
});

const wsTtfbMs = computed<number | null>(() => {
  const ttfb = selectedResult.value?.actual_response?.ttfb_ms;
  return typeof ttfb === 'number' ? ttfb : null;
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

const totalCaseCount = computed<number>(() => runDetail.value?.total ?? resultPagination.itemCount);

const canRerunIncomplete = computed<boolean>(() => {
  if (isPolling.value || !runDetail.value) return false;
  return (
    failedCaseCount.value > 0 ||
    runDetail.value.status === 'timed_out' ||
    runDetail.value.status === 'interrupted'
  );
});

async function handleRerunIncomplete(): Promise<void> {
  await runAction(
    async () => {
      const res = await rerunIncompleteRun(rid.value);
      message.success(`已创建增量重跑批次 #${res.run_id}`);
      void router.push(`/projects/${pid.value}/runs/${res.run_id}`);
    },
    { loadingRef: rerunning },
  );
}

async function handleCancelRun(): Promise<void> {
  await runAction(
    async () => {
      await cancelRun(rid.value);
      await refetch();
    },
    { loadingRef: cancelling, successMessage: '已中止当前测试运行' },
  );
}

async function handleBatchDiagnose(): Promise<void> {
  await runAction(
    async () => {
      const job = await diagnoseRunFailedCasesAsync(rid.value, {
        llm_config_id: selectedLlmConfigId.value,
        force: false,
      });
      aiJobsStore.upsertJob(job);
      aiJobsStore.openDrawer();
      message.success(`已提交异步批量诊断任务 #${job.id}，可在右侧任务中心查看实时进度`);
    },
    { loadingRef: batchDiagnosing },
  );
}

async function exportReport(kind: 'junit' | 'html'): Promise<void> {
  exportingReport.value = kind;
  await runAction(async () => {
    const isJunit = kind === 'junit';
    const content = isJunit ? await fetchRunJunitXml(rid.value) : await fetchRunHtmlReport(rid.value);
    downloadTextFile(
      isJunit ? `run_${rid.value}_junit.xml` : `run_${rid.value}_report.html`,
      content,
      isJunit ? 'application/xml;charset=utf-8' : 'text/html;charset=utf-8',
    );
  });
  exportingReport.value = null;
}

const handleExportJunit = () => exportReport('junit');
const handleExportHtml = () => exportReport('html');

const exportReportOptions: DropdownOption[] = [
  { label: '导出 HTML 交互报告', key: 'html' },
  { label: '导出 JUnit XML (CI/CD)', key: 'junit' },
];

function handleExportDropdown(key: string): void {
  if (key === 'html') {
    void handleExportHtml();
  } else if (key === 'junit') {
    void handleExportJunit();
  }
}

async function handleDiagnose(cr: CaseResultRead): Promise<void> {
  diagnosingId.value = cr.id;
  await runAction(
    async () => {
      const updated = await diagnoseCaseResult(cr.id, { llm_config_id: selectedLlmConfigId.value });
      if (selectedResult.value?.id === cr.id) selectedResult.value = updated;
      caseResultsPage.value = caseResultsPage.value.map((item) =>
        item.id === cr.id
          ? { ...updated, actual_request: item.actual_request, actual_response: item.actual_response }
          : item,
      );
    },
    { successMessage: 'AI 根因诊断已完成并持久化' },
  );
  diagnosingId.value = null;
}

async function openResultDrawer(row: CaseResultRead): Promise<void> {
  beginResultDrawer(row);
  verifyEnvId.value = runDetail.value?.env_id ?? environments.value[0]?.id ?? null;
  detailLoading.value = true;
  await runAction(async () => {
    const [full] = await Promise.all([
      getCaseResultDetail(row.id),
      loadRepairAndRevisions(row.case_id),
    ]);
    if (selectedResultId.value === row.id) selectedResult.value = full;
  });
  if (selectedResultId.value === row.id) detailLoading.value = false;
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
    fixed: isActionsFixed.value ? 'right' : undefined,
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

watch(rid, (newRid, oldRid) => {
  if (newRid === oldRid) return;
  resetForRunChange();
  detailLoading.value = false;
});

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
      resetResultPage();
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

watch(
  () => aiJobsStore.lastRepairCompletedStamp,
  () => {
    const finished = aiJobsStore.lastCompletedRepairJob;
    if (!finished) return;
    if (selectedResult.value?.case_id) {
      void loadRepairAndRevisions(selectedResult.value.case_id);
    }
    if (finished.status === 'completed') {
      message.success(
        `异步受控自愈任务 #${finished.id} 已完成（提案 #${finished.result_summary?.proposal_id ?? '-'}），请审核 Diff 并执行隔离验证`,
      );
    } else if (finished.status === 'failed') {
      message.error(`自愈任务 #${finished.id} 失败：${finished.error_msg || '请前往任务中心查看详情'}`);
    }
  },
);

watch(statusFilter, () => {
  resetResultPage();
  void loadCaseResultsPage();
});

watch(pid, (newPid, oldPid) => {
  if (newPid === oldPid) return;
  void loadEnvironments();
});

async function loadLlmConfigs(): Promise<void> {
  try {
    llmConfigs.value = await listLlmConfigs();
  } catch {
    llmConfigs.value = [];
  }
}

onMounted(() => {
  void loadLlmConfigs();
  void loadEnvironments();
});
</script>

<template>
  <NSpin :show="isLoading && !runDetail">
    <div class="ap-page">
      <PageHeader
        :title="`执行报告 · Run #${rid}`"
        :back-to="`/projects/${pid}/runs`"
        back-label="返回运行历史"
      >
        <template #title-extra>
          <NTag v-if="runDetail" :type="getRunStatusTagType(runDetail.status)" size="small" :bordered="false">
            {{ formatRunStatusLabel(runDetail.status) }}
          </NTag>
        </template>
        <template #actions>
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
            重跑失败/未完成
          </NButton>
          <NDropdown
            v-if="!isPolling && runDetail"
            :options="exportReportOptions"
            trigger="click"
            @select="handleExportDropdown"
          >
            <NButton size="small" secondary :loading="exportingReport !== null">
              <template #icon><Download :size="14" /></template>
              导出报告
              <ChevronDown :size="13" style="margin-left: 4px" />
            </NButton>
          </NDropdown>
          <NButton
            size="small"
            quaternary
            :loading="isFetching || caseResultsLoading"
            aria-label="刷新报告"
            title="刷新"
            @click="
              () => {
                void refetch();
                void loadCaseResultsPage();
              }
            "
          >
            <template #icon><RefreshCw :size="14" /></template>
          </NButton>
        </template>
      </PageHeader>

      <NAlert v-if="error" type="error">
        {{ extractApiErrorMessage(error) }}
      </NAlert>

      <NAlert v-if="isPolling" type="info">
        测试集正在后台 Pytest 子进程流式执行中，页面每 1.5 秒自动同步最新用例结果...
      </NAlert>
      <NAlert
        v-else-if="runDetail?.status === 'timed_out' || runDetail?.status === 'interrupted'"
        type="warning"
      >
        当前运行已{{ formatRunStatusLabel(runDetail.status) }}，中断前已完成用例结果均已实时保存，可点击上方「重跑失败/未完成」继续增量验证。
      </NAlert>

      <div v-if="runDetail" class="ap-surface">
        <div class="run-kpi-grid">
          <div class="ap-kpi-card">
            <div class="ap-kpi-head"><span>总用例数</span></div>
            <div class="ap-kpi-value">{{ runDetail.total }}</div>
          </div>
          <div class="ap-kpi-card">
            <div class="ap-kpi-head"><span>通过</span></div>
            <div class="ap-kpi-value" style="color: var(--ap-success)">{{ runDetail.passed }}</div>
          </div>
          <div class="ap-kpi-card">
            <div class="ap-kpi-head"><span>失败 / 异常</span></div>
            <div
              class="ap-kpi-value"
              :style="{ color: runDetail.failed > 0 ? 'var(--ap-error)' : 'var(--ap-text-1)' }"
            >
              {{ runDetail.failed }}
            </div>
          </div>
          <div class="ap-kpi-card">
            <div class="ap-kpi-head"><span>通过率</span></div>
            <div class="ap-kpi-value">{{ passRateText }}</div>
          </div>
          <div class="ap-kpi-card">
            <div class="ap-kpi-head"><span>总耗时</span></div>
            <div class="ap-kpi-value">{{ runDetail.duration_ms }}<span class="kpi-unit">ms</span></div>
          </div>
        </div>

        <div style="margin-top: 14px">
          <NProgress
            type="line"
            :percentage="passRatePercent"
            :status="runDetail.failed > 0 ? 'error' : 'success'"
            :height="7"
            :show-indicator="false"
          />
          <div class="run-meta mono-text">
            <span>Suite #{{ runDetail.suite_id }}</span>
            <span>Env {{ runDetail.env_id ? `#${runDetail.env_id}` : '-' }}</span>
            <span v-if="runDetail.worker_id">Worker {{ runDetail.worker_id }}</span>
            <span>开始 {{ formatDateTime(runDetail.started_at) }}</span>
            <span>结束 {{ formatDateTime(runDetail.finished_at) }}</span>
          </div>
          <NAlert
            v-if="comparison && comparison.base_run_id"
            type="default"
            :bordered="true"
            style="margin-top: 12px"
          >
            <NSpace :size="16" wrap>
              <span>历史对比基准: <strong class="mono-text">Run #{{ comparison.base_run_id }}</strong></span>
              <span>
                新增回归失败:
                <NTag size="tiny" :type="comparison.regressed_count > 0 ? 'error' : 'default'" :bordered="false">
                  {{ comparison.regressed_count }}
                </NTag>
              </span>
              <span>
                已修复通过:
                <NTag size="tiny" :type="comparison.fixed_count > 0 ? 'success' : 'default'" :bordered="false">
                  {{ comparison.fixed_count }}
                </NTag>
              </span>
              <span>持续失败: <strong class="mono-text">{{ comparison.persistent_failure_count }}</strong></span>
              <span>新增用例: <strong class="mono-text">{{ comparison.new_case_count }}</strong></span>
              <span>
                耗时变化:
                <strong class="mono-text">{{ comparison.duration_delta_ms > 0 ? '+' : '' }}{{ comparison.duration_delta_ms }} ms</strong>
              </span>
            </NSpace>
          </NAlert>
        </div>
      </div>

      <NCard title="逐条用例执行结果" size="small">
        <template #header-extra>
          <NSpace align="center" :size="10" wrap>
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
              style="width: 210px"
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
          size="small"
        />
      </NCard>
    </div>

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
            v-if="selectedResult.case_id && (canGenerateRepair || activeRepairJob || repairProposals.length > 0 || caseRevisions.length > 0)"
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
                  :loading="repairSubmitting"
                  :disabled="Boolean(activeRepairJob)"
                  @click="handleCreateRepairProposal"
                >
                  {{ activeRepairJob ? '后台生成提案中...' : '异步生成修复提案' }}
                </NButton>
              </NSpace>
            </template>

            <NSpace vertical :size="10">
              <NAlert v-if="activeRepairJob" type="info" :bordered="false">
                <NSpace align="center" justify="space-between" wrap>
                  <span>
                    <strong class="mono-text">#{{ activeRepairJob.id }}</strong>
                    {{ activeRepairJob.stage_message || '正在后台生成受控修复提案...' }}
                  </span>
                  <NSpace :size="6">
                    <NButton size="tiny" secondary @click="aiJobsStore.openDrawer()">
                      打开任务中心
                    </NButton>
                    <NButton size="tiny" type="error" secondary @click="handleCancelActiveRepairJob">
                      取消任务
                    </NButton>
                  </NSpace>
                </NSpace>
              </NAlert>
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
                    <NPopconfirm
                      v-if="prop.status === 'draft' || prop.status === 'verification_failed'"
                      @positive-click="handleVerifyProposal(prop)"
                    >
                      <template #trigger>
                        <NButton
                          size="tiny"
                          type="info"
                          secondary
                          :loading="repairLoading"
                        >
                          隔离验证
                        </NButton>
                      </template>
                      确认在所选环境执行隔离回归验证？该操作会向目标环境发送回放请求。
                    </NPopconfirm>
                    <NPopconfirm
                      v-if="prop.status === 'verified'"
                      @positive-click="handleApplyProposal(prop)"
                    >
                      <template #trigger>
                        <NButton
                          size="tiny"
                          type="success"
                          :loading="repairLoading"
                        >
                          确认应用
                        </NButton>
                      </template>
                      确认应用提案 #{{ prop.id }}？将更新用例并归档原版本（可随时回滚）。
                    </NPopconfirm>
                    <NPopconfirm
                      v-if="prop.status !== 'applied' && prop.status !== 'rejected'"
                      @positive-click="handleRejectProposal(prop)"
                    >
                      <template #trigger>
                        <NButton
                          size="tiny"
                          type="error"
                          quaternary
                          :loading="repairLoading"
                        >
                          拒绝
                        </NButton>
                      </template>
                      确认拒绝提案 #{{ prop.id }}？
                    </NPopconfirm>
                  </NSpace>
                </template>
                <pre class="diff-block">{{ prop.unified_diff || '(无文本差异)' }}</pre>
              </NCard>

              <div v-if="caseRevisions.length > 0">
                <div style="font-size: 12px; font-weight: 600; margin-bottom: 6px">
                  历史版本快照 ({{ caseRevisions.length }})
                </div>
                <NSpace :size="6" wrap>
                  <NPopconfirm
                    v-for="rev in caseRevisions"
                    :key="rev.id"
                    @positive-click="handleRollbackRevision(rev)"
                  >
                    <template #trigger>
                      <NButton
                        size="tiny"
                        secondary
                        :loading="repairLoading"
                      >
                        回滚至 v{{ rev.version }} ({{ rev.source }})
                      </NButton>
                    </template>
                    确认回滚至 v{{ rev.version }}？当前版本将自动归档。
                  </NPopconfirm>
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

          <NCard v-if="sseSnapshot" size="small" title="SSE 流式事件时间线">
            <SseTimelineViewer :sse="sseSnapshot" :interactive="false" />
          </NCard>

          <NCard v-if="wsSnapshot" size="small" title="WebSocket 会话时间线">
            <WsTimelineViewer
              :websocket="wsSnapshot"
              :status-code="wsHandshakeStatus"
              :ttfb-ms="wsTtfbMs"
            />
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
.run-kpi-grid {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 10px;
}

.kpi-unit {
  font-size: 13px;
  font-weight: 500;
  color: var(--ap-text-3);
  margin-left: 3px;
}

.run-meta {
  margin-top: 10px;
  display: flex;
  flex-wrap: wrap;
  gap: 14px;
  font-size: 12px;
  color: var(--ap-text-3);
}

.snapshot-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
}

.diff-block {
  margin: 0;
  padding: 10px;
  border-radius: var(--ap-radius-md);
  background: var(--ap-bg-subtle);
  border: 1px solid var(--ap-border);
  font-family: var(--ap-font-mono);
  font-size: 12px;
  overflow-x: auto;
  white-space: pre;
}

@media (max-width: 960px) {
  .run-kpi-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .snapshot-grid {
    grid-template-columns: 1fr;
  }
}
</style>
