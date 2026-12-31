<script lang="ts">
export interface LatestRequestGuard<TTarget> {
  begin(target: TTarget): number;
  invalidate(): void;
  isCurrent(token: number, target: TTarget): boolean;
}

/**
 * 请求序号守卫：仅最新发起的请求且目标（pid / caseId 等）仍有效时才允许回写状态。
 * invalidate() 用于切换项目或关闭上下文时立即作废在途响应。
 */
export function createLatestRequestGuard<TTarget>(
  isTargetActive?: (target: TTarget) => boolean,
): LatestRequestGuard<TTarget> {
  let seq = 0;
  let activeTarget: TTarget | undefined;
  return {
    begin(target: TTarget): number {
      seq += 1;
      activeTarget = target;
      return seq;
    },
    invalidate(): void {
      seq += 1;
      activeTarget = undefined;
    },
    isCurrent(token: number, target: TTarget): boolean {
      if (token !== seq || activeTarget !== target) return false;
      return isTargetActive ? isTargetActive(target) : true;
    },
  };
}
</script>

<script setup lang="ts">
import { computed, h, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { useAsyncAction } from '@/composables/useAsyncAction';
import { useTablePage } from '@/composables/useTablePage';
import { useWindowWidth } from '@/composables/useWindowWidth';
import { useRoute, useRouter } from 'vue-router';
import {
  NButton,
  NDataTable,
  NDropdown,
  NInput,
  NSelect,
  NSpace,
  NTag,
  NTooltip,
  NUpload,
  useDialog,
  useMessage,
  type DataTableColumns,
  type DropdownOption,
  type SelectOption,
  type UploadCustomRequestOptions,
} from 'naive-ui';
import {
  Download,
  FileCode2,
  MoreHorizontal,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Upload,
} from 'lucide-vue-next';
import {
  batchDeleteCases,
  batchReviewCases,
  batchUpdateCases,
  cloneCase,
  deleteCase,
  exportCasesPytest,
  exportProjectCasesYaml,
  getCaseYaml,
  importProjectCasesYaml,
  listCaseModules,
  listCasesByIds,
  listCasesPaged,
  triageDraftCases,
} from '@/api/cases';
import CaseBatchActionBar from '@/components/cases/CaseBatchActionBar.vue';
import CaseDetailAndSuiteModals from '@/components/cases/CaseDetailAndSuiteModals.vue';
import CaseModuleTreeSidebar from '@/components/cases/CaseModuleTreeSidebar.vue';
import CaseBatchUpdateModal from '@/components/cases/CaseBatchUpdateModal.vue';
import DraftTriagePanel from '@/components/cases/DraftTriagePanel.vue';
import { useProjectStore } from '@/stores/project';
import { extractApiErrorMessage } from '@/api/client';
import { extractHighRiskReviewDetail } from '@/utils/caseRisk';
import { listDataFiles } from '@/api/dataFiles';
import { listEndpointsPaged } from '@/api/endpoints';
import { createSuite, getSuite, listSuitesPaged, updateSuite } from '@/api/suites';
import type {
  CaseModuleSummary,
  CaseReviewStatus,
  DataFileSummary,
  DraftTriageResponse,
  EndpointRead,
  TestCaseBatchUpdateRequest,
  TestCaseRead,
  TestSuiteRead,
} from '@/api/types';
import CaseFormDrawer from '@/components/cases/CaseFormDrawer.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import HttpMethodBadge from '@/components/common/HttpMethodBadge.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import { useAiJobsStore } from '@/stores/aiJobs';
import {
  buildModuleTree,
  filterModuleTree,
  type ModuleTreeOption,
} from '@/utils/moduleTree';
import {
  downloadBlobFile,
  downloadTextFile,
  formatCaseTypeLabel,
  formatDateTime,
  formatModuleLabel,
  formatReviewStatusLabel,
  getCaseTypeTagType,
  getPriorityTagType,
  getReviewStatusTagType,
} from '@/utils/format';

const route = useRoute();
const router = useRouter();
const dialog = useDialog();
const message = useMessage();
const aiJobsStore = useAiJobsStore();

const pid = computed(() => Number(route.params.pid));
const cases = ref<TestCaseRead[]>([]);
const endpoints = ref<EndpointRead[]>([]);
const dataFiles = ref<DataFileSummary[]>([]);
const moduleSummaries = ref<CaseModuleSummary[]>([]);
const moduleSearch = ref('');
const moduleTreeCollapsed = ref(false);
const windowWidth = useWindowWidth();

const showSideTree = computed(() => windowWidth.value >= 1200 && !moduleTreeCollapsed.value);
const isActionsFixed = computed(() => windowWidth.value >= 768);

const filterEndpointId = ref<number | null>(null);
const filterModule = ref<string | null>(null);
const filterModulePrefix = ref(false);
const filterCaseType = ref<string | null>(null);
const filterReviewStatus = ref<CaseReviewStatus | null>(null);
const filterKeyword = ref('');
const hasActiveFilters = computed(() =>
  Boolean(
    filterEndpointId.value ||
      filterModule.value ||
      filterCaseType.value ||
      filterReviewStatus.value ||
      filterKeyword.value.trim(),
  ),
);

let keywordTimer: ReturnType<typeof setTimeout> | null = null;
let casesLoadSeq = 0;
let suppressKeywordWatch = false;

function clearKeywordDebounce(): void {
  if (keywordTimer) {
    clearTimeout(keywordTimer);
    keywordTimer = null;
  }
}

function resetCaseFilters(): void {
  clearKeywordDebounce();
  suppressKeywordWatch = true;
  filterEndpointId.value = null;
  filterModule.value = null;
  filterModulePrefix.value = false;
  filterCaseType.value = null;
  filterReviewStatus.value = null;
  filterKeyword.value = '';
  suppressKeywordWatch = false;
  pagination.page = 1;
  void loadCasesPage();
}
const checkedRowKeys = ref<number[]>([]);
const reviewing = ref(false);
const triaging = ref(false);
const triageResult = ref<DraftTriageResponse | null>(null);
const batchDeleting = ref(false);
const batchUpdating = ref(false);
const batchExporting = ref(false);
const batchUpdateModalVisible = ref(false);
const projectStore = useProjectStore();
const batchAuthProfileOptions = computed(() => {
  const opts = [{ label: 'none（不注入鉴权）', value: 'none' }];
  const profiles = projectStore.activeEnvironment?.auth_profiles ?? {};
  for (const name of Object.keys(profiles).sort()) {
    opts.push({ label: `${name}（环境角色槽位）`, value: name });
  }
  return opts;
});
const cloningId = ref<number | null>(null);

const formDrawerVisible = ref(false);
const editingCase = ref<TestCaseRead | null>(null);
const autoRunDebug = ref(false);

const addToSuiteModalVisible = ref(false);
const addToSuiteMode = ref<'existing' | 'new'>('existing');
const suitesList = ref<TestSuiteRead[]>([]);
const targetSuiteId = ref<number | null>(null);
const newSuiteName = ref('');
const addingToSuite = ref(false);

const detailDrawerVisible = ref(false);
const detailCase = ref<TestCaseRead | null>(null);
const detailYamlText = ref('');
const detailYamlLoading = ref(false);

const supportSeqGuard = createLatestRequestGuard<number>(
  (targetPid) => pid.value === targetPid,
);
const modulesSeqGuard = createLatestRequestGuard<number>(
  (targetPid) => pid.value === targetPid,
);
const detailSeqGuard = createLatestRequestGuard<number>(
  (targetCaseId) => detailCase.value?.id === targetCaseId,
);
const inspectSeqGuard = createLatestRequestGuard<number>();

const endpointFilterOptions = computed<SelectOption[]>(() =>
  endpoints.value.map((ep) => ({
    label: `${ep.method} ${ep.path}`,
    value: ep.id,
  })),
);

const totalProjectCasesCount = computed(() =>
  moduleSummaries.value.reduce((acc, item) => acc + item.count, 0),
);

const moduleTreeNodes = computed<ModuleTreeOption[]>(() =>
  buildModuleTree(moduleSummaries.value, formatModuleLabel),
);

const filteredModuleTreeNodes = computed<ModuleTreeOption[]>(() =>
  filterModuleTree(moduleTreeNodes.value, moduleSearch.value),
);

function handleSelectModuleDropdown(val: string | null): void {
  filterModule.value = val;
  filterModulePrefix.value = false;
  pagination.page = 1;
  void loadCasesPage();
}

const moduleFilterOptions = computed<SelectOption[]>(() =>
  moduleSummaries.value.map((m) => ({
    label: `${formatModuleLabel(m.module)} (${m.count})`,
    value: m.module,
  })),
);

const suiteOptions = computed<SelectOption[]>(() =>
  suitesList.value.map((s) => ({
    label: `${s.name} (${s.case_ids.length} 条用例)`,
    value: s.id,
  })),
);

const caseTypeOptions: SelectOption[] = [
  { label: '正向', value: 'positive' },
  { label: '边界', value: 'boundary' },
  { label: '异常', value: 'negative' },
  { label: '安全', value: 'security' },
  { label: '性能', value: 'performance' },
  { label: '幂等', value: 'idempotency' },
];

const reviewStatusOptions: SelectOption[] = [
  { label: '待审核草稿', value: 'draft' },
  { label: '已通过', value: 'approved' },
  { label: '已驳回', value: 'rejected' },
];

const { pagination, loading, offset, clampPageIfOutOfRange, bindHandlers } = useTablePage();
const { runAction } = useAsyncAction(message);
const loadError = ref(false);

async function loadSupportData(): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) return;
  const targetPid = pid.value;
  const token = supportSeqGuard.begin(targetPid);
  try {
    const [epRes, fileList, modList] = await Promise.all([
      listEndpointsPaged(targetPid, { limit: 500, offset: 0 }),
      listDataFiles(targetPid),
      listCaseModules(targetPid),
    ]);
    if (!supportSeqGuard.isCurrent(token, targetPid)) return;
    endpoints.value = epRes.items;
    dataFiles.value = fileList;
    moduleSummaries.value = modList;
  } catch (error) {
    if (!supportSeqGuard.isCurrent(token, targetPid)) return;
    // 辅助下拉列表失败不阻断用例表渲染，但需给出可感知告警
    message.warning(`用例辅助数据加载失败：${extractApiErrorMessage(error)}`);
  }
}

async function loadModulesOnly(): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) return;
  const targetPid = pid.value;
  const token = modulesSeqGuard.begin(targetPid);
  try {
    const modList = await listCaseModules(targetPid);
    if (!modulesSeqGuard.isCurrent(token, targetPid)) return;
    moduleSummaries.value = modList;
  } catch (error) {
    if (!modulesSeqGuard.isCurrent(token, targetPid)) return;
    message.warning(`用例模块统计加载失败：${extractApiErrorMessage(error)}`);
  }
}

async function _fetchCasesPage(allowFallback: boolean): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) return;
  const seq = ++casesLoadSeq;
  const targetPid = pid.value;
  let needRefetch = false;
  const ok = await runAction(
    async () => {
      const res = await listCasesPaged(targetPid, {
        endpointId: filterEndpointId.value,
        module: filterModule.value,
        modulePrefix: filterModulePrefix.value,
        caseType: filterCaseType.value,
        reviewStatus: filterReviewStatus.value,
        keyword: filterKeyword.value,
        limit: pagination.pageSize,
        offset: offset(),
      });
      if (seq !== casesLoadSeq || pid.value !== targetPid) {
        return true;
      }
      if (allowFallback && clampPageIfOutOfRange(res.total, res.items.length)) {
        needRefetch = true;
        return true;
      }
      cases.value = res.items;
      pagination.itemCount = res.total;
      checkedRowKeys.value = [];
      return true;
    },
    { loadingRef: loading },
  );
  if (seq !== casesLoadSeq || pid.value !== targetPid) {
    return;
  }
  loadError.value = ok === undefined;
  if (needRefetch) {
    await _fetchCasesPage(false);
  }
}

async function loadCasesPage(): Promise<void> {
  await _fetchCasesPage(true);
}

async function loadAll(): Promise<void> {
  await Promise.all([loadCasesPage(), loadSupportData()]);
}

function handleFilterChange(): void {
  clearKeywordDebounce();
  pagination.page = 1;
  void loadCasesPage();
}

const { handlePageChange, handlePageSizeChange } = bindHandlers(loadCasesPage);

function selectModule(mod: string | null, usePrefix = false): void {
  filterModule.value = mod;
  filterModulePrefix.value = Boolean(mod && usePrefix);
  pagination.page = 1;
  void loadCasesPage();
}

function openCreateForm(): void {
  editingCase.value = null;
  autoRunDebug.value = false;
  formDrawerVisible.value = true;
}

function openEditForm(row: TestCaseRead): void {
  editingCase.value = row;
  autoRunDebug.value = false;
  formDrawerVisible.value = true;
}

function openQuickDebugForm(row: TestCaseRead): void {
  editingCase.value = row;
  autoRunDebug.value = true;
  formDrawerVisible.value = true;
}

async function handleCloneCase(row: TestCaseRead): Promise<void> {
  cloningId.value = row.id;
  try {
    const cloned = await cloneCase(row.id);
    message.success(`已克隆副本「${cloned.name}」`);
    await Promise.all([loadCasesPage(), loadModulesOnly()]);
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    cloningId.value = null;
  }
}

async function openAddToSuiteModal(): Promise<void> {
  if (checkedRowKeys.value.length === 0) return;
  addToSuiteModalVisible.value = true;
  await runAction(async () => {
    suitesList.value = (await listSuitesPaged(pid.value, { limit: 500, offset: 0 })).items;
    if (suitesList.value.length > 0) {
      addToSuiteMode.value = 'existing';
      targetSuiteId.value = suitesList.value[0].id;
    } else {
      addToSuiteMode.value = 'new';
      targetSuiteId.value = null;
    }
    newSuiteName.value = '';
  });
}

async function handleConfirmAddToSuite(): Promise<void> {
  const selectedIds = [...checkedRowKeys.value];
  if (selectedIds.length === 0) return;
  if (addToSuiteMode.value === 'new' && !newSuiteName.value.trim()) {
    message.warning('请输入新测试集名称');
    return;
  }
  if (addToSuiteMode.value !== 'new' && !targetSuiteId.value) {
    message.warning('请选择目标测试集');
    return;
  }
  await runAction(
    async () => {
      if (addToSuiteMode.value === 'new') {
        const cleanName = newSuiteName.value.trim();
        await createSuite(pid.value, { name: cleanName, case_ids: selectedIds });
        message.success(`已创建测试集「${cleanName}」并加入 ${selectedIds.length} 条用例`);
        addToSuiteModalVisible.value = false;
        checkedRowKeys.value = [];
        return;
      }
      const latestSuite = await getSuite(targetSuiteId.value!);
      const existingSet = new Set(latestSuite.case_ids);
      const toAppend = selectedIds.filter((id) => !existingSet.has(id));
      if (toAppend.length === 0) {
        message.info(`所选 ${selectedIds.length} 条用例均已在测试集「${latestSuite.name}」中，无需重复添加`);
        addToSuiteModalVisible.value = false;
        return;
      }
      await updateSuite(latestSuite.id, { case_ids: [...latestSuite.case_ids, ...toAppend] });
      const skipped = selectedIds.length - toAppend.length;
      message.success(
        `已加入测试集「${latestSuite.name}」：新增 ${toAppend.length} 条` +
          (skipped > 0 ? `，跳过 ${skipped} 条已存在` : ''),
      );
      addToSuiteModalVisible.value = false;
      checkedRowKeys.value = [];
    },
    { loadingRef: addingToSuite },
  );
}

async function openDetailDrawer(row: TestCaseRead): Promise<void> {
  const targetCaseId = row.id;
  const token = detailSeqGuard.begin(targetCaseId);
  detailCase.value = row;
  detailDrawerVisible.value = true;
  detailYamlText.value = '';
  detailYamlLoading.value = true;
  try {
    const yamlText = await getCaseYaml(targetCaseId);
    if (!detailSeqGuard.isCurrent(token, targetCaseId)) return;
    detailYamlText.value = yamlText;
  } catch (error) {
    if (!detailSeqGuard.isCurrent(token, targetCaseId)) return;
    message.error(extractApiErrorMessage(error));
  } finally {
    if (detailSeqGuard.isCurrent(token, targetCaseId)) {
      detailYamlLoading.value = false;
    }
  }
}

async function runBatchReviewRequest(
  caseIds: number[],
  targetStatus: 'approved' | 'rejected',
  acknowledgeHighRisk = false,
): Promise<void> {
  if (caseIds.length === 0) return;
  reviewing.value = true;
  try {
    const res = await batchReviewCases(pid.value, {
      case_ids: caseIds,
      review_status: targetStatus,
      acknowledge_high_risk: acknowledgeHighRisk,
    });
    message.success(`已完成 ${res.updated} 条用例审核：${formatReviewStatusLabel(res.review_status)}`);
    if (triageResult.value) {
      const updatedSet = new Set(res.case_ids);
      triageResult.value = {
        ...triageResult.value,
        items: triageResult.value.items.map((item) =>
          updatedSet.has(item.case_id) ? { ...item, review_status: res.review_status } : item,
        ),
      };
    }
    await Promise.all([loadCasesPage(), loadModulesOnly()]);
  } catch (error) {
    const highRisk = targetStatus === 'approved' ? extractHighRiskReviewDetail(error) : null;
    if (!highRisk) {
      message.error(extractApiErrorMessage(error));
      return;
    }
    const riskyIdSet = new Set(highRisk.high_risk_cases.map((item) => item.id));
    const safeIds = caseIds.filter((id) => !riskyIdSet.has(id));
    dialog.warning({
      title: `检测到 ${highRisk.high_risk_cases.length} 条高危写操作用例`,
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
      positiveText: '确认已隔离测试库，强制全部通过',
      negativeText: safeIds.length > 0 ? `跳过高危，仅通过安全用例 (${safeIds.length})` : '取消',
      onPositiveClick: () => {
        void runBatchReviewRequest(caseIds, 'approved', true);
      },
      onNegativeClick: () => {
        if (safeIds.length > 0) {
          void runBatchReviewRequest(safeIds, 'approved', false);
        }
      },
    });
  } finally {
    reviewing.value = false;
  }
}

async function handleBatchReview(targetStatus: 'approved' | 'rejected'): Promise<void> {
  if (checkedRowKeys.value.length === 0) return;
  await runBatchReviewRequest([...checkedRowKeys.value], targetStatus, false);
}

async function handleRunDraftTriage(useSelectedIds: boolean): Promise<void> {
  const envId = projectStore.activeEnvId;
  if (!envId) {
    message.warning('请先在顶部环境选择器中选定一个目标测试环境后再执行草稿试跑分流');
    return;
  }
  const selectedIds = useSelectedIds ? [...checkedRowKeys.value] : [];
  if (useSelectedIds && selectedIds.length === 0) {
    message.warning('请先勾选需要试跑分流的用例');
    return;
  }
  await runAction(
    async () => {
      const res = await triageDraftCases(pid.value, {
        env_id: envId,
        case_ids: selectedIds.length > 0 ? selectedIds : null,
        endpoint_id: selectedIds.length === 0 ? filterEndpointId.value : null,
        module: selectedIds.length === 0 ? filterModule.value : null,
        include_non_draft: selectedIds.length > 0,
      });
      triageResult.value = res;
      message.success(
        `安全试跑分流完成：可一键批准 ${res.summary.ready_to_approve} 条 · 需重点核查 ${res.summary.needs_review} 条 · 高危跳过 ${res.summary.high_risk_manual} 条`,
      );
    },
    { loadingRef: triaging },
  );
}

async function handleInspectTriagedCase(caseId: number, mode: 'debug' | 'edit'): Promise<void> {
  const targetPid = pid.value;
  const token = inspectSeqGuard.begin(caseId);
  let target = cases.value.find((c) => c.id === caseId) ?? null;
  if (!target) {
    try {
      const loaded = await listCasesByIds(targetPid, [caseId]);
      if (!inspectSeqGuard.isCurrent(token, caseId) || pid.value !== targetPid) return;
      target = loaded[0] ?? null;
    } catch (error) {
      if (!inspectSeqGuard.isCurrent(token, caseId) || pid.value !== targetPid) return;
      message.error(extractApiErrorMessage(error));
      return;
    }
  }
  if (!inspectSeqGuard.isCurrent(token, caseId) || pid.value !== targetPid) return;
  if (!target) {
    message.warning(`未找到用例 #${caseId}，可能已被删除`);
    return;
  }
  if (mode === 'debug') {
    openQuickDebugForm(target);
  } else {
    openEditForm(target);
  }
}

async function handleBatchDelete(): Promise<void> {
  if (checkedRowKeys.value.length === 0) return;
  await runAction(
    async () => {
      const res = await batchDeleteCases(pid.value, { case_ids: checkedRowKeys.value });
      message.success(
        `已删除 ${res.deleted} 条用例${res.suites_updated > 0 ? `，同步更新 ${res.suites_updated} 个套件` : ''}`,
      );
      checkedRowKeys.value = [];
      const remainingOnPage = Math.max(0, cases.value.length - res.deleted);
      const estimatedTotal = Math.max(0, pagination.itemCount - res.deleted);
      clampPageIfOutOfRange(estimatedTotal, remainingOnPage);
      await Promise.all([loadCasesPage(), loadModulesOnly()]);
    },
    { loadingRef: batchDeleting },
  );
}

async function runBatchUpdateRequest(
  payload: TestCaseBatchUpdateRequest,
  acknowledgeHighRisk = false,
): Promise<void> {
  batchUpdating.value = true;
  try {
    const res = await batchUpdateCases(pid.value, {
      ...payload,
      acknowledge_high_risk: acknowledgeHighRisk,
    });
    message.success(`已批量更新 ${res.updated} 条用例并生成版本快照`);
    batchUpdateModalVisible.value = false;
    checkedRowKeys.value = [];
    await Promise.all([loadCasesPage(), loadModulesOnly()]);
  } catch (error) {
    const highRisk = extractHighRiskReviewDetail(error);
    if (!highRisk) {
      message.error(extractApiErrorMessage(error));
      return;
    }
    dialog.warning({
      title: `批量编辑将升级 ${highRisk.high_risk_cases.length} 条已通过用例为高危写操作`,
      content: `${highRisk.message}\n${highRisk.high_risk_cases
        .map((c) => `${c.case_code || `#${c.id}`} ${c.name}：${c.risk_reasons.join('；')}`)
        .join('\n')}`,
      positiveText: '确认已隔离测试库并强制应用',
      negativeText: '取消',
      onPositiveClick: () => {
        void runBatchUpdateRequest(payload, true);
      },
    });
  } finally {
    batchUpdating.value = false;
  }
}

async function handleBatchUpdateSubmit(payload: TestCaseBatchUpdateRequest): Promise<void> {
  await runBatchUpdateRequest(payload, false);
}

async function handleExportSelectedPytest(): Promise<void> {
  if (checkedRowKeys.value.length === 0) return;
  await runAction(
    async () => {
      const blob = await exportCasesPytest(pid.value, {
        case_ids: checkedRowKeys.value,
        env_id: projectStore.activeEnvId,
      });
      downloadBlobFile(`project_${pid.value}_cases_pytest.zip`, blob);
      message.success(`已导出 ${checkedRowKeys.value.length} 条用例的独立 Pytest 代码包`);
    },
    { loadingRef: batchExporting },
  );
}

async function handleDeleteCase(row: TestCaseRead): Promise<void> {
  await runAction(async () => {
    const remainingOnPage = cases.value.length - 1;
    await deleteCase(row.id);
    message.success(`已删除用例「${row.name}」`);
    if (remainingOnPage <= 0 && pagination.page > 1) {
      pagination.page -= 1;
    } else if (remainingOnPage <= 0 && filterModule.value) {
      // 当前模块已无更多用例，自动回退全部视图防停留在空模块
      filterModule.value = null;
      filterModulePrefix.value = false;
    }
    await Promise.all([loadCasesPage(), loadModulesOnly()]);
  });
}

async function handleExportProjectCases(): Promise<void> {
  await runAction(async () => {
    downloadTextFile(`project_${pid.value}_cases.yaml`, await exportProjectCasesYaml(pid.value));
  }, { successMessage: '已导出项目全量用例 YAML' });
}

async function handleImportCasesYaml(options: UploadCustomRequestOptions): Promise<void> {
  const file = options.file.file;
  if (!file) {
    options.onError();
    return;
  }
  const ok = await runAction(async () => {
    const res = await importProjectCasesYaml(pid.value, file);
    const downgradedHighRiskCount = res.cases.filter(
      (c) => c.risk_level === 'high' && c.review_status === 'draft',
    ).length;
    if (downgradedHighRiskCount > 0) {
      message.warning(
        `成功导入 ${res.total} 条用例；其中 ${downgradedHighRiskCount} 条高危写操作已强制降级为草稿（draft），请人工核查后审批`,
      );
    } else {
      message.success(`成功导入 ${res.total} 条用例`);
    }
    await loadAll();
    options.onFinish();
    return true;
  });
  if (!ok) options.onError();
}

const columns = computed<DataTableColumns<TestCaseRead>>(() => [
  { type: 'selection' },
  {
    title: '编号',
    key: 'case_code',
    width: 145,
    ellipsis: { tooltip: true },
    render: (row) => h('span', { class: 'mono-text' }, row.case_code || `#${row.id}`),
  },
  {
    title: '用例标题',
    key: 'name',
    width: 220,
    ellipsis: { tooltip: true },
    render: (row) =>
      row.risk_level === 'high'
        ? h(NSpace, { size: 6, align: 'center', wrap: false }, () => [
            h('span', { style: { fontWeight: '600' } }, row.name),
            h(
              NTooltip,
              null,
              {
                trigger: () =>
                  h(NTag, { type: 'error', size: 'tiny', bordered: false }, () => '高危写操作'),
                default: () => (row.risk_reasons ?? []).join('；') || '可能修改密码/权限或删除种子数据',
              },
            ),
          ])
        : h('span', { style: { fontWeight: '600' } }, row.name),
  },
  {
    title: '模块',
    key: 'module',
    width: 100,
    ellipsis: { tooltip: true },
    render: (row) => formatModuleLabel(row.module),
  },
  {
    title: '请求',
    key: 'request',
    width: 225,
    ellipsis: { tooltip: true },
    render: (row) =>
      h(NSpace, { size: 6, align: 'center', wrap: false }, () => [
        h(HttpMethodBadge, { method: row.request.method, size: 'xs' }),
        h('span', { class: 'mono-text' }, row.request.path),
      ]),
  },
  {
    title: '类型',
    key: 'case_type',
    width: 72,
    render: (row) =>
      h(
        NTag,
        { type: getCaseTypeTagType(row.case_type), size: 'small', bordered: false },
        () => formatCaseTypeLabel(row.case_type),
      ),
  },
  {
    title: '优先级',
    key: 'priority',
    width: 68,
    render: (row) => h(NTag, { type: getPriorityTagType(row.priority), size: 'small' }, () => row.priority),
  },
  {
    title: '审核状态',
    key: 'review_status',
    width: 96,
    render: (row) =>
      h(
        NTag,
        { type: getReviewStatusTagType(row.review_status), size: 'small', bordered: false },
        () => formatReviewStatusLabel(row.review_status),
      ),
  },
  {
    title: '来源',
    key: 'is_ai_generated',
    width: 64,
    render: (row) =>
      row.is_ai_generated
        ? h(NTag, { type: 'info', size: 'tiny', bordered: false }, () => 'AI')
        : h(NTag, { size: 'tiny', bordered: false }, () => '手工'),
  },
  {
    title: '更新时间',
    key: 'updated_at',
    width: 150,
    render: (row) => formatDateTime(row.updated_at),
  },
  {
    title: '操作',
    key: 'actions',
    width: 196,
    fixed: isActionsFixed.value ? 'right' : undefined,
    render: (row) => {
      const moreOptions: DropdownOption[] = [
        { label: '详情', key: 'detail' },
        { label: '删除', key: 'delete' },
      ];
      return h(NSpace, { size: 4, wrap: false, align: 'center' }, () => [
        h(
          NButton,
          { size: 'tiny', type: 'success', secondary: true, onClick: () => openQuickDebugForm(row) },
          () => '试跑',
        ),
        h(NButton, { size: 'tiny', onClick: () => openEditForm(row) }, () => '编辑'),
        h(
          NButton,
          {
            size: 'tiny',
            quaternary: true,
            loading: cloningId.value === row.id,
            onClick: () => void handleCloneCase(row),
          },
          () => '克隆',
        ),
        h(
          NDropdown,
          {
            trigger: 'click',
            options: moreOptions,
            onSelect: (key: string | number) => {
              if (key === 'detail') {
                void openDetailDrawer(row);
              } else if (key === 'delete') {
                dialog.warning({
                  title: '删除测试用例',
                  content: `确定删除用例「${row.name}」吗？`,
                  positiveText: '删除',
                  negativeText: '取消',
                  onPositiveClick: () => handleDeleteCase(row),
                });
              }
            },
          },
          {
            default: () =>
              h(
                NButton,
                { size: 'tiny', quaternary: true, 'aria-label': '更多操作' },
                { icon: () => h(MoreHorizontal, { size: 14 }) },
              ),
          },
        ),
      ]);
    },
  },
]);

watch(pid, () => {
  supportSeqGuard.invalidate();
  modulesSeqGuard.invalidate();
  detailSeqGuard.invalidate();
  inspectSeqGuard.invalidate();
  endpoints.value = [];
  dataFiles.value = [];
  moduleSummaries.value = [];
  detailYamlText.value = '';
  detailYamlLoading.value = false;
  clearKeywordDebounce();
  pagination.page = 1;
  suppressKeywordWatch = true;
  filterEndpointId.value = null;
  filterModule.value = null;
  filterModulePrefix.value = false;
  filterCaseType.value = null;
  filterReviewStatus.value = null;
  filterKeyword.value = '';
  suppressKeywordWatch = false;
  checkedRowKeys.value = [];
  triageResult.value = null;
  void loadAll();
});

watch(
  filterKeyword,
  (val, oldVal) => {
    if (suppressKeywordWatch || val === oldVal) return;
    clearKeywordDebounce();
    keywordTimer = setTimeout(() => {
      keywordTimer = null;
      handleFilterChange();
    }, 250);
  },
  { flush: 'sync' },
);

watch(
  () => aiJobsStore.lastCompletedStamp,
  () => {
    if (aiJobsStore.activeProjectId === pid.value) {
      void loadAll();
    }
  },
);

onMounted(() => {
  const rawEid = Number(route.query.endpoint_id);
  filterEndpointId.value = Number.isInteger(rawEid) && rawEid > 0 ? rawEid : null;
  void loadAll();
});

onBeforeUnmount(() => {
  if (keywordTimer) {
    clearTimeout(keywordTimer);
    keywordTimer = null;
  }
});
</script>

<template>
  <div class="ap-page">
    <PageHeader
      title="测试用例库"
      subtitle="维护八大要素标准化接口用例，支持模块树分层、批量审核与 YAML 双向同步。"
    >
      <template #title-extra>
        <NTag size="small" :bordered="false" class="mono-text">
          共 {{ totalProjectCasesCount }} 条
        </NTag>
      </template>
      <template #actions>
        <NButton
          v-if="windowWidth >= 1200"
          size="small"
          quaternary
          @click="moduleTreeCollapsed = !moduleTreeCollapsed"
        >
          <template #icon>
            <PanelLeftOpen v-if="moduleTreeCollapsed" :size="14" />
            <PanelLeftClose v-else :size="14" />
          </template>
          {{ moduleTreeCollapsed ? '展开模块树' : '收起模块树' }}
        </NButton>
        <NButton
          size="small"
          type="info"
          secondary
          :loading="triaging"
          @click="handleRunDraftTriage(checkedRowKeys.length > 0)"
        >
          <template #icon><ShieldCheck :size="14" /></template>
          {{ checkedRowKeys.length > 0 ? `安全试跑分流 (${checkedRowKeys.length})` : '草稿试跑分流' }}
        </NButton>
        <NButton size="small" secondary @click="handleExportProjectCases">
          <template #icon><Download :size="14" /></template>
          导出 YAML
        </NButton>
        <NUpload accept=".yaml,.yml" :show-file-list="false" :custom-request="handleImportCasesYaml">
          <NButton size="small" secondary>
            <template #icon><Upload :size="14" /></template>
            导入 YAML
          </NButton>
        </NUpload>
        <NButton
          size="small"
          quaternary
          :loading="loading"
          aria-label="刷新用例列表"
          title="刷新"
          @click="loadAll"
        >
          <template #icon><RefreshCw :size="14" /></template>
        </NButton>
        <NButton size="small" type="primary" @click="openCreateForm">
          <template #icon><Plus :size="14" /></template>
          新建用例
        </NButton>
      </template>
    </PageHeader>

    <div class="ap-surface">
      <div class="cases-workbench" :class="{ 'has-tree': showSideTree }">
        <CaseModuleTreeSidebar
          v-if="showSideTree"
          v-model:module-search="moduleSearch"
          :filter-module="filterModule"
          :total-project-cases-count="totalProjectCasesCount"
          :nodes="filteredModuleTreeNodes"
          @select="selectModule"
        />

        <div class="cases-main-pane">
          <div class="ap-toolbar">
            <div class="ap-toolbar-filters">
              <NSelect
                v-if="!showSideTree"
                v-model:value="filterModule"
                :options="moduleFilterOptions"
                placeholder="按模块过滤"
                clearable
                filterable
                size="small"
                style="width: 165px"
                @update:value="handleSelectModuleDropdown"
              />
              <NSelect
                v-model:value="filterEndpointId"
                :options="endpointFilterOptions"
                placeholder="按关联接口过滤"
                clearable
                filterable
                size="small"
                style="width: 210px"
                @update:value="handleFilterChange"
              />
              <NSelect
                v-model:value="filterCaseType"
                :options="caseTypeOptions"
                placeholder="用例类型"
                clearable
                size="small"
                style="width: 120px"
                @update:value="handleFilterChange"
              />
              <NSelect
                v-model:value="filterReviewStatus"
                :options="reviewStatusOptions"
                placeholder="审核状态"
                clearable
                size="small"
                style="width: 132px"
                @update:value="handleFilterChange"
              />
              <NInput
                v-model:value="filterKeyword"
                placeholder="搜索编号 / 模块 / 标题"
                clearable
                size="small"
                style="width: 210px"
                @keyup.enter="handleFilterChange"
              />
              <NButton v-if="hasActiveFilters" size="small" quaternary @click="resetCaseFilters">
                <template #icon><RotateCcw :size="13" /></template>
                重置
              </NButton>
            </div>
          </div>

          <CaseBatchActionBar
            :selected-count="checkedRowKeys.length"
            :reviewing="reviewing"
            :triaging="triaging"
            :deleting="batchDeleting"
            :exporting="batchExporting"
            @add-to-suite="openAddToSuiteModal"
            @batch-edit="batchUpdateModalVisible = true"
            @batch-delete="handleBatchDelete"
            @export-pytest="handleExportSelectedPytest"
            @triage-selected="handleRunDraftTriage(true)"
            @approve-selected="handleBatchReview('approved')"
            @reject-selected="handleBatchReview('rejected')"
          />

          <DraftTriagePanel
            v-if="triageResult"
            :result="triageResult"
            :approving="reviewing"
            @approve-safe="(ids) => runBatchReviewRequest(ids, 'approved', false)"
            @approve-high-risk="(ids) => runBatchReviewRequest(ids, 'approved', false)"
            @inspect-case="handleInspectTriagedCase"
            @close="triageResult = null"
          />

          <EmptyState
            v-if="!loading && !loadError && cases.length === 0 && pagination.itemCount === 0 && !hasActiveFilters"
            :icon="FileCode2"
            title="当前项目暂无测试用例"
            description="可以手工新建标准化用例、导入 YAML，或前往接口资产页通过 AI 批量生成。"
          >
            <template #actions>
              <NButton size="small" type="primary" @click="openCreateForm">
                <template #icon><Plus :size="14" /></template>
                新建用例
              </NButton>
              <NButton size="small" secondary @click="router.push(`/projects/${pid}/endpoints`)">
                前往接口资产 AI 生成
              </NButton>
            </template>
          </EmptyState>

          <NDataTable
            v-else
            v-model:checked-row-keys="checkedRowKeys"
            remote
            :columns="columns"
            :data="cases"
            :loading="loading"
            :pagination="pagination"
            :row-key="(row: TestCaseRead) => row.id"
            :scroll-x="1370"
            size="small"
            @update:page="handlePageChange"
            @update:page-size="handlePageSizeChange"
          />
        </div>
      </div>
    </div>

    <CaseBatchUpdateModal
      v-model:show="batchUpdateModalVisible"
      :case-ids="checkedRowKeys"
      :auth-profile-options="batchAuthProfileOptions"
      :saving="batchUpdating"
      @submit="handleBatchUpdateSubmit"
    />

    <CaseFormDrawer
      v-model:show="formDrawerVisible"
      :project-id="pid"
      :editing-case="editingCase"
      :endpoints="endpoints"
      :data-files="dataFiles"
      :auto-run-debug="autoRunDebug"
      @saved="loadAll"
    />

    <CaseDetailAndSuiteModals
      v-model:add-to-suite-modal-visible="addToSuiteModalVisible"
      v-model:add-to-suite-mode="addToSuiteMode"
      v-model:target-suite-id="targetSuiteId"
      v-model:new-suite-name="newSuiteName"
      v-model:detail-drawer-visible="detailDrawerVisible"
      :selected-count="checkedRowKeys.length"
      :suites-empty="suitesList.length === 0"
      :suite-options="suiteOptions"
      :adding-to-suite="addingToSuite"
      :detail-case="detailCase"
      :detail-yaml-text="detailYamlText"
      :detail-yaml-loading="detailYamlLoading"
      @confirm-add-to-suite="handleConfirmAddToSuite"
      @go-suites="router.push(`/projects/${pid}/suites`)"
    />
  </div>
</template>

<style scoped>
.cases-workbench {
  display: block;
  width: 100%;
  min-width: 0;
}

.cases-workbench.has-tree {
  display: grid;
  grid-template-columns: 230px minmax(0, 1fr);
  gap: 16px;
  align-items: start;
}

.cases-main-pane {
  min-width: 0;
  max-width: 100%;
  overflow: hidden;
}
</style>
