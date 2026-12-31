<script lang="ts">
import { computed as vueComputed, ref as vueRef, type Ref } from 'vue';
import { extractApiErrorMessage as extractEndpointDomainErrorMessage } from '@/api/client';
import type {
  DomainContextBudgetPreview as DomainContextBudgetPreviewRecord,
  DomainContextSpec as DomainContextSpecRecord,
  EndpointDomainContextRead as EndpointDomainContextReadRecord,
  EndpointRead as EndpointReadRecord,
  EnvironmentRead as EnvironmentReadRecord,
  ProjectCoverageReport as ProjectCoverageReportRecord,
} from '@/api/types';
import {
  cloneDomainContext as cloneEndpointDomainContext,
  createEmptyDomainContext as createEmptyEndpointDomainContext,
  normalizeDomainContext as normalizeEndpointDomainContext,
  validateDomainContextSpec as validateEndpointDomainContextSpec,
} from '@/utils/domainContext';

export interface EndpointDomainDrawerNotify {
  warning?: (message: string) => void;
  success?: (message: string) => void;
  error?: (message: string) => void;
}

export interface EndpointDomainDrawerDeps {
  getEndpointDomainContext: (endpointId: number) => Promise<EndpointDomainContextReadRecord>;
  updateEndpointDomainContext: (
    endpointId: number,
    payload: DomainContextSpecRecord,
  ) => Promise<EndpointDomainContextReadRecord>;
  onEndpointUpdated?: (endpointId: number, domainContext: DomainContextSpecRecord) => void;
  notify?: EndpointDomainDrawerNotify;
}

/**
 * 端点领域规则抽屉守卫：递增序号 + 目标端点 ID 双重校验丢弃迟到响应，
 * 加载/保存期间禁止保存与关闭，防止旧端点响应覆写新端点草稿。
 */
export function createEndpointDomainDrawerGuard(deps: EndpointDomainDrawerDeps) {
  let domainLoadSeq = 0;
  const visible = vueRef(false);
  const target = vueRef<EndpointReadRecord | null>(null);
  const loading = vueRef(false);
  const saving = vueRef(false);
  const draft = vueRef<DomainContextSpecRecord>(createEmptyEndpointDomainContext());
  const budgetPreview = vueRef<DomainContextBudgetPreviewRecord | null>(null);
  const locked = vueComputed(() => loading.value || saving.value);

  async function openDrawer(ep: EndpointReadRecord): Promise<void> {
    const reqSeq = ++domainLoadSeq;
    const reqId = ep.id;
    target.value = ep;
    draft.value = cloneEndpointDomainContext(ep.domain_context);
    budgetPreview.value = null;
    visible.value = true;
    loading.value = true;
    try {
      const res = await deps.getEndpointDomainContext(reqId);
      if (reqSeq !== domainLoadSeq || target.value?.id !== reqId || !visible.value) {
        return;
      }
      draft.value = cloneEndpointDomainContext(res.domain_context);
      budgetPreview.value = res.budget_preview;
    } catch (error) {
      if (reqSeq === domainLoadSeq && target.value?.id === reqId && visible.value) {
        deps.notify?.error?.(extractEndpointDomainErrorMessage(error));
      }
    } finally {
      if (reqSeq === domainLoadSeq) {
        loading.value = false;
      }
    }
  }

  async function handleSave(): Promise<boolean> {
    if (!target.value || loading.value || saving.value) return false;
    const err = validateEndpointDomainContextSpec(draft.value);
    if (err) {
      deps.notify?.warning?.(err);
      return false;
    }
    const targetId = target.value.id;
    const payload = normalizeEndpointDomainContext(draft.value);
    saving.value = true;
    try {
      const res = await deps.updateEndpointDomainContext(targetId, payload);
      const nextContext = cloneEndpointDomainContext(res.domain_context);
      deps.onEndpointUpdated?.(targetId, nextContext);
      if (target.value?.id === targetId) {
        draft.value = nextContext;
        budgetPreview.value = res.budget_preview;
        visible.value = false;
      }
      deps.notify?.success?.('端点级领域业务规则已保存（不影响 OpenAPI 契约哈希）');
      return true;
    } catch (error) {
      if (target.value?.id === targetId) {
        deps.notify?.error?.(extractEndpointDomainErrorMessage(error));
      }
      return false;
    } finally {
      saving.value = false;
    }
  }

  function requestClose(): boolean {
    if (locked.value) return false;
    visible.value = false;
    return true;
  }

  function setVisible(nextVisible: boolean): boolean {
    if (nextVisible) {
      visible.value = true;
      return true;
    }
    return requestClose();
  }

  return {
    visible,
    target,
    loading,
    saving,
    draft,
    budgetPreview,
    locked,
    openDrawer,
    handleSave,
    requestClose,
    setVisible,
    endpointDomainDrawerVisible: visible,
    endpointDomainTarget: target,
    endpointDomainLoading: loading,
    endpointDomainSaving: saving,
    endpointDomainDraft: draft,
    endpointBudgetPreview: budgetPreview,
    openEndpointDomainDrawer: openDrawer,
    handleSaveEndpointDomainContext: handleSave,
  };
}

export interface EndpointsRequestControllerDeps {
  getPid: () => number;
  getProjectCoverage: (pid: number) => Promise<ProjectCoverageReportRecord>;
  listEnvironments: (pid: number) => Promise<EnvironmentReadRecord[]>;
  onCoverageError?: (error: unknown) => void;
}

export interface EndpointsRequestController {
  coverageModalVisible: Ref<boolean>;
  coverageLoading: Ref<boolean>;
  projectCoverage: Ref<ProjectCoverageReportRecord | null>;
  environments: Ref<EnvironmentReadRecord[]>;
  openProjectCoverageModal: () => Promise<void>;
  loadEnvironmentsData: () => Promise<void>;
  resetForProjectChange: () => void;
}

/**
 * 端点视图请求守卫控制器：覆盖率弹窗预加载与环境列表分别以递增序号 + 目标项目 ID 双重校验，
 * 仅最新请求可写入数据、弹出错误或关闭 loading；切项目立即关闭弹窗并作废在途请求。
 */
export function createEndpointsRequestController(
  deps: EndpointsRequestControllerDeps,
): EndpointsRequestController {
  const coverageModalVisible = vueRef(false);
  const coverageLoading = vueRef(false);
  const projectCoverage = vueRef<ProjectCoverageReportRecord | null>(null);
  const environments = vueRef<EnvironmentReadRecord[]>([]);
  let coverageReqSeq = 0;
  let envReqSeq = 0;

  async function openProjectCoverageModal(): Promise<void> {
    const targetPid = deps.getPid();
    const seq = ++coverageReqSeq;
    coverageModalVisible.value = true;
    coverageLoading.value = true;
    try {
      const report = await deps.getProjectCoverage(targetPid);
      if (seq !== coverageReqSeq || deps.getPid() !== targetPid) return;
      projectCoverage.value = report;
    } catch (error) {
      if (seq !== coverageReqSeq || deps.getPid() !== targetPid) return;
      deps.onCoverageError?.(error);
    } finally {
      if (seq === coverageReqSeq && deps.getPid() === targetPid) {
        coverageLoading.value = false;
      }
    }
  }

  async function loadEnvironmentsData(): Promise<void> {
    const targetPid = deps.getPid();
    if (!Number.isInteger(targetPid) || targetPid <= 0) {
      environments.value = [];
      return;
    }
    const seq = ++envReqSeq;
    try {
      const list = await deps.listEnvironments(targetPid);
      if (seq !== envReqSeq || deps.getPid() !== targetPid) return;
      environments.value = list;
    } catch {
      if (seq !== envReqSeq || deps.getPid() !== targetPid) return;
      environments.value = [];
    }
  }

  function resetForProjectChange(): void {
    coverageReqSeq += 1;
    envReqSeq += 1;
    coverageModalVisible.value = false;
    coverageLoading.value = false;
    projectCoverage.value = null;
    environments.value = [];
  }

  return {
    coverageModalVisible,
    coverageLoading,
    projectCoverage,
    environments,
    openProjectCoverageModal,
    loadEnvironmentsData,
    resetForProjectChange,
  };
}
</script>

<script setup lang="ts">
import { computed, h, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  NButton,
  NDataTable,
  NDrawer,
  NDrawerContent,
  NDropdown,
  NInput,
  NSelect,
  NSpace,
  NSpin,
  NTag,
  NUpload,
  useMessage,
  type DataTableColumns,
  type DropdownOption,
  type SelectOption,
  type UploadCustomRequestOptions,
} from 'naive-ui';
import {
  BookOpen,
  Boxes,
  ChevronDown,
  GitBranch,
  Layers,
  Link2,
  RefreshCw,
  RotateCcw,
  Server,
  ShieldCheck,
  Upload,
} from 'lucide-vue-next';
import { extractApiErrorMessage } from '@/api/client';
import {
  getEndpointCoveragePreview,
  getEndpointDomainContext,
  getProjectCoverage,
  importOpenApi,
  listEndpoints,
  listEndpointsPaged,
  updateEndpointDomainContext,
} from '@/api/endpoints';
import { listEnvironments } from '@/api/environments';
import { listLlmConfigs } from '@/api/llmConfigs';
import type {
  EndpointCoverageReport,
  EndpointRead,
  LLMConfigRead,
  TestCaseCreate,
} from '@/api/types';
import CaseFormDrawer from '@/components/cases/CaseFormDrawer.vue';
import CodeEditor from '@/components/common/CodeEditor.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import HttpMethodBadge from '@/components/common/HttpMethodBadge.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import DomainContextEditor from '@/components/domain/DomainContextEditor.vue';
import EndpointDiffModal from '@/components/endpoints/EndpointDiffModal.vue';
import EndpointGenerateModal from '@/components/endpoints/EndpointGenerateModal.vue';
import EndpointImportModal from '@/components/endpoints/EndpointImportModal.vue';
import EndpointMockDrawer from '@/components/endpoints/EndpointMockDrawer.vue';
import GenerateFlowWizard from '@/components/endpoints/GenerateFlowWizard.vue';
import { useAsyncAction } from '@/composables/useAsyncAction';
import { useTablePage } from '@/composables/useTablePage';
import { useWindowWidth } from '@/composables/useWindowWidth';
import { useProjectStore } from '@/stores/project';
import { hasDomainContextContent } from '@/utils/domainContext';
import { formatEndpointSummary, formatJsonPretty, formatTagLabel } from '@/utils/format';
import { buildDraftFromEndpoint } from '@/utils/responsePicker';

const route = useRoute();
const router = useRouter();
const message = useMessage();
const projectStore = useProjectStore();

const pid = computed(() => Number(route.params.pid));
const importing = ref(false);
const endpoints = ref<EndpointRead[]>([]);
const wizardEndpoints = ref<EndpointRead[]>([]);
const checkedRowKeys = ref<number[]>([]);
const llmConfigs = ref<LLMConfigRead[]>([]);
const {
  coverageModalVisible,
  coverageLoading,
  projectCoverage,
  environments,
  openProjectCoverageModal,
  loadEnvironmentsData,
  resetForProjectChange: resetEndpointsRequestController,
} = createEndpointsRequestController({
  getPid: () => pid.value,
  getProjectCoverage,
  listEnvironments,
  onCoverageError: (error) => message.error(extractApiErrorMessage(error)),
});

const { pagination, loading, offset, clampPageIfOutOfRange, bindHandlers } = useTablePage();
const { runAction } = useAsyncAction(message);
const loadError = ref(false);
const windowWidth = useWindowWidth();
const isActionsFixed = computed(() => windowWidth.value >= 768);

const filterMethod = ref<string | null>(null);
const filterTag = ref('');
const filterKeyword = ref('');

const hasActiveFilter = computed(() =>
  Boolean(filterMethod.value || filterTag.value.trim() || filterKeyword.value.trim()),
);

const detailDrawerVisible = ref(false);
const selectedEndpoint = ref<EndpointRead | null>(null);

const {
  visible: endpointDomainDrawerVisible,
  target: endpointDomainTarget,
  loading: endpointDomainLoading,
  saving: endpointDomainSaving,
  draft: endpointDomainDraft,
  budgetPreview: endpointBudgetPreview,
  locked: endpointDomainLocked,
  openDrawer: openEndpointDomainDrawer,
  handleSave: handleSaveEndpointDomainContext,
  requestClose: closeEndpointDomainDrawer,
  setVisible: setEndpointDomainDrawerVisible,
} = createEndpointDomainDrawerGuard({
  getEndpointDomainContext,
  updateEndpointDomainContext,
  notify: message,
  onEndpointUpdated: (targetId, domainContext) => {
    endpoints.value = endpoints.value.map((item) =>
      item.id === targetId ? { ...item, domain_context: domainContext } : item,
    );
    if (selectedEndpoint.value?.id === targetId) {
      selectedEndpoint.value = { ...selectedEndpoint.value, domain_context: domainContext };
    }
  },
});

const quickDebugVisible = ref(false);
const quickDebugDraft = ref<Partial<TestCaseCreate> | null>(null);

function openQuickDebug(ep: EndpointRead): void {
  quickDebugDraft.value = buildDraftFromEndpoint(ep);
  quickDebugVisible.value = true;
}

const genModalVisible = ref(false);
const genTargetEndpoint = ref<EndpointRead | null>(null);

const batchModalVisible = ref(false);
const endpointCoveragePreview = ref<EndpointCoverageReport | null>(null);

const flowWizardVisible = ref(false);
const importCenterVisible = ref(false);
const mockDrawerVisible = ref(false);
const methodOptions: SelectOption[] = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH'].map((m) => ({
  label: m,
  value: m,
}));

const llmOptions = computed<SelectOption[]>(() =>
  llmConfigs.value.map((cfg) => ({
    label: `${cfg.name} (${cfg.model})${cfg.is_default ? ' [默认]' : ''}`,
    value: cfg.id,
  })),
);

const envOptions = computed<SelectOption[]>(() =>
  environments.value.map((env) => ({
    label: `${env.name} (${env.base_url})`,
    value: env.id,
  })),
);

const toolDropdownOptions = computed<DropdownOption[]>(() => [
  {
    label: '契约 Mock 桩',
    key: 'mock',
    icon: () => h(Server, { size: 14 }),
  },
  {
    label: '多维度覆盖率评估',
    key: 'coverage',
    disabled: pagination.itemCount === 0 && endpoints.value.length === 0,
    icon: () => h(ShieldCheck, { size: 14 }),
  },
]);

function handleToolSelect(key: string): void {
  if (key === 'mock') {
    mockDrawerVisible.value = true;
  } else if (key === 'coverage') {
    void openProjectCoverageModal();
  }
}

let searchTimer: ReturnType<typeof setTimeout> | null = null;
let endpointsLoadSeq = 0;
let coveragePreviewSeq = 0;
let flowEndpointsSeq = 0;
let suppressSearchWatch = false;

function clearSearchDebounce(): void {
  if (searchTimer) {
    clearTimeout(searchTimer);
    searchTimer = null;
  }
}

async function _fetchEndpointsData(allowFallback: boolean): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) return;
  const seq = ++endpointsLoadSeq;
  const targetPid = pid.value;
  let needRefetch = false;
  const ok = await runAction(
    async () => {
      const res = await listEndpointsPaged(targetPid, {
        method: filterMethod.value ?? undefined,
        tag: filterTag.value || undefined,
        keyword: filterKeyword.value || undefined,
        limit: pagination.pageSize,
        offset: offset(),
      });
      if (seq !== endpointsLoadSeq || pid.value !== targetPid) {
        return true;
      }
      if (allowFallback && clampPageIfOutOfRange(res.total, res.items.length)) {
        needRefetch = true;
        return true;
      }
      endpoints.value = res.items;
      pagination.itemCount = res.total;
      const validIds = new Set(endpoints.value.map((e) => e.id));
      checkedRowKeys.value = checkedRowKeys.value.filter((id) => validIds.has(id));
      return true;
    },
    { loadingRef: loading },
  );
  if (seq !== endpointsLoadSeq || pid.value !== targetPid) {
    return;
  }
  loadError.value = ok === undefined;
  if (needRefetch) {
    await _fetchEndpointsData(false);
  }
}

async function loadEndpointsData(): Promise<void> {
  await _fetchEndpointsData(true);
}

function handleFilterSearch(): void {
  clearSearchDebounce();
  pagination.page = 1;
  void loadEndpointsData();
}

function resetFilters(): void {
  clearSearchDebounce();
  suppressSearchWatch = true;
  filterMethod.value = null;
  filterTag.value = '';
  filterKeyword.value = '';
  suppressSearchWatch = false;
  handleFilterSearch();
}

const { handlePageChange, handlePageSizeChange } = bindHandlers(loadEndpointsData);

async function openFlowWizard(): Promise<void> {
  const targetPid = pid.value;
  const seq = ++flowEndpointsSeq;
  wizardEndpoints.value = endpoints.value;
  flowWizardVisible.value = true;
  if (pagination.itemCount > endpoints.value.length && Number.isInteger(targetPid) && targetPid > 0) {
    try {
      const all = await listEndpoints(targetPid);
      if (seq !== flowEndpointsSeq || pid.value !== targetPid) return;
      wizardEndpoints.value = all;
    } catch {
      if (seq !== flowEndpointsSeq || pid.value !== targetPid) return;
      message.warning('全量接口加载失败，当前仅基于当前页接口生成串联流程');
    }
  }
}

async function loadLlmList(): Promise<void> {
  try {
    llmConfigs.value = await listLlmConfigs();
  } catch {
    llmConfigs.value = [];
  }
}

async function handleOpenApiUpload(options: UploadCustomRequestOptions): Promise<void> {
  const file = options.file.file;
  if (!file) {
    options.onError();
    return;
  }
  importing.value = true;
  try {
    const res = await importOpenApi(pid.value, file);
    message.success(
      `OpenAPI 导入成功：共 ${res.total} 个接口（新增 ${res.created}，更新 ${res.updated}）`,
    );
    await loadEndpointsData();
    options.onFinish();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
    options.onError();
  } finally {
    importing.value = false;
  }
}

function openDetailDrawer(ep: EndpointRead): void {
  selectedEndpoint.value = ep;
  detailDrawerVisible.value = true;
}

function openGenerateModal(ep: EndpointRead): void {
  const seq = ++coveragePreviewSeq;
  const targetEndpointId = ep.id;
  genTargetEndpoint.value = ep;
  endpointCoveragePreview.value = null;
  genModalVisible.value = true;
  const isCurrentPreviewTarget = (): boolean =>
    seq === coveragePreviewSeq &&
    genModalVisible.value &&
    genTargetEndpoint.value?.id === targetEndpointId;
  void getEndpointCoveragePreview(ep.id)
    .then((rep) => {
      if (!isCurrentPreviewTarget()) return;
      endpointCoveragePreview.value = rep;
    })
    .catch(() => {
      if (!isCurrentPreviewTarget()) return;
      endpointCoveragePreview.value = null;
    });
}

function openBatchModal(): void {
  if (checkedRowKeys.value.length === 0) {
    message.warning('请先勾选至少一个接口');
    return;
  }
  batchModalVisible.value = true;
}

const columns = computed<DataTableColumns<EndpointRead>>(() => [
  { type: 'selection' },
  {
    title: '编号',
    key: 'id',
    width: 64,
    render: (row) => h('span', { class: 'mono-text', style: { opacity: '0.7' } }, `#${row.id}`),
  },
  {
    title: '方法',
    key: 'method',
    width: 84,
    render: (row) => h(HttpMethodBadge, { method: row.method, size: 'sm' }),
  },
  {
    title: '路径',
    key: 'path',
    render: (row) =>
      h(NSpace, { size: 6, align: 'center' }, () => [
        h('span', { class: 'mono-text', style: { fontWeight: '600' } }, row.path),
        hasDomainContextContent(row.domain_context)
          ? h(NTag, { type: 'success', size: 'tiny', bordered: false }, () => '业务规则')
          : null,
        row.is_deprecated
          ? h(NTag, { type: 'warning', size: 'tiny', bordered: false }, () => '已废弃')
          : null,
      ]),
  },
  {
    title: '摘要',
    key: 'summary',
    ellipsis: { tooltip: true },
    render: (row) => formatEndpointSummary(row.summary),
  },
  {
    title: '标签',
    key: 'tags',
    width: 180,
    render: (row) =>
      h(
        NSpace,
        { size: 4, wrap: true },
        () =>
          row.tags.map((tag) =>
            h(NTag, { size: 'tiny', bordered: false }, () => formatTagLabel(tag)),
          ),
      ),
  },
  {
    title: '操作',
    key: 'actions',
    width: 320,
    fixed: isActionsFixed.value ? 'right' : undefined,
    render: (row) =>
      h(NSpace, { size: 6 }, () => [
        h(
          NButton,
          { size: 'tiny', type: 'success', secondary: true, onClick: () => openQuickDebug(row) },
          () => '调试',
        ),
        h(
          NButton,
          { size: 'tiny', secondary: true, onClick: () => openDetailDrawer(row) },
          () => '契约',
        ),
        h(
          NButton,
          {
            size: 'tiny',
            type: 'info',
            secondary: true,
            onClick: () => openEndpointDomainDrawer(row),
          },
          () => '规则',
        ),
        h(
          NButton,
          {
            size: 'tiny',
            type: 'primary',
            secondary: true,
            onClick: () => openGenerateModal(row),
          },
          () => 'AI 生成',
        ),
        h(
          NButton,
          {
            size: 'tiny',
            quaternary: true,
            onClick: () => router.push(`/projects/${pid.value}/cases?endpoint_id=${row.id}`),
          },
          () => '用例',
        ),
      ]),
  },
]);

watch(
  [filterKeyword, filterTag],
  ([nextKw, nextTag], [prevKw, prevTag]) => {
    if (suppressSearchWatch || (nextKw === prevKw && nextTag === prevTag)) return;
    clearSearchDebounce();
    searchTimer = setTimeout(() => {
      searchTimer = null;
      handleFilterSearch();
    }, 250);
  },
  { flush: 'sync' },
);

watch(pid, () => {
  clearSearchDebounce();
  resetEndpointsRequestController();
  coveragePreviewSeq += 1;
  flowEndpointsSeq += 1;
  genModalVisible.value = false;
  flowWizardVisible.value = false;
  importCenterVisible.value = false;
  mockDrawerVisible.value = false;
  endpointCoveragePreview.value = null;
  wizardEndpoints.value = [];
  checkedRowKeys.value = [];
  suppressSearchWatch = true;
  filterMethod.value = null;
  filterTag.value = '';
  filterKeyword.value = '';
  suppressSearchWatch = false;
  pagination.page = 1;
  void loadEndpointsData();
  void loadEnvironmentsData();
});

onMounted(() => {
  void loadEndpointsData();
  void loadEnvironmentsData();
  void loadLlmList();
});

onBeforeUnmount(() => {
  clearSearchDebounce();
});
</script>

<template>
  <div class="ap-page">
    <PageHeader
      title="接口资产 & AI 用例生成"
      subtitle="管理 OpenAPI / Swagger / HAR / cURL 接口契约，支持单接口或串联流异步 AI 用例生成。"
    >
      <template #title-extra>
        <NTag size="small" :bordered="false" class="mono-text">
          共 {{ pagination.itemCount }} 个接口
        </NTag>
      </template>
      <template #actions>
        <NUpload
          accept=".json,.yaml,.yml,.zip"
          :show-file-list="false"
          :custom-request="handleOpenApiUpload"
          :disabled="importing"
        >
          <NButton size="small" type="primary" :loading="importing">
            <template #icon><Upload :size="14" /></template>
            导入 OpenAPI
          </NButton>
        </NUpload>
        <NButton size="small" secondary @click="importCenterVisible = true">
          <template #icon><Link2 :size="14" /></template>
          URL / cURL / HAR
        </NButton>
        <NButton
          size="small"
          type="info"
          secondary
          :disabled="pagination.itemCount === 0 && endpoints.length === 0"
          @click="openFlowWizard"
        >
          <template #icon><GitBranch :size="14" /></template>
          AI 串联向导
        </NButton>
        <NDropdown :options="toolDropdownOptions" trigger="click" @select="handleToolSelect">
          <NButton size="small" secondary>
            更多工具
            <template #icon><ChevronDown :size="14" /></template>
          </NButton>
        </NDropdown>
        <NButton
          size="small"
          quaternary
          :loading="loading"
          aria-label="刷新接口列表"
          title="刷新"
          @click="loadEndpointsData"
        >
          <template #icon><RefreshCw :size="14" /></template>
        </NButton>
      </template>
    </PageHeader>

    <div class="ap-surface">
      <div class="ap-toolbar">
        <div class="ap-toolbar-filters">
          <NSelect
            v-model:value="filterMethod"
            :options="methodOptions"
            placeholder="请求方法"
            clearable
            size="small"
            style="width: 128px"
            @update:value="handleFilterSearch"
          />
          <NInput
            v-model:value="filterTag"
            placeholder="按标签过滤"
            clearable
            size="small"
            style="width: 150px"
            @keyup.enter="handleFilterSearch"
          />
          <NInput
            v-model:value="filterKeyword"
            placeholder="搜索路径或摘要关键词"
            clearable
            size="small"
            style="width: 240px"
            @keyup.enter="handleFilterSearch"
          />
          <NButton v-if="hasActiveFilter" size="small" quaternary @click="resetFilters">
            <template #icon><RotateCcw :size="13" /></template>
            重置
          </NButton>
        </div>
      </div>

      <div v-if="checkedRowKeys.length > 0" class="ap-context-bar" style="margin-bottom: 12px">
        <NSpace align="center" :size="8">
          <NTag size="small" type="primary" :bordered="false" class="mono-text">
            已选 {{ checkedRowKeys.length }} 个接口
          </NTag>
          <NButton size="tiny" type="primary" @click="openBatchModal">
            <template #icon><Layers :size="12" /></template>
            批量异步 AI 生成
          </NButton>
        </NSpace>
        <NButton size="tiny" quaternary @click="checkedRowKeys = []">取消选择</NButton>
      </div>

      <EmptyState
        v-if="!loading && !loadError && endpoints.length === 0 && pagination.itemCount === 0 && !hasActiveFilter"
        :icon="Boxes"
        title="当前项目尚未导入接口资产"
        description="上传 OpenAPI / Swagger 文件（含多文件 ZIP），或通过 URL、Postman、HAR、cURL 快速导入接口契约。"
      >
        <template #actions>
          <NUpload
            accept=".json,.yaml,.yml,.zip"
            :show-file-list="false"
            :custom-request="handleOpenApiUpload"
            :disabled="importing"
          >
            <NButton size="small" type="primary" :loading="importing">
              <template #icon><Upload :size="14" /></template>
              导入 OpenAPI
            </NButton>
          </NUpload>
          <NButton size="small" secondary @click="importCenterVisible = true">
            <template #icon><Link2 :size="14" /></template>
            URL / cURL / Postman / HAR
          </NButton>
        </template>
      </EmptyState>

      <NDataTable
        v-else
        v-model:checked-row-keys="checkedRowKeys"
        remote
        :columns="columns"
        :data="endpoints"
        :loading="loading"
        :pagination="pagination"
        :row-key="(row: EndpointRead) => row.id"
        :scroll-x="1000"
        size="small"
        @update:page="handlePageChange"
        @update:page-size="handlePageSizeChange"
      />
    </div>

    <NDrawer v-model:show="detailDrawerVisible" width="680" style="max-width: 95vw">
      <NDrawerContent>
        <template #header>
          <NSpace align="center" justify="space-between" style="width: 100%; padding-right: 8px">
            <span>
              {{ selectedEndpoint ? `${selectedEndpoint.method} ${selectedEndpoint.path}` : '接口契约' }}
            </span>
            <NButton
              v-if="selectedEndpoint"
              size="tiny"
              type="info"
              secondary
              @click="openEndpointDomainDrawer(selectedEndpoint)"
            >
              <template #icon><BookOpen :size="12" /></template>
              编辑端点业务规则
            </NButton>
          </NSpace>
        </template>
        <NSpace v-if="selectedEndpoint" vertical :size="16">
          <div><strong>摘要：</strong>{{ formatEndpointSummary(selectedEndpoint.summary) }}</div>
          <div v-if="selectedEndpoint.description">
            <strong>接口说明：</strong>
            <div style="margin-top: 4px; white-space: pre-wrap; color: var(--ap-text-2)">
              {{ selectedEndpoint.description }}
            </div>
          </div>
          <div v-if="selectedEndpoint.tags.length > 0">
            <strong>标签：</strong>
            <NSpace :size="6" style="display: inline-flex; vertical-align: middle">
              <NTag v-for="tag in selectedEndpoint.tags" :key="tag" size="small" bordered>
                {{ formatTagLabel(tag) }}
              </NTag>
            </NSpace>
          </div>
          <div>
            <div style="font-weight: 600; margin-bottom: 6px">Request Schema（已展开 $ref）</div>
            <CodeEditor
              :model-value="formatJsonPretty(selectedEndpoint.request_schema)"
              language="json"
              readonly
              min-height="180px"
              max-height="340px"
            />
          </div>
          <div>
            <div style="font-weight: 600; margin-bottom: 6px">Response Schema</div>
            <CodeEditor
              :model-value="formatJsonPretty(selectedEndpoint.response_schema)"
              language="json"
              readonly
              min-height="160px"
              max-height="320px"
            />
          </div>
        </NSpace>
      </NDrawerContent>
    </NDrawer>

    <NDrawer
      :show="endpointDomainDrawerVisible"
      width="760"
      style="max-width: 96vw"
      :mask-closable="!endpointDomainLocked"
      :close-on-esc="!endpointDomainLocked"
      @update:show="setEndpointDomainDrawerVisible"
    >
      <NDrawerContent
        :title="
          endpointDomainTarget
            ? `端点领域规则 · ${endpointDomainTarget.method} ${endpointDomainTarget.path}`
            : '端点领域业务规则'
        "
        :closable="!endpointDomainLocked"
      >
        <NSpin :show="endpointDomainLoading">
          <DomainContextEditor
            v-model="endpointDomainDraft"
            :budget-preview="endpointBudgetPreview"
            scope-label="端点级领域上下文（保存时自动与项目级合并预算）"
          />
        </NSpin>
        <template #footer>
          <NSpace justify="end">
            <NButton :disabled="endpointDomainLocked" @click="closeEndpointDomainDrawer">
              取消
            </NButton>
            <NButton
              type="primary"
              :loading="endpointDomainSaving"
              :disabled="endpointDomainLoading || endpointDomainSaving"
              @click="handleSaveEndpointDomainContext"
            >
              保存端点规则
            </NButton>
          </NSpace>
        </template>
      </NDrawerContent>
    </NDrawer>

    <EndpointGenerateModal
      v-model:show-single="genModalVisible"
      v-model:show-batch="batchModalVisible"
      :project-id="pid"
      :target-endpoint="genTargetEndpoint"
      :selected-endpoint-ids="checkedRowKeys"
      :env-options="envOptions"
      :environments="environments"
      :llm-options="llmOptions"
      :default-env-id="projectStore.activeEnvId"
      :endpoint-coverage-preview="endpointCoveragePreview"
      @batch-submitted="checkedRowKeys = []"
    />

    <GenerateFlowWizard
      v-model:show="flowWizardVisible"
      :project-id="pid"
      :endpoints="wizardEndpoints"
      :llm-configs="llmConfigs"
      :environments="environments"
    />

    <EndpointDiffModal
      v-model:show="coverageModalVisible"
      :loading="coverageLoading"
      :project-coverage="projectCoverage"
    />

    <EndpointImportModal
      v-model:show="importCenterVisible"
      :project-id="pid"
      @imported="loadEndpointsData"
    />

    <EndpointMockDrawer v-model:show="mockDrawerVisible" :project-id="pid" />

    <CaseFormDrawer
      v-model:show="quickDebugVisible"
      :project-id="pid"
      :editing-case="null"
      :initial-draft="quickDebugDraft"
      :auto-run-debug="false"
      @saved="loadEndpointsData"
    />
  </div>
</template>
