<script setup lang="ts">
import { computed, h, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  NButton,
  NCard,
  NDataTable,
  NDescriptions,
  NDescriptionsItem,
  NDrawer,
  NDrawerContent,
  NDropdown,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NRadioButton,
  NRadioGroup,
  NSelect,
  NSpace,
  NSpin,
  NTabPane,
  NTabs,
  NTag,
  NTree,
  NUpload,
  useDialog,
  useMessage,
  type DataTableColumns,
  type DropdownOption,
  type SelectOption,
  type TreeOption,
  type UploadCustomRequestOptions,
} from 'naive-ui';
import {
  Download,
  FolderTree,
  ListPlus,
  MoreHorizontal,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  RefreshCw,
  Upload,
} from 'lucide-vue-next';
import {
  batchReviewCases,
  cloneCase,
  deleteCase,
  exportProjectCasesYaml,
  getCaseYaml,
  importProjectCasesYaml,
  listCaseModules,
  listCasesPaged,
} from '@/api/cases';
import { extractApiErrorMessage } from '@/api/client';
import { listDataFiles } from '@/api/dataFiles';
import { listEndpointsPaged } from '@/api/endpoints';
import { createSuite, getSuite, listSuitesPaged, updateSuite } from '@/api/suites';
import type {
  CaseModuleSummary,
  CaseReviewStatus,
  DataFileSummary,
  EndpointRead,
  TestCaseRead,
  TestSuiteRead,
} from '@/api/types';
import CaseFormDrawer from '@/components/cases/CaseFormDrawer.vue';
import CodeEditor from '@/components/common/CodeEditor.vue';
import { useAiJobsStore } from '@/stores/aiJobs';
import {
  buildModuleTree,
  filterModuleTree,
  type ModuleTreeOption,
} from '@/utils/moduleTree';
import {
  downloadTextFile,
  formatCaseTypeLabel,
  formatDateTime,
  formatJsonPretty,
  formatModuleLabel,
  formatReviewStatusLabel,
  getCaseTypeTagType,
  getHttpMethodTagType,
  getPriorityTagType,
  getReviewStatusTagType,
} from '@/utils/format';

const route = useRoute();
const router = useRouter();
const dialog = useDialog();
const message = useMessage();
const aiJobsStore = useAiJobsStore();

const pid = computed(() => Number(route.params.pid));
const loading = ref(false);
const cases = ref<TestCaseRead[]>([]);
const endpoints = ref<EndpointRead[]>([]);
const dataFiles = ref<DataFileSummary[]>([]);
const moduleSummaries = ref<CaseModuleSummary[]>([]);
const moduleSearch = ref('');
const moduleTreeCollapsed = ref(false);
const windowWidth = ref(typeof window !== 'undefined' ? window.innerWidth : 1280);

function onWindowResize(): void {
  windowWidth.value = window.innerWidth;
}

const showSideTree = computed(() => windowWidth.value >= 1200 && !moduleTreeCollapsed.value);
const isActionsFixed = computed(() => windowWidth.value >= 768);

const filterEndpointId = ref<number | null>(null);
const filterModule = ref<string | null>(null);
const filterModulePrefix = ref(false);
const filterCaseType = ref<string | null>(null);
const filterReviewStatus = ref<CaseReviewStatus | null>(null);
const filterKeyword = ref('');
const checkedRowKeys = ref<number[]>([]);
const reviewing = ref(false);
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

function renderModuleTreeLabel({ option }: { option: TreeOption }) {
  const node = option as unknown as ModuleTreeOption;
  return h('span', { class: 'module-tree-row', title: node.fullPath }, [
    h('span', { class: 'module-name' }, node.displaySegment),
    h(
      NSpace,
      { size: 4, wrap: false },
      () => [
        node.draftCount > 0
          ? h(NTag, { size: 'tiny', type: 'warning', bordered: false }, () => `${node.draftCount} 草稿`)
          : null,
        h(NTag, { size: 'tiny', bordered: false }, () => node.count),
      ],
    ),
  ]);
}

function handleTreeSelect(keys: Array<string | number>, options: Array<TreeOption | null>): void {
  const firstKey = keys[0];
  const opt = options[0] as unknown as ModuleTreeOption | null | undefined;
  if (firstKey === undefined || firstKey === null || !opt) {
    selectModule(null, false);
    return;
  }
  selectModule(opt.fullPath, opt.hasChildren);
}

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

const pagination = reactive({
  page: 1,
  pageSize: 20,
  itemCount: 0,
  showSizePicker: true,
  pageSizes: [20, 50, 100],
  prefix: ({ itemCount }: { itemCount?: number }) => `共 ${itemCount ?? 0} 条`,
});

async function loadSupportData(): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) {
    return;
  }
  try {
    const [epRes, fileList, modList] = await Promise.all([
      listEndpointsPaged(pid.value, { limit: 500, offset: 0 }),
      listDataFiles(pid.value),
      listCaseModules(pid.value),
    ]);
    endpoints.value = epRes.items;
    dataFiles.value = fileList;
    moduleSummaries.value = modList;
  } catch {
    // 辅助下拉列表失败不阻断用例表渲染
  }
}

async function loadModulesOnly(): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) return;
  try {
    moduleSummaries.value = await listCaseModules(pid.value);
  } catch {
    // 非阻断
  }
}

async function loadCasesPage(): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) {
    return;
  }
  loading.value = true;
  try {
    const res = await listCasesPaged(pid.value, {
      endpointId: filterEndpointId.value,
      module: filterModule.value,
      modulePrefix: filterModulePrefix.value,
      caseType: filterCaseType.value,
      reviewStatus: filterReviewStatus.value,
      keyword: filterKeyword.value,
      limit: pagination.pageSize,
      offset: (pagination.page - 1) * pagination.pageSize,
      hydrateYaml: false,
    });
    cases.value = res.items;
    pagination.itemCount = res.total;
    checkedRowKeys.value = [];
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    loading.value = false;
  }
}

async function loadAll(): Promise<void> {
  await Promise.all([loadCasesPage(), loadSupportData()]);
}

function handleFilterChange(): void {
  pagination.page = 1;
  void loadCasesPage();
}

function handlePageChange(page: number): void {
  pagination.page = page;
  void loadCasesPage();
}

function handlePageSizeChange(pageSize: number): void {
  pagination.pageSize = pageSize;
  pagination.page = 1;
  void loadCasesPage();
}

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
  try {
    suitesList.value = (await listSuitesPaged(pid.value, { limit: 500, offset: 0 })).items;
    if (suitesList.value.length > 0) {
      addToSuiteMode.value = 'existing';
      targetSuiteId.value = suitesList.value[0].id;
    } else {
      addToSuiteMode.value = 'new';
      targetSuiteId.value = null;
    }
    newSuiteName.value = '';
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  }
}

async function handleConfirmAddToSuite(): Promise<void> {
  const selectedIds = [...checkedRowKeys.value];
  if (selectedIds.length === 0) return;

  addingToSuite.value = true;
  try {
    if (addToSuiteMode.value === 'new') {
      const cleanName = newSuiteName.value.trim();
      if (!cleanName) {
        message.warning('请输入新测试集名称');
        addingToSuite.value = false;
        return;
      }
      await createSuite(pid.value, {
        name: cleanName,
        case_ids: selectedIds,
      });
      message.success(`已创建测试集「${cleanName}」并加入 ${selectedIds.length} 条用例`);
      addToSuiteModalVisible.value = false;
      checkedRowKeys.value = [];
      return;
    }

    if (!targetSuiteId.value) {
      message.warning('请选择目标测试集');
      addingToSuite.value = false;
      return;
    }
    const latestSuite = await getSuite(targetSuiteId.value);
    const existingSet = new Set(latestSuite.case_ids);
    const toAppend = selectedIds.filter((id) => !existingSet.has(id));
    if (toAppend.length === 0) {
      message.info(`所选 ${selectedIds.length} 条用例均已在测试集「${latestSuite.name}」中，无需重复添加`);
      addToSuiteModalVisible.value = false;
      return;
    }
    await updateSuite(latestSuite.id, {
      case_ids: [...latestSuite.case_ids, ...toAppend],
    });
    const skipped = selectedIds.length - toAppend.length;
    message.success(
      `已加入测试集「${latestSuite.name}」：新增 ${toAppend.length} 条` +
        (skipped > 0 ? `，跳过 ${skipped} 条已存在` : ''),
    );
    addToSuiteModalVisible.value = false;
    checkedRowKeys.value = [];
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    addingToSuite.value = false;
  }
}

async function openDetailDrawer(row: TestCaseRead): Promise<void> {
  detailCase.value = row;
  detailDrawerVisible.value = true;
  detailYamlLoading.value = true;
  detailYamlText.value = '';
  try {
    detailYamlText.value = await getCaseYaml(row.id);
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    detailYamlLoading.value = false;
  }
}

async function handleBatchReview(targetStatus: CaseReviewStatus): Promise<void> {
  if (checkedRowKeys.value.length === 0) {
    return;
  }
  reviewing.value = true;
  try {
    const res = await batchReviewCases(pid.value, {
      case_ids: checkedRowKeys.value,
      review_status: targetStatus,
    });
    message.success(`已完成 ${res.updated} 条用例审核：${formatReviewStatusLabel(res.review_status)}`);
    await Promise.all([loadCasesPage(), loadModulesOnly()]);
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    reviewing.value = false;
  }
}

async function handleDeleteCase(row: TestCaseRead): Promise<void> {
  try {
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
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  }
}

async function handleExportProjectCases(): Promise<void> {
  try {
    const yamlText = await exportProjectCasesYaml(pid.value);
    downloadTextFile(`project_${pid.value}_cases.yaml`, yamlText);
    message.success('已导出项目全量用例 YAML');
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  }
}

async function handleImportCasesYaml(options: UploadCustomRequestOptions): Promise<void> {
  const file = options.file.file;
  if (!file) {
    options.onError();
    return;
  }
  try {
    const res = await importProjectCasesYaml(pid.value, file);
    message.success(`成功导入 ${res.total} 条用例`);
    await loadAll();
    options.onFinish();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
    options.onError();
  }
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
    render: (row) => h('span', { style: { fontWeight: '600' } }, row.name),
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
    width: 210,
    ellipsis: { tooltip: true },
    render: (row) =>
      h(NSpace, { size: 6, align: 'center', wrap: false }, () => [
        h(
          NTag,
          { type: getHttpMethodTagType(row.request.method), size: 'tiny' },
          () => row.request.method,
        ),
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
  pagination.page = 1;
  filterModule.value = null;
  filterModulePrefix.value = false;
  void loadAll();
});

let keywordTimer: ReturnType<typeof setTimeout> | null = null;
watch(filterKeyword, () => {
  if (keywordTimer) {
    clearTimeout(keywordTimer);
  }
  keywordTimer = setTimeout(() => {
    handleFilterChange();
  }, 250);
});

watch(
  () => aiJobsStore.lastCompletedStamp,
  () => {
    if (aiJobsStore.activeProjectId === pid.value) {
      void loadAll();
    }
  },
);

onMounted(() => {
  window.addEventListener('resize', onWindowResize);
  const rawEid = Number(route.query.endpoint_id);
  filterEndpointId.value = Number.isInteger(rawEid) && rawEid > 0 ? rawEid : null;
  void loadAll();
});

onBeforeUnmount(() => {
  if (keywordTimer) {
    clearTimeout(keywordTimer);
    keywordTimer = null;
  }
  window.removeEventListener('resize', onWindowResize);
});
</script>

<template>
  <NSpace vertical :size="16" style="width: 100%; min-width: 0">
    <NCard
      title="测试用例库（八大要素 & YAML）"
      style="width: 100%; min-width: 0"
      :header-style="{ flexWrap: 'wrap', gap: '8px' }"
    >
      <template #header-extra>
        <NSpace :size="8" wrap>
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
          <NButton size="small" @click="handleExportProjectCases">
            <template #icon><Download :size="14" /></template>
            导出 YAML
          </NButton>
          <NUpload accept=".yaml,.yml" :show-file-list="false" :custom-request="handleImportCasesYaml">
            <NButton size="small">
              <template #icon><Upload :size="14" /></template>
              导入 YAML
            </NButton>
          </NUpload>
          <NButton size="small" :loading="loading" @click="loadAll">
            <template #icon><RefreshCw :size="14" /></template>
            刷新
          </NButton>
          <NButton size="small" type="primary" @click="openCreateForm">
            <template #icon><Plus :size="14" /></template>
            新建用例
          </NButton>
        </NSpace>
      </template>

      <div class="cases-workbench" :class="{ 'has-tree': showSideTree }">
        <aside v-if="showSideTree" class="module-tree-panel">
          <div class="module-tree-head">
            <NSpace :size="6" align="center">
              <FolderTree :size="14" />
              <span>模块目录</span>
            </NSpace>
          </div>
          <NInput
            v-model:value="moduleSearch"
            size="tiny"
            clearable
            placeholder="筛选模块"
            style="margin-bottom: 8px"
          />
          <div class="module-tree-list">
            <div
              class="module-node"
              :class="{ active: filterModule === null }"
              @click="selectModule(null, false)"
            >
              <span class="module-name">全部用例</span>
              <NTag size="tiny" :bordered="false">{{ totalProjectCasesCount }}</NTag>
            </div>
            <NTree
              v-if="filteredModuleTreeNodes.length > 0"
              block-line
              default-expand-all
              :data="filteredModuleTreeNodes as unknown as TreeOption[]"
              :selected-keys="filterModule ? [filterModule] : []"
              :render-label="renderModuleTreeLabel"
              key-field="key"
              children-field="children"
              @update:selected-keys="handleTreeSelect"
            />
          </div>
        </aside>

        <div class="cases-main-pane">
          <NSpace :size="10" style="margin-bottom: 14px" wrap>
            <NSelect
              v-if="!showSideTree"
              v-model:value="filterModule"
              :options="moduleFilterOptions"
              placeholder="按模块过滤"
              clearable
              filterable
              style="width: 170px"
              @update:value="handleSelectModuleDropdown"
            />
            <NSelect
              v-model:value="filterEndpointId"
              :options="endpointFilterOptions"
              placeholder="按关联接口过滤"
              clearable
              filterable
              style="width: 220px"
              @update:value="handleFilterChange"
            />
            <NSelect
              v-model:value="filterCaseType"
              :options="caseTypeOptions"
              placeholder="按用例类型过滤"
              clearable
              style="width: 140px"
              @update:value="handleFilterChange"
            />
            <NSelect
              v-model:value="filterReviewStatus"
              :options="reviewStatusOptions"
              placeholder="按审核状态过滤"
              clearable
              style="width: 140px"
              @update:value="handleFilterChange"
            />
            <NInput
              v-model:value="filterKeyword"
              placeholder="搜索编号 / 模块 / 标题"
              clearable
              style="width: 220px"
              @keyup.enter="handleFilterChange"
            />
            <NButton
              v-if="checkedRowKeys.length > 0"
              size="small"
              type="primary"
              secondary
              @click="openAddToSuiteModal"
            >
              <template #icon><ListPlus :size="14" /></template>
              加入测试集 ({{ checkedRowKeys.length }})
            </NButton>
            <NButton
              v-if="checkedRowKeys.length > 0"
              size="small"
              type="success"
              secondary
              :loading="reviewing"
              @click="handleBatchReview('approved')"
            >
              批量审核通过 ({{ checkedRowKeys.length }})
            </NButton>
            <NButton
              v-if="checkedRowKeys.length > 0"
              size="small"
              type="error"
              secondary
              :loading="reviewing"
              @click="handleBatchReview('rejected')"
            >
              批量驳回 ({{ checkedRowKeys.length }})
            </NButton>
          </NSpace>

          <NDataTable
            v-model:checked-row-keys="checkedRowKeys"
            remote
            :columns="columns"
            :data="cases"
            :loading="loading"
            :pagination="pagination"
            :row-key="(row: TestCaseRead) => row.id"
            :scroll-x="1370"
            @update:page="handlePageChange"
            @update:page-size="handlePageSizeChange"
          />
        </div>
      </div>
    </NCard>

    <CaseFormDrawer
      v-model:show="formDrawerVisible"
      :project-id="pid"
      :editing-case="editingCase"
      :endpoints="endpoints"
      :data-files="dataFiles"
      :auto-run-debug="autoRunDebug"
      @saved="loadAll"
    />

    <NModal
      v-model:show="addToSuiteModalVisible"
      preset="card"
      :title="`将已选 ${checkedRowKeys.length} 条用例加入测试集`"
      style="width: 480px; max-width: 95vw"
    >
      <NSpace vertical :size="12">
        <NRadioGroup v-model:value="addToSuiteMode" size="small">
          <NRadioButton value="existing" :disabled="suitesList.length === 0">追加到已有测试集</NRadioButton>
          <NRadioButton value="new">新建测试集并加入</NRadioButton>
        </NRadioGroup>

        <NForm label-placement="top" size="small">
          <NFormItem v-if="addToSuiteMode === 'existing'" label="选择目标测试集">
            <NSelect
              v-model:value="targetSuiteId"
              :options="suiteOptions"
              filterable
              placeholder="请选择测试集"
            />
          </NFormItem>
          <NFormItem v-else label="新测试集名称" required>
            <NInput
              v-model:value="newSuiteName"
              placeholder="例如：订单模块回归套件"
            />
          </NFormItem>
        </NForm>
      </NSpace>
      <template #footer>
        <NSpace justify="space-between" style="width: 100%">
          <NButton
            size="small"
            quaternary
            @click="router.push(`/projects/${pid}/suites`)"
          >
            前往测试集编排
          </NButton>
          <NSpace>
            <NButton @click="addToSuiteModalVisible = false">取消</NButton>
            <NButton type="primary" :loading="addingToSuite" @click="handleConfirmAddToSuite">
              确认加入
            </NButton>
          </NSpace>
        </NSpace>
      </template>
    </NModal>

    <NDrawer v-model:show="detailDrawerVisible" width="760" style="max-width: 95vw">
      <NDrawerContent :title="detailCase ? `${detailCase.case_code} · ${detailCase.name}` : '用例详情'">
        <NTabs v-if="detailCase" type="line">
          <NTabPane name="structured" tab="八大要素详情">
            <NDescriptions bordered :column="2" size="small" label-placement="left">
              <NDescriptionsItem label="编号">{{ detailCase.case_code }}</NDescriptionsItem>
              <NDescriptionsItem label="模块">{{ formatModuleLabel(detailCase.module) }}</NDescriptionsItem>
              <NDescriptionsItem label="类型">{{ formatCaseTypeLabel(detailCase.case_type) }}</NDescriptionsItem>
              <NDescriptionsItem label="优先级">{{ detailCase.priority }}</NDescriptionsItem>
              <NDescriptionsItem label="前置条件" :span="2">
                <ul class="compact-list">
                  <li v-for="(item, idx) in detailCase.preconditions" :key="idx">{{ item }}</li>
                </ul>
              </NDescriptionsItem>
              <NDescriptionsItem label="测试步骤" :span="2">
                <ol class="compact-list">
                  <li v-for="(item, idx) in detailCase.steps" :key="idx">{{ item }}</li>
                </ol>
              </NDescriptionsItem>
              <NDescriptionsItem label="预期结果" :span="2">
                {{ detailCase.expected_result }}
              </NDescriptionsItem>
              <NDescriptionsItem label="测试数据" :span="2">
                <CodeEditor
                  :model-value="formatJsonPretty(detailCase.test_data)"
                  language="json"
                  readonly
                  min-height="90px"
                  max-height="220px"
                />
              </NDescriptionsItem>
              <NDescriptionsItem label="YAML 路径" :span="2">
                <span class="mono-text">{{ detailCase.yaml_path || '-' }}</span>
              </NDescriptionsItem>
            </NDescriptions>
          </NTabPane>

          <NTabPane name="yaml" tab="YAML 源文件">
            <NSpace vertical :size="10">
              <NSpace justify="end">
                <NButton
                  size="small"
                  :disabled="!detailYamlText"
                  @click="downloadTextFile(`${detailCase.case_code || detailCase.id}.yaml`, detailYamlText)"
                >
                  <template #icon><Download :size="14" /></template>
                  下载单条 YAML
                </NButton>
              </NSpace>
              <NSpin :show="detailYamlLoading">
                <CodeEditor
                  :model-value="detailYamlText"
                  language="yaml"
                  readonly
                  min-height="320px"
                  max-height="560px"
                />
              </NSpin>
            </NSpace>
          </NTabPane>
        </NTabs>
      </NDrawerContent>
    </NDrawer>
  </NSpace>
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

.module-tree-panel {
  border: 1px solid var(--ap-border-subtle);
  border-radius: 8px;
  padding: 10px;
}

.module-tree-head {
  font-size: 13px;
  font-weight: 600;
  margin-bottom: 8px;
}

.module-tree-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  max-height: 540px;
  overflow-y: auto;
}

.module-node {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  padding: 6px 8px;
  border-radius: 6px;
  cursor: pointer;
  font-size: 12px;
  transition: background-color 0.14s ease;
}

.module-node:hover {
  background-color: rgba(59, 130, 246, 0.08);
}

.module-node.active {
  background-color: rgba(16, 185, 129, 0.14);
  font-weight: 600;
}

.module-name {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.module-tree-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  width: 100%;
  min-width: 0;
  font-size: 12px;
}

.cases-main-pane {
  min-width: 0;
  max-width: 100%;
  overflow: hidden;
}

.compact-list {
  margin: 0;
  padding-left: 18px;
}
</style>
