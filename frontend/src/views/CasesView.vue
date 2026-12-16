<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue';
import { useRoute } from 'vue-router';
import {
  NButton,
  NCard,
  NDataTable,
  NDescriptions,
  NDescriptionsItem,
  NDrawer,
  NDrawerContent,
  NInput,
  NPopconfirm,
  NSelect,
  NSpace,
  NSpin,
  NTabPane,
  NTabs,
  NTag,
  NUpload,
  useMessage,
  type DataTableColumns,
  type SelectOption,
  type UploadCustomRequestOptions,
} from 'naive-ui';
import { Download, Plus, RefreshCw, Upload } from 'lucide-vue-next';
import {
  batchReviewCases,
  deleteCase,
  exportProjectCasesYaml,
  getCaseYaml,
  importProjectCasesYaml,
  listCasesPaged,
} from '@/api/cases';
import { extractApiErrorMessage } from '@/api/client';
import { listDataFiles } from '@/api/dataFiles';
import { listEndpoints } from '@/api/endpoints';
import type { CaseReviewStatus, DataFileSummary, EndpointRead, TestCaseRead } from '@/api/types';
import CaseFormDrawer from '@/components/cases/CaseFormDrawer.vue';
import CodeEditor from '@/components/common/CodeEditor.vue';
import { useAiJobsStore } from '@/stores/aiJobs';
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
const message = useMessage();
const aiJobsStore = useAiJobsStore();

const pid = computed(() => Number(route.params.pid));
const loading = ref(false);
const cases = ref<TestCaseRead[]>([]);
const endpoints = ref<EndpointRead[]>([]);
const dataFiles = ref<DataFileSummary[]>([]);

const filterEndpointId = ref<number | null>(null);
const filterCaseType = ref<string | null>(null);
const filterReviewStatus = ref<CaseReviewStatus | null>(null);
const filterKeyword = ref('');
const checkedRowKeys = ref<number[]>([]);
const reviewing = ref(false);

const formDrawerVisible = ref(false);
const editingCase = ref<TestCaseRead | null>(null);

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
    const [epList, fileList] = await Promise.all([
      listEndpoints(pid.value),
      listDataFiles(pid.value),
    ]);
    endpoints.value = epList;
    dataFiles.value = fileList;
  } catch {
    // 辅助下拉列表失败不阻断用例表渲染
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

function openCreateForm(): void {
  editingCase.value = null;
  formDrawerVisible.value = true;
}

function openEditForm(row: TestCaseRead): void {
  editingCase.value = row;
  formDrawerVisible.value = true;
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
    await loadCasesPage();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    reviewing.value = false;
  }
}

async function handleDeleteCase(row: TestCaseRead): Promise<void> {
  try {
    await deleteCase(row.id);
    message.success(`已删除用例「${row.name}」`);
    if (cases.value.length <= 1 && pagination.page > 1) {
      pagination.page -= 1;
    }
    await loadCasesPage();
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
    width: 130,
    render: (row) => h('span', { class: 'mono-text' }, row.case_code || `#${row.id}`),
  },
  {
    title: '模块',
    key: 'module',
    width: 110,
    render: (row) => formatModuleLabel(row.module),
  },
  {
    title: '用例标题',
    key: 'name',
    minWidth: 220,
    ellipsis: { tooltip: true },
    render: (row) => h('span', { style: { fontWeight: '600' } }, row.name),
  },
  {
    title: '类型',
    key: 'case_type',
    width: 90,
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
    width: 78,
    render: (row) => h(NTag, { type: getPriorityTagType(row.priority), size: 'small' }, () => row.priority),
  },
  {
    title: '请求',
    key: 'request',
    width: 240,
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
    title: '来源',
    key: 'is_ai_generated',
    width: 82,
    render: (row) =>
      row.is_ai_generated
        ? h(NTag, { type: 'info', size: 'tiny', bordered: false }, () => 'AI')
        : h(NTag, { size: 'tiny', bordered: false }, () => '手工'),
  },
  {
    title: '审核状态',
    key: 'review_status',
    width: 105,
    render: (row) =>
      h(
        NTag,
        { type: getReviewStatusTagType(row.review_status), size: 'small', bordered: false },
        () => formatReviewStatusLabel(row.review_status),
      ),
  },
  {
    title: '更新时间',
    key: 'updated_at',
    width: 165,
    render: (row) => formatDateTime(row.updated_at),
  },
  {
    title: '操作',
    key: 'actions',
    width: 185,
    fixed: 'right',
    render: (row) =>
      h(NSpace, { size: 6 }, () => [
        h(NButton, { size: 'tiny', secondary: true, onClick: () => openDetailDrawer(row) }, () => '详情'),
        h(NButton, { size: 'tiny', onClick: () => openEditForm(row) }, () => '编辑'),
        h(
          NPopconfirm,
          { onPositiveClick: () => handleDeleteCase(row) },
          {
            trigger: () => h(NButton, { size: 'tiny', type: 'error', quaternary: true }, () => '删除'),
            default: () => `确定删除用例「${row.name}」吗？`,
          },
        ),
      ]),
  },
]);

watch(pid, () => {
  pagination.page = 1;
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
  const rawEid = Number(route.query.endpoint_id);
  filterEndpointId.value = Number.isInteger(rawEid) && rawEid > 0 ? rawEid : null;
  void loadAll();
});
</script>

<template>
  <NSpace vertical :size="16">
    <NCard title="测试用例库（八大要素 & YAML）" :header-style="{ flexWrap: 'wrap', gap: '8px' }">
      <template #header-extra>
        <NSpace :size="8" wrap>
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

      <NSpace :size="12" style="margin-bottom: 16px" wrap>
        <NSelect
          v-model:value="filterEndpointId"
          :options="endpointFilterOptions"
          placeholder="按关联接口过滤"
          clearable
          filterable
          style="width: 240px"
          @update:value="handleFilterChange"
        />
        <NSelect
          v-model:value="filterCaseType"
          :options="caseTypeOptions"
          placeholder="按用例类型过滤"
          clearable
          style="width: 150px"
          @update:value="handleFilterChange"
        />
        <NSelect
          v-model:value="filterReviewStatus"
          :options="reviewStatusOptions"
          placeholder="按审核状态过滤"
          clearable
          style="width: 150px"
          @update:value="handleFilterChange"
        />
        <NInput
          v-model:value="filterKeyword"
          placeholder="搜索编号 / 模块 / 标题"
          clearable
          style="width: 240px"
          @keyup.enter="handleFilterChange"
        />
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
        :scroll-x="1260"
        @update:page="handlePageChange"
        @update:page-size="handlePageSizeChange"
      />
    </NCard>

    <CaseFormDrawer
      v-model:show="formDrawerVisible"
      :project-id="pid"
      :editing-case="editingCase"
      :endpoints="endpoints"
      :data-files="dataFiles"
      @saved="loadAll"
    />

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
.compact-list {
  margin: 0;
  padding-left: 18px;
}
</style>
