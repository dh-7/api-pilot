<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  NButton,
  NCard,
  NDataTable,
  NDrawer,
  NDrawerContent,
  NInput,
  NSelect,
  NSpace,
  NTag,
  NUpload,
  useMessage,
  type DataTableColumns,
  type SelectOption,
  type UploadCustomRequestOptions,
} from 'naive-ui';
import { GitBranch, Layers, Link2, RefreshCw, Server, ShieldCheck, Upload } from 'lucide-vue-next';
import { extractApiErrorMessage } from '@/api/client';
import {
  getEndpointCoveragePreview,
  getProjectCoverage,
  importOpenApi,
  listEndpoints,
  listEndpointsPaged,
} from '@/api/endpoints';
import { listEnvironments } from '@/api/environments';
import { listLlmConfigs } from '@/api/llmConfigs';
import type {
  EndpointCoverageReport,
  EndpointRead,
  EnvironmentRead,
  LLMConfigRead,
  ProjectCoverageReport,
  TestCaseCreate,
} from '@/api/types';
import CaseFormDrawer from '@/components/cases/CaseFormDrawer.vue';
import CodeEditor from '@/components/common/CodeEditor.vue';
import EndpointDiffModal from '@/components/endpoints/EndpointDiffModal.vue';
import EndpointGenerateModal from '@/components/endpoints/EndpointGenerateModal.vue';
import EndpointImportModal from '@/components/endpoints/EndpointImportModal.vue';
import EndpointMockDrawer from '@/components/endpoints/EndpointMockDrawer.vue';
import GenerateFlowWizard from '@/components/endpoints/GenerateFlowWizard.vue';
import { useProjectStore } from '@/stores/project';
import { buildDraftFromEndpoint } from '@/utils/responsePicker';
import {
  formatEndpointSummary,
  formatJsonPretty,
  formatTagLabel,
  getHttpMethodTagType,
} from '@/utils/format';

const route = useRoute();
const router = useRouter();
const message = useMessage();
const projectStore = useProjectStore();

const pid = computed(() => Number(route.params.pid));
const loading = ref(false);
const importing = ref(false);
const endpoints = ref<EndpointRead[]>([]);
const wizardEndpoints = ref<EndpointRead[]>([]);
const checkedRowKeys = ref<number[]>([]);
const llmConfigs = ref<LLMConfigRead[]>([]);
const environments = ref<EnvironmentRead[]>([]);

const pagination = reactive({
  page: 1,
  pageSize: 20,
  itemCount: 0,
  showSizePicker: true,
  pageSizes: [20, 50, 100],
  prefix: ({ itemCount }: { itemCount?: number }) => `共 ${itemCount ?? 0} 条`,
});

const filterMethod = ref<string | null>(null);
const filterTag = ref('');
const filterKeyword = ref('');

const detailDrawerVisible = ref(false);
const selectedEndpoint = ref<EndpointRead | null>(null);

const quickDebugVisible = ref(false);
const quickDebugDraft = ref<Partial<TestCaseCreate> | null>(null);

function openQuickDebug(ep: EndpointRead): void {
  quickDebugDraft.value = buildDraftFromEndpoint(ep);
  quickDebugVisible.value = true;
}

const genModalVisible = ref(false);
const genTargetEndpoint = ref<EndpointRead | null>(null);

const batchModalVisible = ref(false);

const coverageModalVisible = ref(false);
const coverageLoading = ref(false);
const projectCoverage = ref<ProjectCoverageReport | null>(null);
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

async function loadEndpointsData(): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) {
    return;
  }
  loading.value = true;
  try {
    const res = await listEndpointsPaged(pid.value, {
      method: filterMethod.value ?? undefined,
      tag: filterTag.value || undefined,
      keyword: filterKeyword.value || undefined,
      limit: pagination.pageSize,
      offset: (pagination.page - 1) * pagination.pageSize,
    });
    endpoints.value = res.items;
    pagination.itemCount = res.total;
    const validIds = new Set(endpoints.value.map((e) => e.id));
    checkedRowKeys.value = checkedRowKeys.value.filter((id) => validIds.has(id));
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    loading.value = false;
  }
}

function handleFilterSearch(): void {
  pagination.page = 1;
  void loadEndpointsData();
}

function handlePageChange(page: number): void {
  pagination.page = page;
  void loadEndpointsData();
}

function handlePageSizeChange(pageSize: number): void {
  pagination.pageSize = pageSize;
  pagination.page = 1;
  void loadEndpointsData();
}

async function openFlowWizard(): Promise<void> {
  wizardEndpoints.value = endpoints.value;
  flowWizardVisible.value = true;
  if (pagination.itemCount > endpoints.value.length && Number.isInteger(pid.value) && pid.value > 0) {
    try {
      wizardEndpoints.value = await listEndpoints(pid.value);
    } catch {
      // 回退当前页接口列表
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

async function loadEnvironmentsData(): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) {
    environments.value = [];
    return;
  }
  try {
    environments.value = await listEnvironments(pid.value);
  } catch {
    environments.value = [];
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
    message.success(`OpenAPI 导入成功：共 ${res.total} 个接口（新增 ${res.created}，更新 ${res.updated}）`);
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
  genTargetEndpoint.value = ep;
  endpointCoveragePreview.value = null;
  genModalVisible.value = true;
  void getEndpointCoveragePreview(ep.id)
    .then((rep) => {
      endpointCoveragePreview.value = rep;
    })
    .catch(() => {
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

async function openProjectCoverageModal(): Promise<void> {
  coverageModalVisible.value = true;
  coverageLoading.value = true;
  try {
    projectCoverage.value = await getProjectCoverage(pid.value);
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    coverageLoading.value = false;
  }
}

const columns = computed<DataTableColumns<EndpointRead>>(() => [
  { type: 'selection' },
  { title: '编号', key: 'id', width: 64 },
  {
    title: '请求方法',
    key: 'method',
    width: 96,
    render: (row) => h(NTag, { type: getHttpMethodTagType(row.method), size: 'small' }, () => row.method),
  },
  {
    title: '路径',
    key: 'path',
    render: (row) =>
      h(NSpace, { size: 6, align: 'center' }, () => [
        h('span', { class: 'mono-text', style: { fontWeight: '600' } }, row.path),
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
        () => row.tags.map((tag) => h(NTag, { size: 'tiny', bordered: false }, () => formatTagLabel(tag))),
      ),
  },
  {
    title: '操作',
    key: 'actions',
    width: 280,
    fixed: 'right',
    render: (row) =>
      h(NSpace, { size: 6 }, () => [
        h(NButton, { size: 'tiny', type: 'success', secondary: true, onClick: () => openQuickDebug(row) }, () => '调试'),
        h(NButton, { size: 'tiny', secondary: true, onClick: () => openDetailDrawer(row) }, () => '契约'),
        h(
          NButton,
          { size: 'tiny', type: 'primary', secondary: true, onClick: () => openGenerateModal(row) },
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

watch(pid, () => {
  checkedRowKeys.value = [];
  mockDrawerVisible.value = false;
  pagination.page = 1;
  void loadEndpointsData();
  void loadEnvironmentsData();
});

onMounted(() => {
  void loadEndpointsData();
  void loadEnvironmentsData();
  void loadLlmList();
});
</script>

<template>
  <NSpace vertical :size="16">
    <NCard title="接口资产 & AI 用例生成" :header-style="{ flexWrap: 'wrap', gap: '8px' }">
      <template #header-extra>
        <NSpace :size="8" wrap>
          <NUpload
            accept=".json,.yaml,.yml,.zip"
            :show-file-list="false"
            :custom-request="handleOpenApiUpload"
            :disabled="importing"
          >
            <NButton size="small" type="primary" :loading="importing">
              <template #icon><Upload :size="14" /></template>
              导入 OpenAPI (JSON/YAML/ZIP)
            </NButton>
          </NUpload>
          <NButton
            size="small"
            secondary
            @click="importCenterVisible = true"
          >
            <template #icon><Link2 :size="14" /></template>
            URL / cURL / Postman / HAR
          </NButton>
          <NButton size="small" secondary @click="mockDrawerVisible = true">
            <template #icon><Server :size="14" /></template>
            契约 Mock 桩
          </NButton>
          <NButton
            size="small"
            type="primary"
            secondary
            :disabled="checkedRowKeys.length === 0"
            @click="openBatchModal"
          >
            <template #icon><Layers :size="14" /></template>
            批量异步生成 ({{ checkedRowKeys.length }})
          </NButton>
          <NButton
            size="small"
            type="info"
            secondary
            :disabled="pagination.itemCount === 0 && endpoints.length === 0"
            @click="openFlowWizard"
          >
            <template #icon><GitBranch :size="14" /></template>
            AI 串联生成向导
          </NButton>
          <NButton
            size="small"
            type="success"
            secondary
            :disabled="pagination.itemCount === 0 && endpoints.length === 0"
            @click="openProjectCoverageModal"
          >
            <template #icon><ShieldCheck :size="14" /></template>
            覆盖率评估
          </NButton>
          <NButton size="small" :loading="loading" @click="loadEndpointsData">
            <template #icon><RefreshCw :size="14" /></template>
            刷新
          </NButton>
        </NSpace>
      </template>

      <NSpace :size="12" style="margin-bottom: 16px" wrap>
        <NSelect
          v-model:value="filterMethod"
          :options="methodOptions"
          placeholder="请求方法"
          clearable
          style="width: 140px"
          @update:value="handleFilterSearch"
        />
        <NInput
          v-model:value="filterTag"
          placeholder="按标签过滤"
          clearable
          style="width: 160px"
          @keyup.enter="handleFilterSearch"
        />
        <NInput
          v-model:value="filterKeyword"
          placeholder="搜索路径或摘要关键词"
          clearable
          style="width: 240px"
          @keyup.enter="handleFilterSearch"
        />
        <NButton size="medium" @click="handleFilterSearch">查询</NButton>
      </NSpace>

      <NDataTable
        v-model:checked-row-keys="checkedRowKeys"
        remote
        :columns="columns"
        :data="endpoints"
        :loading="loading"
        :pagination="pagination"
        :row-key="(row: EndpointRead) => row.id"
        :scroll-x="1000"
        @update:page="handlePageChange"
        @update:page-size="handlePageSizeChange"
      />
    </NCard>

    <NDrawer v-model:show="detailDrawerVisible" width="680" style="max-width: 95vw">
      <NDrawerContent
        :title="selectedEndpoint ? `${selectedEndpoint.method} ${selectedEndpoint.path}` : '接口契约'"
      >
        <NSpace v-if="selectedEndpoint" vertical :size="16">
          <div><strong>摘要：</strong>{{ formatEndpointSummary(selectedEndpoint.summary) }}</div>
          <div v-if="selectedEndpoint.description">
            <strong>接口说明：</strong>
            <div style="margin-top: 4px; white-space: pre-wrap; opacity: 0.9">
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

    <EndpointGenerateModal
      v-model:show-single="genModalVisible"
      v-model:show-batch="batchModalVisible"
      :project-id="pid"
      :target-endpoint="genTargetEndpoint"
      :selected-endpoint-ids="checkedRowKeys"
      :env-options="envOptions"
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
  </NSpace>
</template>

<style scoped>
.grid-2 {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

@media (max-width: 640px) {
  .grid-2 {
    grid-template-columns: 1fr;
  }
}
</style>
