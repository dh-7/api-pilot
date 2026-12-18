<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  NAlert,
  NButton,
  NCard,
  NCheckbox,
  NCheckboxGroup,
  NCollapse,
  NCollapseItem,
  NDataTable,
  NDrawer,
  NDrawerContent,
  NDynamicTags,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NModal,
  NPopconfirm,
  NSelect,
  NSpace,
  NSwitch,
  NTabPane,
  NTabs,
  NTag,
  NUpload,
  useMessage,
  type DataTableColumns,
  type SelectOption,
  type UploadCustomRequestOptions,
} from 'naive-ui';
import { Check, Copy, GitBranch, Layers, Link2, RefreshCw, Server, ShieldCheck, Sparkles, Upload } from 'lucide-vue-next';
import { extractApiErrorMessage } from '@/api/client';
import {
  diffOpenApiUrl,
  getEndpointCoveragePreview,
  getProjectCoverage,
  importCurlCommand,
  importHarArchive,
  importOpenApi,
  importOpenApiUrl,
  importPostmanCollection,
  listEndpoints,
  listEndpointsPaged,
} from '@/api/endpoints';
import { listEnvironments } from '@/api/environments';
import { listLlmConfigs } from '@/api/llmConfigs';
import {
  createMockStub,
  deleteMockStub,
  getProjectMockToken,
  listMockStubs,
  updateMockStub,
} from '@/api/mocks';
import type {
  CaseType,
  CoverageLevel,
  EndpointCoverageReport,
  EndpointRead,
  EnvironmentRead,
  LLMConfigRead,
  MockStubRead,
  MockTokenRead,
  OpenAPIDiffResult,
  ProjectCoverageReport,
  TestCaseCreate,
} from '@/api/types';
import CaseFormDrawer from '@/components/cases/CaseFormDrawer.vue';
import CodeEditor from '@/components/common/CodeEditor.vue';
import GenerateFlowWizard from '@/components/endpoints/GenerateFlowWizard.vue';
import { useAiJobsStore } from '@/stores/aiJobs';
import { useProjectStore } from '@/stores/project';
import { buildDraftFromEndpoint } from '@/utils/responsePicker';
import {
  formatCoverageCategoryLabel,
  formatEndpointSummary,
  formatJsonPretty,
  formatTagLabel,
  getHttpMethodTagType,
} from '@/utils/format';

const route = useRoute();
const router = useRouter();
const message = useMessage();
const aiJobsStore = useAiJobsStore();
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
const generating = ref(false);
const genTargetEndpoint = ref<EndpointRead | null>(null);

const batchModalVisible = ref(false);
const batchGenerating = ref(false);

const STANDARD_STRATEGIES: CaseType[] = ['positive', 'boundary', 'negative', 'security'];
const ALL_STRATEGIES: CaseType[] = [
  'positive',
  'boundary',
  'negative',
  'security',
  'performance',
  'idempotency',
];

const genForm = reactive({
  strategies: [...STANDARD_STRATEGIES] as CaseType[],
  available_vars: [] as string[],
  coverage_level: 'standard' as CoverageLevel,
  max_cases: null as number | null,
  use_ddt_matrix: true,
  customLoadEnabled: false,
  loadConcurrency: 5,
  loadTotalRequests: 20,
  business_rules: [] as string[],
  role_matrix: [] as string[],
  env_id: null as number | null,
  probe: true,
  probe_unsafe_methods: false,
  llm_config_id: null as number | null,
  save: true,
});

const batchForm = reactive({
  strategies: [...STANDARD_STRATEGIES] as CaseType[],
  coverage_level: 'fast' as CoverageLevel,
  max_cases: null as number | null,
  use_ddt_matrix: false,
  env_id: null as number | null,
  probe: true,
  probe_unsafe_methods: false,
  llm_config_id: null as number | null,
  save: true,
  concurrency: 2,
  create_suite: false,
  suite_name: '',
});

watch(
  () => genForm.coverage_level,
  (level) => {
    genForm.strategies = level === 'exhaustive' ? [...ALL_STRATEGIES] : [...STANDARD_STRATEGIES];
  },
);

watch(
  () => batchForm.coverage_level,
  (level) => {
    batchForm.strategies = level === 'exhaustive' ? [...ALL_STRATEGIES] : [...STANDARD_STRATEGIES];
  },
);

const coverageModalVisible = ref(false);
const coverageLoading = ref(false);
const projectCoverage = ref<ProjectCoverageReport | null>(null);
const endpointCoveragePreview = ref<EndpointCoverageReport | null>(null);

const flowWizardVisible = ref(false);
const importCenterVisible = ref(false);
const importCenterTab = ref<'url' | 'curl' | 'postman' | 'har'>('url');
const urlForm = reactive({
  url: '',
  sync_deprecated: true,
  remove_deprecated: false,
});
const urlImporting = ref(false);
const urlDiffLoading = ref(false);
const diffPreview = ref<OpenAPIDiffResult | null>(null);

const curlForm = reactive({
  command: '',
  case_name: '',
  module: '',
  create_endpoint: true,
});
const curlImporting = ref(false);

const postmanOptions = reactive({
  create_endpoints: true,
  create_suite: true,
  suite_name: '',
});
const postmanImporting = ref(false);

const harOptions = reactive({
  host_filter: '',
  path_prefix: '',
  create_endpoints: true,
  create_suite: true,
  suite_name: '',
});
const harImporting = ref(false);

const mockDrawerVisible = ref(false);
const mockLoading = ref(false);
const mockSaving = ref(false);
const mockStubs = ref<MockStubRead[]>([]);
const mockTokenInfo = ref<MockTokenRead | null>(null);
const mockTokenVisible = ref(false);
const mockTokenCopied = ref(false);
const mockForm = reactive({
  name: '',
  method: 'GET',
  path_pattern: '/mock-ping',
  status_code: 200,
  delay_ms: 0,
  responseBodyRaw: '{\n  "code": 0,\n  "message": "ok"\n}',
});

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
  genForm.coverage_level = 'standard';
  genForm.strategies = [...STANDARD_STRATEGIES];
  genForm.max_cases = null;
  genForm.available_vars = [];
  genForm.use_ddt_matrix = true;
  genForm.customLoadEnabled = false;
  genForm.loadConcurrency = ep.method.toUpperCase() === 'GET' ? 5 : 3;
  genForm.loadTotalRequests = ep.method.toUpperCase() === 'GET' ? 20 : 6;
  genForm.business_rules = [];
  genForm.role_matrix = [];
  genForm.env_id = projectStore.activeEnvId ?? environments.value[0]?.id ?? null;
  genForm.probe = true;
  genForm.probe_unsafe_methods = false;
  genForm.llm_config_id = null;
  genForm.save = true;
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
  batchForm.coverage_level = 'fast';
  batchForm.strategies = [...STANDARD_STRATEGIES];
  batchForm.max_cases = null;
  batchForm.use_ddt_matrix = false;
  batchForm.env_id = projectStore.activeEnvId ?? environments.value[0]?.id ?? null;
  batchForm.probe = true;
  batchForm.probe_unsafe_methods = false;
  batchForm.llm_config_id = null;
  batchForm.save = true;
  batchForm.concurrency = 2;
  batchForm.create_suite = false;
  batchForm.suite_name = '';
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

async function handleGenerateCases(): Promise<void> {
  if (!genTargetEndpoint.value) {
    return;
  }
  if (genForm.strategies.length === 0) {
    message.warning('请至少选择一种生成策略');
    return;
  }
  generating.value = true;
  try {
    const job = await aiJobsStore.submitEndpointJob(genTargetEndpoint.value.id, {
      strategies: genForm.strategies,
      available_vars: genForm.available_vars,
      coverage_level: genForm.coverage_level,
      max_cases: genForm.max_cases,
      use_ddt_matrix: genForm.use_ddt_matrix,
      ...(genForm.customLoadEnabled
        ? {
            load_profile: {
              concurrency: genForm.loadConcurrency,
              total_requests: genForm.loadTotalRequests,
              timeout_seconds: 15.0,
            },
          }
        : {}),
      business_rules: genForm.business_rules,
      role_matrix: genForm.role_matrix,
      env_id: genForm.env_id,
      probe: genForm.env_id !== null ? genForm.probe : false,
      probe_unsafe_methods:
        genForm.env_id !== null && genForm.probe ? genForm.probe_unsafe_methods : false,
      llm_config_id: genForm.llm_config_id,
      save: genForm.save,
    });
    message.success(`已提交异步生成任务 #${job.id}，可在任务中心实时查看进度`);
    genModalVisible.value = false;
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    generating.value = false;
  }
}

async function handleBatchGenerateCases(): Promise<void> {
  if (checkedRowKeys.value.length === 0) {
    message.warning('请先勾选至少一个接口');
    return;
  }
  if (batchForm.strategies.length === 0) {
    message.warning('请至少选择一种生成策略');
    return;
  }
  batchGenerating.value = true;
  try {
    const job = await aiJobsStore.submitBatchJob(pid.value, {
      endpoint_ids: [...checkedRowKeys.value],
      strategies: batchForm.strategies,
      coverage_level: batchForm.coverage_level,
      max_cases: batchForm.max_cases,
      use_ddt_matrix: batchForm.use_ddt_matrix,
      env_id: batchForm.env_id,
      probe: batchForm.env_id !== null ? batchForm.probe : false,
      probe_unsafe_methods:
        batchForm.env_id !== null && batchForm.probe ? batchForm.probe_unsafe_methods : false,
      llm_config_id: batchForm.llm_config_id,
      save: batchForm.save,
      concurrency: batchForm.concurrency,
      create_suite: batchForm.save ? batchForm.create_suite : false,
      suite_name: batchForm.suite_name.trim() || null,
    });
    message.success(
      `已提交批量生成任务 #${job.id}（共 ${checkedRowKeys.value.length} 个接口）`,
    );
    batchModalVisible.value = false;
    checkedRowKeys.value = [];
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    batchGenerating.value = false;
  }
}

async function handleDiffOpenApiUrl(): Promise<void> {
  if (!urlForm.url.trim()) {
    message.warning('请输入 Swagger / OpenAPI URL');
    return;
  }
  urlDiffLoading.value = true;
  diffPreview.value = null;
  try {
    diffPreview.value = await diffOpenApiUrl(pid.value, { url: urlForm.url.trim() });
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    urlDiffLoading.value = false;
  }
}

async function handleImportOpenApiUrl(): Promise<void> {
  if (!urlForm.url.trim()) {
    message.warning('请输入 Swagger / OpenAPI URL');
    return;
  }
  urlImporting.value = true;
  try {
    const res = await importOpenApiUrl(pid.value, {
      url: urlForm.url.trim(),
      sync_deprecated: urlForm.sync_deprecated,
      remove_deprecated: urlForm.remove_deprecated,
    });
    message.success(
      `URL 同步完成：共 ${res.total} 个（新增 ${res.created}，更新 ${res.updated}，废弃 ${res.deprecated ?? 0}，删除 ${res.removed ?? 0}）`,
    );
    importCenterVisible.value = false;
    diffPreview.value = null;
    await loadEndpointsData();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    urlImporting.value = false;
  }
}

async function handleImportCurl(): Promise<void> {
  if (!curlForm.command.trim()) {
    message.warning('请粘贴 cURL 命令');
    return;
  }
  curlImporting.value = true;
  try {
    const res = await importCurlCommand(pid.value, {
      command: curlForm.command,
      case_name: curlForm.case_name.trim() || null,
      module: curlForm.module.trim() || null,
      create_endpoint: curlForm.create_endpoint,
    });
    message.success(`已创建用例「${res.case.name}」`);
    importCenterVisible.value = false;
    curlForm.command = '';
    curlForm.case_name = '';
    await loadEndpointsData();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    curlImporting.value = false;
  }
}

async function handlePostmanUpload(options: UploadCustomRequestOptions): Promise<void> {
  const file = options.file.file;
  if (!file) {
    options.onError();
    return;
  }
  postmanImporting.value = true;
  try {
    const res = await importPostmanCollection(pid.value, file, {
      create_endpoints: postmanOptions.create_endpoints,
      create_suite: postmanOptions.create_suite,
      suite_name: postmanOptions.suite_name.trim() || undefined,
    });
    message.success(
      `Postman「${res.collection_name}」导入完成：新增端点 ${res.endpoints_created}，生成用例 ${res.cases_created}`,
    );
    importCenterVisible.value = false;
    await loadEndpointsData();
    options.onFinish();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
    options.onError();
  } finally {
    postmanImporting.value = false;
  }
}

async function handleHarUpload(options: UploadCustomRequestOptions): Promise<void> {
  const file = options.file.file;
  if (!file) {
    options.onError();
    return;
  }
  harImporting.value = true;
  try {
    const res = await importHarArchive(pid.value, file, {
      host_filter: harOptions.host_filter.trim() || undefined,
      path_prefix: harOptions.path_prefix.trim() || undefined,
      create_endpoints: harOptions.create_endpoints,
      create_suite: harOptions.create_suite,
      suite_name: harOptions.suite_name.trim() || undefined,
    });
    message.success(
      `HAR「${res.archive_title}」导入完成：新增端点 ${res.endpoints_created}，生成用例 ${res.cases_created}`,
    );
    importCenterVisible.value = false;
    await loadEndpointsData();
    options.onFinish();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
    options.onError();
  } finally {
    harImporting.value = false;
  }
}

async function loadMockStubsData(): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) return;
  mockLoading.value = true;
  try {
    mockStubs.value = await listMockStubs(pid.value);
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    mockLoading.value = false;
  }
  try {
    mockTokenInfo.value = await getProjectMockToken(pid.value);
  } catch {
    mockTokenInfo.value = null;
  }
}

async function copyMockToken(): Promise<void> {
  const token = mockTokenInfo.value?.mock_token;
  if (!token) return;
  try {
    await navigator.clipboard.writeText(token);
    mockTokenCopied.value = true;
    message.success('已复制 Mock 网关令牌');
    setTimeout(() => {
      mockTokenCopied.value = false;
    }, 2000);
  } catch {
    message.warning('当前浏览器不支持自动剪贴板复制，请点击显示后手动复制');
  }
}

function openMockDrawer(): void {
  mockTokenVisible.value = false;
  mockTokenCopied.value = false;
  mockDrawerVisible.value = true;
  void loadMockStubsData();
}

async function handleCreateMockStub(): Promise<void> {
  if (!mockForm.name.trim() || !mockForm.path_pattern.trim()) {
    message.warning('请填写规则名称与匹配路径');
    return;
  }
  let parsedBody: unknown = null;
  if (mockForm.responseBodyRaw.trim()) {
    try {
      parsedBody = JSON.parse(mockForm.responseBodyRaw);
    } catch {
      parsedBody = mockForm.responseBodyRaw;
    }
  }
  mockSaving.value = true;
  try {
    await createMockStub(pid.value, {
      name: mockForm.name.trim(),
      method: mockForm.method,
      path_pattern: mockForm.path_pattern.trim(),
      status_code: mockForm.status_code,
      delay_ms: mockForm.delay_ms,
      enabled: true,
      response_body: parsedBody,
    });
    message.success('Mock 桩规则已创建');
    mockForm.name = '';
    await loadMockStubsData();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    mockSaving.value = false;
  }
}

async function handleToggleMockStub(row: MockStubRead, enabled: boolean): Promise<void> {
  try {
    await updateMockStub(pid.value, row.id, { enabled });
    await loadMockStubsData();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  }
}

async function handleDeleteMockStub(stubId: number): Promise<void> {
  try {
    await deleteMockStub(pid.value, stubId);
    message.success('已删除 Mock 规则');
    await loadMockStubsData();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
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
  mockStubs.value = [];
  mockTokenInfo.value = null;
  mockTokenVisible.value = false;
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
            @click="
              diffPreview = null;
              importCenterVisible = true;
            "
          >
            <template #icon><Link2 :size="14" /></template>
            URL / cURL / Postman / HAR
          </NButton>
          <NButton size="small" secondary @click="openMockDrawer">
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

    <NModal
      v-model:show="genModalVisible"
      preset="card"
      :title="`AI 单接口生成 · ${genTargetEndpoint?.method ?? ''} ${genTargetEndpoint?.path ?? ''}`"
      style="width: 720px; max-width: 95vw"
    >
      <NForm label-placement="top" size="small">
        <NFormItem label="生成策略">
          <NCheckboxGroup v-model:value="genForm.strategies">
            <NSpace wrap>
              <NCheckbox value="positive" label="正向" />
              <NCheckbox value="boundary" label="边界" />
              <NCheckbox value="negative" label="异常" />
              <NCheckbox value="security" label="安全" />
              <NCheckbox value="performance" label="性能压测" />
              <NCheckbox value="idempotency" label="幂等重放" />
            </NSpace>
          </NCheckboxGroup>
        </NFormItem>
        <NFormItem label="可用上下文变量提示 (available_vars，如 auth_token)">
          <NDynamicTags v-model:value="genForm.available_vars" />
        </NFormItem>
        <div class="grid-2">
          <NFormItem label="覆盖深度 (coverage_level)">
            <NSelect
              v-model:value="genForm.coverage_level"
              :options="[
                { label: '精简快速（核心路径 + 高价值约束，大幅提速）', value: 'fast' },
                { label: '标准覆盖（默认4类策略代表性用例）', value: 'standard' },
                { label: '深度覆盖（6类全维度 + DDT 参数/边界/安全矩阵）', value: 'exhaustive' },
              ]"
            />
          </NFormItem>
          <NFormItem label="最大用例数上限 (max_cases，可选)">
            <NInputNumber
              v-model:value="genForm.max_cases"
              :min="1"
              :max="50"
              clearable
              placeholder="留空按档位自动控量"
              style="width: 100%"
            />
          </NFormItem>
        </div>
        <NFormItem label="自动收拢参数/边界为 DDT 数据文件">
          <NSwitch
            v-model:value="genForm.use_ddt_matrix"
            :disabled="genForm.coverage_level !== 'exhaustive'"
          />
        </NFormItem>
        <NCollapse style="margin-bottom: 12px">
          <NCollapseItem title="高级选项：自定义压测基线、业务规则与角色矩阵" name="advanced">
            <NSpace vertical :size="8">
              <NSpace align="center" :size="12" wrap>
                <NSwitch v-model:value="genForm.customLoadEnabled" />
                <span>自定义性能压测基线 (load_profile)</span>
                <template v-if="genForm.customLoadEnabled">
                  <span>并发：</span>
                  <NInputNumber v-model:value="genForm.loadConcurrency" :min="1" :max="200" size="tiny" style="width: 90px" />
                  <span>总请求：</span>
                  <NInputNumber v-model:value="genForm.loadTotalRequests" :min="1" :max="5000" size="tiny" style="width: 100px" />
                </template>
              </NSpace>
              <div class="grid-2">
                <NFormItem label="业务状态机规则 (business_rules，可选)">
                  <NDynamicTags v-model:value="genForm.business_rules" />
                </NFormItem>
                <NFormItem label="多角色权限矩阵 (role_matrix，可选)">
                  <NDynamicTags v-model:value="genForm.role_matrix" />
                </NFormItem>
              </div>
            </NSpace>
          </NCollapseItem>
        </NCollapse>
        <div class="grid-2">
          <NFormItem label="目标测试环境（可选，提供环境变量上下文与探测目标）">
            <NSelect
              v-model:value="genForm.env_id"
              :options="envOptions"
              clearable
              placeholder="不选则仅基于契约生成"
            />
          </NFormItem>
          <NFormItem label="生成前实测探测设置">
            <NSpace align="center" :size="12" wrap>
              <NSwitch v-model:value="genForm.probe" :disabled="genForm.env_id === null" />
              <span>生成前探测真实响应（默认仅只读）</span>
              <NSwitch
                v-model:value="genForm.probe_unsafe_methods"
                :disabled="genForm.env_id === null || !genForm.probe"
              />
              <span>允许探测写操作</span>
            </NSpace>
          </NFormItem>
        </div>
        <NAlert
          v-if="genForm.env_id !== null && genForm.probe && genForm.probe_unsafe_methods"
          type="warning"
          style="margin-bottom: 12px"
        >
          已开启「允许探测写操作」：系统将通过隔离子进程向所选环境发送真实 POST/PUT/PATCH/DELETE
          探测请求，请仅在独立测试环境启用！
        </NAlert>
        <div class="grid-2">
          <NFormItem label="指定 LLM 配置（可选，默认走全局默认配置）">
            <NSelect v-model:value="genForm.llm_config_id" :options="llmOptions" clearable />
          </NFormItem>
          <NFormItem label="立即保存到用例库 (save)">
            <NSwitch v-model:value="genForm.save" />
          </NFormItem>
        </div>
      </NForm>

      <NAlert
        v-if="endpointCoveragePreview"
        :type="endpointCoveragePreview.missing_points.length > 0 ? 'warning' : 'success'"
        style="margin-bottom: 12px"
      >
        当前接口契约覆盖率：{{ endpointCoveragePreview.coverage_rate }}%
        （{{ endpointCoveragePreview.covered_points }}/{{ endpointCoveragePreview.total_points }} 测试点），
        待补充 {{ endpointCoveragePreview.missing_points.length }} 项
      </NAlert>

      <NAlert type="info" :bordered="false" style="margin-bottom: 12px">
        点击提交后将立即创建持久化后台任务并打开「AI 生成任务中心」，生成用例默认以【草稿】态安全入库，可继续浏览或操作其他接口。
      </NAlert>

      <template #footer>
        <NSpace justify="end">
          <NButton @click="genModalVisible = false">关闭</NButton>
          <NButton type="primary" :loading="generating" @click="handleGenerateCases">
            <template #icon><Sparkles :size="14" /></template>
            提交异步生成
          </NButton>
        </NSpace>
      </template>
    </NModal>

    <NModal
      v-model:show="batchModalVisible"
      preset="card"
      :title="`批量异步生成 · 已选 ${checkedRowKeys.length} 个接口`"
      style="width: 720px; max-width: 95vw"
    >
      <NForm label-placement="top" size="small">
        <NFormItem label="生成策略">
          <NCheckboxGroup v-model:value="batchForm.strategies">
            <NSpace wrap>
              <NCheckbox value="positive" label="正向" />
              <NCheckbox value="boundary" label="边界" />
              <NCheckbox value="negative" label="异常" />
              <NCheckbox value="security" label="安全" />
              <NCheckbox value="performance" label="性能压测" />
              <NCheckbox value="idempotency" label="幂等重放" />
            </NSpace>
          </NCheckboxGroup>
        </NFormItem>
        <div class="grid-2">
          <NFormItem label="覆盖深度 (coverage_level)">
            <NSelect
              v-model:value="batchForm.coverage_level"
              :options="[
                { label: '精简快速（推荐批量提速）', value: 'fast' },
                { label: '标准覆盖', value: 'standard' },
                { label: '深度覆盖（含 DDT 矩阵）', value: 'exhaustive' },
              ]"
            />
          </NFormItem>
          <NFormItem label="单接口最大用例数 (max_cases，可选)">
            <NInputNumber
              v-model:value="batchForm.max_cases"
              :min="1"
              :max="50"
              clearable
              placeholder="留空按档位自动控量"
              style="width: 100%"
            />
          </NFormItem>
        </div>
        <div class="grid-2">
          <NFormItem label="接口并行数 (受服务端上限约束)">
            <NInputNumber v-model:value="batchForm.concurrency" :min="1" :max="4" style="width: 100%" />
          </NFormItem>
          <NFormItem label="指定 LLM 配置（可选）">
            <NSelect v-model:value="batchForm.llm_config_id" :options="llmOptions" clearable />
          </NFormItem>
        </div>
        <div class="grid-2">
          <NFormItem label="目标测试环境（可选）">
            <NSelect
              v-model:value="batchForm.env_id"
              :options="envOptions"
              clearable
              placeholder="不选则仅基于契约生成"
            />
          </NFormItem>
          <NFormItem label="生成前实测探测">
            <NSpace align="center" :size="12" wrap>
              <NSwitch v-model:value="batchForm.probe" :disabled="batchForm.env_id === null" />
              <span>探测只读响应</span>
              <NSwitch
                v-model:value="batchForm.probe_unsafe_methods"
                :disabled="batchForm.env_id === null || !batchForm.probe"
              />
              <span>允许写探测</span>
            </NSpace>
          </NFormItem>
        </div>
        <div class="grid-2">
          <NFormItem label="立即入库并自动建测试集">
            <NSpace align="center" :size="12" wrap>
              <NSwitch v-model:value="batchForm.save" />
              <span>存为草稿用例</span>
              <NSwitch v-model:value="batchForm.create_suite" :disabled="!batchForm.save" />
              <span>汇总创建测试集</span>
            </NSpace>
          </NFormItem>
          <NFormItem label="测试集名称（可选）">
            <NInput
              v-model:value="batchForm.suite_name"
              :disabled="!batchForm.save || !batchForm.create_suite"
              placeholder="留空自动生成名称"
            />
          </NFormItem>
        </div>
      </NForm>
      <template #footer>
        <NSpace justify="end">
          <NButton @click="batchModalVisible = false">取消</NButton>
          <NButton type="primary" :loading="batchGenerating" @click="handleBatchGenerateCases">
            <template #icon><Layers :size="14" /></template>
            提交批量异步生成
          </NButton>
        </NSpace>
      </template>
    </NModal>

    <GenerateFlowWizard
      v-model:show="flowWizardVisible"
      :project-id="pid"
      :endpoints="wizardEndpoints"
      :llm-configs="llmConfigs"
      :environments="environments"
    />

    <NModal
      v-model:show="coverageModalVisible"
      preset="card"
      title="项目多维度测试覆盖率评估"
      style="width: 820px; max-width: 96vw"
    >
      <NSpace v-if="projectCoverage" vertical :size="14">
        <NAlert :type="projectCoverage.coverage_rate >= 80 ? 'success' : 'info'">
          设计覆盖率：<strong>{{ projectCoverage.design_coverage_rate ?? projectCoverage.coverage_rate }}%</strong>
          ｜ 执行验证通过率：<strong>{{ projectCoverage.verified_pass_rate ?? 0 }}%</strong>
          （已覆盖 {{ projectCoverage.covered_points }} / {{ projectCoverage.total_points }} 测试点 ·
          已通过 {{ projectCoverage.passed_points ?? 0 }} · 失败 {{ projectCoverage.failed_points ?? 0 }} ·
          无法判定 {{ projectCoverage.indeterminate_points ?? 0 }} · 共 {{ projectCoverage.endpoint_count }} 个接口 · {{ projectCoverage.total_cases }} 条用例）
        </NAlert>
        <NSpace :size="8" wrap>
          <NTag
            v-for="cat in projectCoverage.categories"
            :key="cat.category"
            :type="cat.rate >= 80 ? 'success' : cat.rate > 0 ? 'warning' : 'error'"
            size="small"
          >
            {{ formatCoverageCategoryLabel(cat.category) }}: {{ cat.covered }}/{{ cat.total }} ({{ cat.rate }}% · 验通 {{ cat.verified_pass_rate ?? 0 }}%)
          </NTag>
        </NSpace>
        <NDataTable
          :columns="[
            { title: '方法', key: 'method', width: 80 },
            { title: '路径', key: 'path' },
            { title: '用例数', key: 'linked_case_count', width: 75 },
            {
              title: '覆盖点',
              key: 'covered_points',
              width: 95,
              render: (r: EndpointCoverageReport) => `${r.covered_points}/${r.total_points}`,
            },
            {
              title: '设计覆盖',
              key: 'coverage_rate',
              width: 90,
              render: (r: EndpointCoverageReport) => `${r.design_coverage_rate ?? r.coverage_rate}%`,
            },
            {
              title: '验证通过',
              key: 'verified_pass_rate',
              width: 90,
              render: (r: EndpointCoverageReport) => `${r.verified_pass_rate ?? 0}%`,
            },
          ]"
          :data="projectCoverage.endpoints"
          :loading="coverageLoading"
          :row-key="(r: EndpointCoverageReport) => r.endpoint_id"
          size="small"
          :max-height="340"
        />
      </NSpace>
      <NAlert v-else-if="coverageLoading" type="info">正在分析契约与用例覆盖率...</NAlert>
    </NModal>

    <NModal
      v-model:show="importCenterVisible"
      preset="card"
      title="多源导入与差量同步中心"
      style="width: 760px; max-width: 96vw"
    >
      <NTabs v-model:value="importCenterTab" type="line">
        <NTabPane name="url" tab="Swagger / OpenAPI URL">
          <NForm label-placement="top" size="small">
            <NFormItem label="文档 URL（支持 OpenAPI 3.x / Swagger 2.0 的 JSON 或 YAML）" required>
              <NInput
                v-model:value="urlForm.url"
                class="mono-text"
                placeholder="http://127.0.0.1:8001/openapi.json"
              />
            </NFormItem>
            <NSpace :size="16" align="center" style="margin-bottom: 12px">
              <NSwitch v-model:value="urlForm.sync_deprecated" />
              <span>标记文档中已移除的接口为「已废弃」</span>
              <NSwitch v-model:value="urlForm.remove_deprecated" />
              <span>直接删除已废弃接口</span>
            </NSpace>
            <NSpace :size="8">
              <NButton :loading="urlDiffLoading" @click="handleDiffOpenApiUrl">差量对比预览</NButton>
              <NButton type="primary" :loading="urlImporting" @click="handleImportOpenApiUrl">
                在线导入并同步
              </NButton>
            </NSpace>
          </NForm>

          <NAlert v-if="diffPreview" type="info" style="margin-top: 14px">
            对比结果：远端共 {{ diffPreview.total_incoming }} 个接口 · 新增
            {{ diffPreview.added.length }} · 变更 {{ diffPreview.changed.length }} · 废弃
            {{ diffPreview.deprecated.length }} · 未变化 {{ diffPreview.unchanged_count }}
          </NAlert>

          <NSpace v-if="diffPreview" vertical :size="8" style="margin-top: 10px">
            <div v-if="diffPreview.added.length > 0">
              <strong>新增接口：</strong>
              <NSpace :size="4" wrap style="margin-top: 4px">
                <NTag
                  v-for="item in diffPreview.added"
                  :key="`add-${item.method}-${item.path}`"
                  type="success"
                  size="small"
                >
                  {{ item.method }} {{ item.path }}
                </NTag>
              </NSpace>
            </div>
            <div v-if="diffPreview.changed.length > 0">
              <strong>变更接口：</strong>
              <NSpace :size="4" wrap style="margin-top: 4px">
                <NTag
                  v-for="item in diffPreview.changed"
                  :key="`chg-${item.method}-${item.path}`"
                  type="warning"
                  size="small"
                >
                  {{ item.method }} {{ item.path }} ({{ item.changed_fields.join(', ') }})
                </NTag>
              </NSpace>
            </div>
            <div v-if="diffPreview.deprecated.length > 0">
              <strong>废弃接口：</strong>
              <NSpace :size="4" wrap style="margin-top: 4px">
                <NTag
                  v-for="item in diffPreview.deprecated"
                  :key="`dep-${item.method}-${item.path}`"
                  type="error"
                  size="small"
                >
                  {{ item.method }} {{ item.path }} (关联用例 {{ item.linked_case_count }})
                </NTag>
              </NSpace>
            </div>
            <NAlert
              v-if="diffPreview.impact_analysis && diffPreview.impact_analysis.total_changes > 0"
              :type="diffPreview.impact_analysis.breaking_changes > 0 ? 'warning' : 'info'"
              title="字段级契约影响分析"
            >
              共检测 {{ diffPreview.impact_analysis.total_changes }} 项字段/状态码变更（其中破坏性变更
              {{ diffPreview.impact_analysis.breaking_changes }} 项），影响
              {{ diffPreview.impact_analysis.impacted_case_count }} 条关联用例：
              <div
                v-for="ep in diffPreview.impact_analysis.endpoints"
                :key="`imp-${ep.method}-${ep.path}`"
                style="margin-top: 6px; font-size: 12px"
              >
                <strong>{{ ep.method }} {{ ep.path }}</strong>：
                {{ ep.changes.map((c) => c.summary || c.field_path).join('；') }}
                <div v-if="ep.impacted_cases.length > 0" style="opacity: 0.85">
                  受影响用例：{{ ep.impacted_cases.map((ic) => `${ic.case_name} (${ic.impact_reasons[0] ?? ''})`).join('、') }}
                </div>
              </div>
            </NAlert>
          </NSpace>
        </NTabPane>

        <NTabPane name="curl" tab="cURL 快速导入">
          <NForm label-placement="top" size="small">
            <NFormItem label="cURL 命令" required>
              <NInput
                v-model:value="curlForm.command"
                type="textarea"
                :rows="5"
                class="mono-text"
                placeholder="curl -X POST https://api.example.com/orders -H 'Content-Type: application/json' -d '{&quot;product_id&quot;: 1}'"
              />
            </NFormItem>
            <div class="grid-2">
              <NFormItem label="自定义用例标题（可选）">
                <NInput v-model:value="curlForm.case_name" placeholder="留空自动按方法与路径命名" />
              </NFormItem>
              <NFormItem label="所属模块（可选）">
                <NInput v-model:value="curlForm.module" placeholder="留空自动推导" />
              </NFormItem>
            </div>
            <NSpace align="center" justify="space-between">
              <NSpace align="center" :size="8">
                <NSwitch v-model:value="curlForm.create_endpoint" />
                <span>同时将接口录入接口资产</span>
              </NSpace>
              <NButton type="primary" :loading="curlImporting" @click="handleImportCurl">
                解析并导入用例
              </NButton>
            </NSpace>
          </NForm>
        </NTabPane>

        <NTabPane name="postman" tab="Postman Collection">
          <NForm label-placement="top" size="small">
            <NSpace :size="16" align="center" style="margin-bottom: 12px">
              <NSwitch v-model:value="postmanOptions.create_endpoints" />
              <span>自动生成去重接口资产</span>
              <NSwitch v-model:value="postmanOptions.create_suite" />
              <span>自动创建测试集</span>
            </NSpace>
            <NFormItem label="测试集名称（可选）">
              <NInput v-model:value="postmanOptions.suite_name" placeholder="默认使用 Collection 名称" />
            </NFormItem>
            <NUpload
              accept=".json"
              :show-file-list="false"
              :custom-request="handlePostmanUpload"
              :disabled="postmanImporting"
            >
              <NButton type="primary" :loading="postmanImporting">
                <template #icon><Upload :size="14" /></template>
                选择 Postman Collection v2.0/v2.1 JSON 文件
              </NButton>
            </NUpload>
          </NForm>
        </NTabPane>

        <NTabPane name="har" tab="HAR 1.2 流量录制">
          <NForm label-placement="top" size="small">
            <div class="grid-2">
              <NFormItem label="按 Host 过滤（可选，如 api.example.com）">
                <NInput v-model:value="harOptions.host_filter" placeholder="留空不过滤域名" />
              </NFormItem>
              <NFormItem label="按路径前缀过滤（可选，如 /api）">
                <NInput v-model:value="harOptions.path_prefix" placeholder="留空不过滤前缀" />
              </NFormItem>
            </div>
            <NSpace :size="16" align="center" style="margin-bottom: 12px">
              <NSwitch v-model:value="harOptions.create_endpoints" />
              <span>提取并写入接口资产</span>
              <NSwitch v-model:value="harOptions.create_suite" />
              <span>生成回放回归套件</span>
            </NSpace>
            <NFormItem label="测试集名称（可选）">
              <NInput v-model:value="harOptions.suite_name" placeholder="默认按 HAR 归档标题命名" />
            </NFormItem>
            <NUpload
              accept=".har,.json"
              :show-file-list="false"
              :custom-request="handleHarUpload"
              :disabled="harImporting"
            >
              <NButton type="primary" :loading="harImporting">
                <template #icon><Upload :size="14" /></template>
                上传浏览器导出 .har 录制文件（自动过滤 JS/CSS/图片静态资源）
              </NButton>
            </NUpload>
          </NForm>
        </NTabPane>
      </NTabs>
    </NModal>

    <NDrawer v-model:show="mockDrawerVisible" :width="720" placement="right">
      <NDrawerContent :title="`项目契约 Mock 网关 · /mock/${pid}/...`" closable>
        <NSpace vertical :size="16">
          <NAlert type="info" size="small">
            统一访问前缀：<span class="mono-text">/mock/{{ pid }}/&lt;接口路径&gt;</span>
            。优先匹配启用的自定义规则；未命中时自动回退至本项目已录入的 OpenAPI 契约动态生成合法示例响应。
          </NAlert>

          <NCard v-if="mockTokenInfo" size="small" title="Mock 网关访问凭证">
            <NSpace align="center" justify="space-between" :size="8" wrap>
              <NSpace align="center" :size="8">
                <NTag size="small" :type="mockTokenInfo.anonymous_allowed ? 'warning' : 'success'">
                  {{ mockTokenInfo.anonymous_allowed ? '当前允许匿名调用' : '需携带项目令牌或 Bearer 鉴权' }}
                </NTag>
                <span class="mono-text">
                  {{ mockTokenInfo.header_name }}:
                  {{
                    mockTokenVisible
                      ? mockTokenInfo.mock_token
                      : `${mockTokenInfo.mock_token.slice(0, 12)}****${mockTokenInfo.mock_token.slice(-4)}`
                  }}
                </span>
              </NSpace>
              <NSpace :size="6">
                <NButton size="tiny" secondary @click="mockTokenVisible = !mockTokenVisible">
                  {{ mockTokenVisible ? '隐藏' : '显示' }}
                </NButton>
                <NButton size="tiny" type="primary" secondary @click="copyMockToken">
                  <template #icon>
                    <Check v-if="mockTokenCopied" :size="12" />
                    <Copy v-else :size="12" />
                  </template>
                  复制令牌
                </NButton>
              </NSpace>
            </NSpace>
          </NCard>

          <NCard size="small" title="新增 Mock Stub 规则">
            <NForm label-placement="top" size="small">
              <div class="grid-2">
                <NFormItem label="规则名称" required>
                  <NInput v-model:value="mockForm.name" placeholder="例如：第三方支付成功桩" />
                </NFormItem>
                <NFormItem label="HTTP 方法 & 匹配路径" required>
                  <NSpace :size="8" style="width: 100%">
                    <NSelect
                      v-model:value="mockForm.method"
                      :options="methodOptions"
                      style="width: 110px"
                    />
                    <NInput
                      v-model:value="mockForm.path_pattern"
                      class="mono-text"
                      placeholder="/payments/{order_id}"
                    />
                  </NSpace>
                </NFormItem>
              </div>
              <div class="grid-2">
                <NFormItem label="状态码 (status_code)">
                  <NInputNumber v-model:value="mockForm.status_code" :min="100" :max="599" style="width: 100%" />
                </NFormItem>
                <NFormItem label="人工延迟 ms (0~5000)">
                  <NInputNumber v-model:value="mockForm.delay_ms" :min="0" :max="5000" style="width: 100%" />
                </NFormItem>
              </div>
              <NFormItem label="响应体 (JSON 或纯文本，支持 {{$uuid}} / {{$timestamp}} / 路径变量)">
                <CodeEditor v-model="mockForm.responseBodyRaw" language="json" min-height="90px" max-height="180px" />
              </NFormItem>
              <NButton type="primary" size="small" :loading="mockSaving" @click="handleCreateMockStub">
                保存 Mock 规则
              </NButton>
            </NForm>
          </NCard>

          <NDataTable
            size="small"
            :loading="mockLoading"
            :data="mockStubs"
            :row-key="(r: MockStubRead) => r.id"
            :columns="[
              { title: '方法', key: 'method', width: 75 },
              { title: '路径模板', key: 'path_pattern', className: 'mono-text' },
              { title: '状态', key: 'status_code', width: 65 },
              { title: '命中', key: 'hit_count', width: 65 },
              {
                title: '启用',
                key: 'enabled',
                width: 70,
                render: (r: MockStubRead) =>
                  h(NSwitch, {
                    value: r.enabled,
                    size: 'small',
                    onUpdateValue: (val: boolean) => void handleToggleMockStub(r, val),
                  }),
              },
              {
                title: '操作',
                key: 'actions',
                width: 75,
                render: (r: MockStubRead) =>
                  h(
                    NPopconfirm,
                    { onPositiveClick: () => void handleDeleteMockStub(r.id) },
                    {
                      trigger: () => h(NButton, { size: 'tiny', type: 'error', quaternary: true }, () => '删除'),
                      default: () => `确认删除 Mock 规则「${r.name}」？`,
                    },
                  ),
              },
            ]"
          />
        </NSpace>
      </NDrawerContent>
    </NDrawer>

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
