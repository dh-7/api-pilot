<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  NAlert,
  NButton,
  NCard,
  NCheckbox,
  NCheckboxGroup,
  NDataTable,
  NDrawer,
  NDrawerContent,
  NDynamicTags,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NSelect,
  NSpace,
  NSwitch,
  NTag,
  NUpload,
  useMessage,
  type DataTableColumns,
  type SelectOption,
  type UploadCustomRequestOptions,
} from 'naive-ui';
import { GitBranch, RefreshCw, Sparkles, Upload } from 'lucide-vue-next';
import { createCase } from '@/api/cases';
import { extractApiErrorMessage } from '@/api/client';
import { generateCasesForEndpoint, importOpenApi, listEndpoints } from '@/api/endpoints';
import { listLlmConfigs } from '@/api/llmConfigs';
import type { CaseType, EndpointRead, LLMConfigRead, TestCaseSpec } from '@/api/types';
import CodeEditor from '@/components/common/CodeEditor.vue';
import GenerateFlowWizard from '@/components/endpoints/GenerateFlowWizard.vue';
import { formatJsonPretty, getHttpMethodTagType } from '@/utils/format';

const route = useRoute();
const router = useRouter();
const message = useMessage();

const pid = computed(() => Number(route.params.pid));
const loading = ref(false);
const importing = ref(false);
const endpoints = ref<EndpointRead[]>([]);
const llmConfigs = ref<LLMConfigRead[]>([]);

const filterMethod = ref<string | null>(null);
const filterTag = ref('');
const filterKeyword = ref('');

const detailDrawerVisible = ref(false);
const selectedEndpoint = ref<EndpointRead | null>(null);

const genModalVisible = ref(false);
const generating = ref(false);
const savingPreview = ref(false);
const genTargetEndpoint = ref<EndpointRead | null>(null);
const previewSpecs = ref<TestCaseSpec[]>([]);
const genMeta = ref('');

const genForm = reactive({
  strategies: ['positive', 'boundary', 'negative', 'security'] as CaseType[],
  available_vars: [] as string[],
  llm_config_id: null as number | null,
  save: true,
});

const flowWizardVisible = ref(false);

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

const previewJson = computed(() => formatJsonPretty(previewSpecs.value));

async function loadEndpointsData(): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) {
    return;
  }
  loading.value = true;
  try {
    endpoints.value = await listEndpoints(pid.value, {
      method: filterMethod.value ?? undefined,
      tag: filterTag.value || undefined,
      keyword: filterKeyword.value || undefined,
    });
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    loading.value = false;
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
  previewSpecs.value = [];
  genMeta.value = '';
  genForm.strategies = ['positive', 'boundary', 'negative', 'security'];
  genForm.available_vars = [];
  genForm.llm_config_id = null;
  genForm.save = true;
  genModalVisible.value = true;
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
  previewSpecs.value = [];
  genMeta.value = '';
  try {
    const res = await generateCasesForEndpoint(genTargetEndpoint.value.id, {
      strategies: genForm.strategies,
      available_vars: genForm.available_vars,
      llm_config_id: genForm.llm_config_id,
      save: genForm.save,
    });
    genMeta.value = `模式: ${res.llm_mode} | 模型: ${res.llm_model} | 自修复重试: ${res.retries} 次 | 生成: ${res.total} 条`;
    if (res.saved) {
      message.success(`已生成并保存 ${res.total} 条用例`);
      genModalVisible.value = false;
    } else {
      previewSpecs.value = res.cases as TestCaseSpec[];
      message.info(`预览生成 ${res.total} 条用例，确认后可点击保存`);
    }
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    generating.value = false;
  }
}

async function handleSavePreviewCases(): Promise<void> {
  if (!genTargetEndpoint.value || previewSpecs.value.length === 0) {
    return;
  }
  savingPreview.value = true;
  try {
    for (const spec of previewSpecs.value) {
      await createCase(pid.value, {
        ...spec,
        endpoint_id: genTargetEndpoint.value.id,
        is_ai_generated: true,
      });
    }
    message.success(`已将 ${previewSpecs.value.length} 条预览用例保存至用例库`);
    genModalVisible.value = false;
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    savingPreview.value = false;
  }
}

const columns = computed<DataTableColumns<EndpointRead>>(() => [
  { title: 'ID', key: 'id', width: 64 },
  {
    title: 'Method',
    key: 'method',
    width: 96,
    render: (row) => h(NTag, { type: getHttpMethodTagType(row.method), size: 'small' }, () => row.method),
  },
  {
    title: '路径',
    key: 'path',
    render: (row) => h('span', { class: 'mono-text', style: { fontWeight: '600' } }, row.path),
  },
  { title: '摘要', key: 'summary', ellipsis: { tooltip: true } },
  {
    title: 'Tags',
    key: 'tags',
    width: 180,
    render: (row) =>
      h(
        NSpace,
        { size: 4, wrap: true },
        () => row.tags.map((tag) => h(NTag, { size: 'tiny', bordered: false }, () => tag)),
      ),
  },
  {
    title: '操作',
    key: 'actions',
    width: 245,
    fixed: 'right',
    render: (row) =>
      h(NSpace, { size: 6 }, () => [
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
  void loadEndpointsData();
});

onMounted(() => {
  void loadEndpointsData();
  void loadLlmList();
});
</script>

<template>
  <NSpace vertical :size="16">
    <NCard title="接口资产 & AI 用例生成">
      <template #header-extra>
        <NSpace :size="8">
          <NUpload
            accept=".json,.yaml,.yml"
            :show-file-list="false"
            :custom-request="handleOpenApiUpload"
            :disabled="importing"
          >
            <NButton size="small" type="primary" :loading="importing">
              <template #icon><Upload :size="14" /></template>
              导入 OpenAPI (JSON/YAML)
            </NButton>
          </NUpload>
          <NButton
            size="small"
            type="info"
            secondary
            :disabled="endpoints.length === 0"
            @click="flowWizardVisible = true"
          >
            <template #icon><GitBranch :size="14" /></template>
            AI 串联生成向导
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
          placeholder="HTTP Method"
          clearable
          style="width: 140px"
          @update:value="loadEndpointsData"
        />
        <NInput
          v-model:value="filterTag"
          placeholder="按 Tag 过滤"
          clearable
          style="width: 160px"
          @keyup.enter="loadEndpointsData"
        />
        <NInput
          v-model:value="filterKeyword"
          placeholder="搜索路径或摘要关键词"
          clearable
          style="width: 240px"
          @keyup.enter="loadEndpointsData"
        />
        <NButton size="medium" @click="loadEndpointsData">查询</NButton>
      </NSpace>

      <NDataTable
        :columns="columns"
        :data="endpoints"
        :loading="loading"
        :row-key="(row: EndpointRead) => row.id"
        :scroll-x="960"
      />
    </NCard>

    <NDrawer v-model:show="detailDrawerVisible" width="680" style="max-width: 95vw">
      <NDrawerContent
        :title="selectedEndpoint ? `${selectedEndpoint.method} ${selectedEndpoint.path}` : '接口契约'"
      >
        <NSpace v-if="selectedEndpoint" vertical :size="16">
          <div><strong>摘要：</strong>{{ selectedEndpoint.summary || '-' }}</div>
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
            <NSpace>
              <NCheckbox value="positive" label="positive (正向)" />
              <NCheckbox value="boundary" label="boundary (边界)" />
              <NCheckbox value="negative" label="negative (异常)" />
              <NCheckbox value="security" label="security (安全)" />
            </NSpace>
          </NCheckboxGroup>
        </NFormItem>
        <NFormItem label="可用上下文变量提示 (available_vars，如 auth_token)">
          <NDynamicTags v-model:value="genForm.available_vars" />
        </NFormItem>
        <div class="grid-2">
          <NFormItem label="指定 LLM 配置（可选，默认走全局默认配置）">
            <NSelect v-model:value="genForm.llm_config_id" :options="llmOptions" clearable />
          </NFormItem>
          <NFormItem label="立即保存到用例库 (save)">
            <NSwitch v-model:value="genForm.save" />
          </NFormItem>
        </div>
      </NForm>

      <NAlert v-if="genMeta" type="info" style="margin-bottom: 12px">{{ genMeta }}</NAlert>

      <CodeEditor
        v-if="previewSpecs.length > 0"
        :model-value="previewJson"
        language="json"
        readonly
        max-height="260px"
      />

      <template #footer>
        <NSpace justify="end">
          <NButton @click="genModalVisible = false">关闭</NButton>
          <NButton
            v-if="previewSpecs.length > 0"
            type="success"
            :loading="savingPreview"
            @click="handleSavePreviewCases"
          >
            保存 {{ previewSpecs.length }} 条预览用例
          </NButton>
          <NButton type="primary" :loading="generating" @click="handleGenerateCases">
            <template #icon><Sparkles :size="14" /></template>
            开始生成
          </NButton>
        </NSpace>
      </template>
    </NModal>

    <GenerateFlowWizard
      v-model:show="flowWizardVisible"
      :project-id="pid"
      :endpoints="endpoints"
      :llm-configs="llmConfigs"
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
