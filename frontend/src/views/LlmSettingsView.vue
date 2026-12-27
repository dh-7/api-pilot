<script setup lang="ts">
import { computed, h, onMounted, reactive, ref } from 'vue';
import {
  NAlert,
  NButton,
  NCard,
  NCollapse,
  NCollapseItem,
  NDataTable,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NModal,
  NPopconfirm,
  NSelect,
  NSpace,
  NSwitch,
  NTag,
  useMessage,
  type DataTableColumns,
  type SelectOption,
} from 'naive-ui';
import { Bot, Plus, RefreshCw, Save, Waypoints } from 'lucide-vue-next';
import EmptyState from '@/components/common/EmptyState.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import {
  createLlmConfig,
  deleteLlmConfig,
  getLlmTaskRoutes,
  listLlmConfigs,
  testLlmConfig,
  updateLlmConfig,
  updateLlmTaskRoutes,
} from '@/api/llmConfigs';
import { useAsyncAction } from '@/composables/useAsyncAction';
import { useWindowWidth } from '@/composables/useWindowWidth';
import type {
  LLMConfigRead,
  LLMTaskRouteItemUpdate,
  LLMTaskRouteRead,
  ReasoningEffort,
} from '@/api/types';
import { useAppStore } from '@/stores/app';
import { useAuthStore } from '@/stores/auth';
import { formatTaskRouteSourceLabel } from '@/utils/domainContext';
import { formatDateTime } from '@/utils/format';

const message = useMessage();
const loading = ref(false);
const { runAction } = useAsyncAction(message);
const appStore = useAppStore();
const authStore = useAuthStore();
const windowWidth = useWindowWidth();
const isActionsFixed = computed(() => windowWidth.value >= 768);
const canManageLlm = computed(
  () =>
    authStore.initialized &&
    !authStore.bootstrapError &&
    (authStore.isSuperadmin || !authStore.authEnabled),
);

const configs = ref<LLMConfigRead[]>([]);
const taskRoutes = ref<LLMTaskRouteRead[]>([]);
const routeDrafts = ref<Record<string, LLMTaskRouteItemUpdate>>({});
const routesLoading = ref(false);
const savingRoutes = ref(false);
const testingId = ref<number | null>(null);
const modalVisible = ref(false);
const saving = ref(false);
const editingId = ref<number | null>(null);

const routeConfigOptions = computed<SelectOption[]>(() =>
  configs.value.map((cfg) => ({
    label: `${cfg.name} (${cfg.model})${cfg.is_default ? ' [全局默认]' : ''}`,
    value: cfg.id,
  })),
);

function syncRouteDrafts(rows: LLMTaskRouteRead[]): void {
  const next: Record<string, LLMTaskRouteItemUpdate> = {};
  for (const row of rows) {
    next[row.task_type] = {
      task_type: row.task_type,
      llm_config_id: row.llm_config_id,
      timeout_seconds: row.timeout_seconds,
      reasoning_effort: row.reasoning_effort,
      max_tokens: row.max_tokens,
      temperature: row.temperature,
    };
  }
  routeDrafts.value = next;
}

async function loadTaskRoutes(): Promise<void> {
  await runAction(
    async () => {
      const rows = await getLlmTaskRoutes();
      taskRoutes.value = rows;
      syncRouteDrafts(rows);
    },
    { loadingRef: routesLoading },
  );
}

async function handleSaveTaskRoutes(): Promise<void> {
  const payloadRoutes = taskRoutes.value.map((row) => {
    const draft = routeDrafts.value[row.task_type];
    return {
      task_type: row.task_type,
      llm_config_id: draft?.llm_config_id ?? null,
      timeout_seconds: draft?.timeout_seconds ?? null,
      reasoning_effort: draft?.reasoning_effort || null,
      max_tokens: draft?.max_tokens ?? null,
      temperature: draft?.temperature ?? null,
    };
  });
  await runAction(
    async () => {
      const updated = await updateLlmTaskRoutes({ routes: payloadRoutes });
      taskRoutes.value = updated;
      syncRouteDrafts(updated);
    },
    { loadingRef: savingRoutes, successMessage: '任务级模型分层路由已保存并即时生效' },
  );
}

async function loadAllLlmData(): Promise<void> {
  await Promise.all([loadConfigs(), loadTaskRoutes()]);
}

const form = reactive({
  name: '',
  provider: 'deepseek',
  base_url: 'https://api.deepseek.com/v1',
  api_key: '',
  model: 'deepseek-chat',
  is_default: false,
  timeout_seconds: null as number | null,
  reasoning_effort: null as ReasoningEffort | null,
  max_tokens: null as number | null,
  temperature: null as number | null,
});

const reasoningEffortOptions: SelectOption[] = [
  { label: '不指定（沿用模型默认）', value: '' },
  { label: 'none（禁用推理以提速）', value: 'none' },
  { label: 'low（低强度推理）', value: 'low' },
  { label: 'medium（中等推理）', value: 'medium' },
  { label: 'high（深度推理）', value: 'high' },
];

const isEditMode = computed(() => editingId.value !== null);

async function loadConfigs(): Promise<void> {
  await runAction(
    async () => {
      configs.value = await listLlmConfigs();
    },
    { loadingRef: loading },
  );
}

function openCreateModal(): void {
  editingId.value = null;
  form.name = '';
  form.provider = 'deepseek';
  form.base_url = 'https://api.deepseek.com/v1';
  form.api_key = '';
  form.model = 'deepseek-chat';
  form.is_default = configs.value.length === 0;
  form.timeout_seconds = null;
  form.reasoning_effort = null;
  form.max_tokens = null;
  form.temperature = null;
  modalVisible.value = true;
}

function openEditModal(row: LLMConfigRead): void {
  editingId.value = row.id;
  form.name = row.name;
  form.provider = row.provider;
  form.base_url = row.base_url;
  form.api_key = '';
  form.model = row.model;
  form.is_default = row.is_default;
  form.timeout_seconds = row.timeout_seconds ?? null;
  form.reasoning_effort = row.reasoning_effort ?? null;
  form.max_tokens = row.max_tokens ?? null;
  form.temperature = row.temperature ?? null;
  modalVisible.value = true;
}

async function handleSave(): Promise<void> {
  if (!form.name.trim() || !form.provider.trim() || !form.base_url.trim() || !form.model.trim()) {
    message.warning('请完整填写名称、Provider、Base URL 与 Model');
    return;
  }
  if (!isEditMode.value && !form.api_key.trim()) {
    message.warning('新建配置必须填写 API Key');
    return;
  }

  const commonPayload = {
    name: form.name.trim(),
    provider: form.provider.trim(),
    base_url: form.base_url.trim(),
    model: form.model.trim(),
    is_default: form.is_default,
    timeout_seconds: form.timeout_seconds ?? null,
    reasoning_effort: form.reasoning_effort || null,
    max_tokens: form.max_tokens ?? null,
    temperature: form.temperature ?? null,
  };
  await runAction(
    async () => {
      if (isEditMode.value && editingId.value !== null) {
        await updateLlmConfig(editingId.value, {
          ...commonPayload,
          api_key: form.api_key.trim() ? form.api_key.trim() : undefined,
        });
        message.success('LLM 配置已更新');
      } else {
        await createLlmConfig({ ...commonPayload, api_key: form.api_key.trim() });
        message.success('LLM 配置已创建');
      }
      modalVisible.value = false;
      await loadAllLlmData();
    },
    { loadingRef: saving },
  );
}

async function handleSetDefault(row: LLMConfigRead): Promise<void> {
  await runAction(async () => {
    await updateLlmConfig(row.id, { is_default: true });
    await loadAllLlmData();
  }, { successMessage: `已将「${row.name}」设为默认 LLM` });
}

async function handleTest(row: LLMConfigRead): Promise<void> {
  testingId.value = row.id;
  await runAction(async () => {
    const res = await testLlmConfig(row.id);
    message.success(`[${res.mode}] ${res.model}: ${res.message}`);
  });
  testingId.value = null;
}

async function handleDelete(row: LLMConfigRead): Promise<void> {
  await runAction(async () => {
    await deleteLlmConfig(row.id);
    await loadAllLlmData();
  }, { successMessage: `已删除配置「${row.name}」` });
}

const columns = computed<DataTableColumns<LLMConfigRead>>(() => [
  { title: 'ID', key: 'id', width: 64 },
  {
    title: '名称',
    key: 'name',
    width: 180,
    render: (row) =>
      h(NSpace, { align: 'center', size: 8, wrap: false }, () => [
        h('span', { style: { fontWeight: '600', whiteSpace: 'nowrap' } }, row.name),
        row.is_default
          ? h(NTag, { type: 'success', size: 'tiny', bordered: false }, () => '默认')
          : null,
      ]),
  },
  { title: 'Provider', key: 'provider', width: 120 },
  {
    title: 'Model',
    key: 'model',
    width: 170,
    render: (row) => h('span', { class: 'mono-text' }, row.model),
  },
  {
    title: 'Base URL',
    key: 'base_url',
    minWidth: 220,
    ellipsis: { tooltip: true },
    render: (row) => h('span', { class: 'mono-text' }, row.base_url),
  },
  {
    title: 'API Key',
    key: 'api_key_masked',
    width: 150,
    render: (row) => h(NTag, { size: 'small', class: 'mono-text' }, () => row.api_key_masked),
  },
  {
    title: '调优参数',
    key: 'tuning',
    width: 220,
    render: (row) => {
      const tags: ReturnType<typeof h>[] = [];
      if (row.timeout_seconds != null) {
        tags.push(h(NTag, { size: 'tiny', type: 'info', bordered: false }, () => `${row.timeout_seconds}s`));
      }
      if (row.reasoning_effort) {
        tags.push(
          h(NTag, { size: 'tiny', type: 'warning', bordered: false }, () => `effort:${row.reasoning_effort}`),
        );
      }
      if (row.max_tokens != null) {
        tags.push(h(NTag, { size: 'tiny', bordered: false }, () => `max:${row.max_tokens}`));
      }
      if (row.temperature != null) {
        tags.push(h(NTag, { size: 'tiny', bordered: false }, () => `temp:${row.temperature}`));
      }
      if (tags.length === 0) {
        return h('span', { style: { opacity: 0.5, fontSize: '12px' } }, '全局默认');
      }
      return h(NSpace, { size: 4, wrap: true }, () => tags);
    },
  },
  {
    title: '创建时间',
    key: 'created_at',
    width: 170,
    render: (row) => formatDateTime(row.created_at),
  },
  ...(canManageLlm.value
    ? [
        {
          title: '操作',
          key: 'actions',
          width: 280,
          fixed: isActionsFixed.value ? ('right' as const) : undefined,
          render: (row: LLMConfigRead) =>
            h(NSpace, { size: 6 }, () => [
              h(
                NButton,
                {
                  size: 'tiny',
                  type: 'info',
                  secondary: true,
                  loading: testingId.value === row.id,
                  onClick: () => handleTest(row),
                },
                () => '测试连通',
              ),
              !row.is_default
                ? h(
                    NButton,
                    {
                      size: 'tiny',
                      secondary: true,
                      onClick: () => handleSetDefault(row),
                    },
                    () => '设为默认',
                  )
                : null,
              h(
                NButton,
                {
                  size: 'tiny',
                  onClick: () => openEditModal(row),
                },
                () => '编辑',
              ),
              h(
                NPopconfirm,
                { onPositiveClick: () => handleDelete(row) },
                {
                  trigger: () =>
                    h(NButton, { size: 'tiny', type: 'error', quaternary: true }, () => '删除'),
                  default: () => `确定删除 LLM 配置「${row.name}」吗？`,
                },
              ),
            ]),
        },
      ]
    : []),
]);

onMounted(() => {
  void loadAllLlmData();
});
</script>

<template>
  <div class="ap-page">
    <PageHeader
      title="全局 LLM 配置中心"
      subtitle="动态管理 DeepSeek / OpenAI 兼容模型、静态加密密钥与超时/推理强度调优参数。"
    >
      <template #title-extra>
        <NTag v-if="appStore.health" size="small" type="info" :bordered="false" class="mono-text">
          运行时模式: {{ appStore.health.llm_mode }}
        </NTag>
      </template>
      <template #actions>
        <NButton
          size="small"
          quaternary
          :loading="loading || routesLoading"
          aria-label="刷新 LLM 配置"
          title="刷新"
          @click="loadAllLlmData"
        >
          <template #icon><RefreshCw :size="14" /></template>
        </NButton>
        <NButton v-if="canManageLlm" size="small" type="primary" @click="openCreateModal">
          <template #icon><Plus :size="14" /></template>
          新建 LLM 配置
        </NButton>
      </template>
    </PageHeader>

    <div class="ap-surface">
      <EmptyState
        v-if="!loading && configs.length === 0"
        :icon="Bot"
        title="暂无云端 LLM 配置"
        :description="
          canManageLlm
            ? '新增 OpenAI 协议兼容的大模型配置并设为默认后，AI 用例生成、根因诊断与受控自愈将自动启用。'
            : '当前尚未配置全局 LLM 模型，请联系超级管理员在配置中心新增。'
        "
      >
        <template v-if="canManageLlm" #actions>
          <NButton size="small" type="primary" @click="openCreateModal">
            <template #icon><Plus :size="14" /></template>
            新建 LLM 配置
          </NButton>
        </template>
      </EmptyState>

      <NDataTable
        v-else
        :columns="columns"
        :data="configs"
        :loading="loading"
        :row-key="(row: LLMConfigRead) => row.id"
        :scroll-x="1050"
        size="small"
      />
    </div>

    <NCard size="small" style="margin-top: 16px">
      <template #header>
        <NSpace align="center" :size="8">
          <Waypoints :size="16" />
          <span>任务级模型分层路由（按任务类型绑定低延迟/高精度模型）</span>
        </NSpace>
      </template>
      <template #header-extra>
        <NButton
          v-if="canManageLlm"
          size="small"
          type="primary"
          :loading="savingRoutes"
          :disabled="taskRoutes.length === 0"
          @click="handleSaveTaskRoutes"
        >
          <template #icon><Save :size="14" /></template>
          保存路由配置
        </NButton>
      </template>

      <NAlert type="info" :bordered="false" style="margin-bottom: 12px; font-size: 12px">
        建议为 <strong>精简生成 (generate_fast)</strong> 与 <strong>受控自愈 (repair)</strong> 绑定高吞吐低延迟模型并适度控制
        <span class="mono-text">max_tokens</span>；未单独绑定的任务将自动平滑回退至全局默认配置（或 <span class="mono-text">.env</span> 默认值）。
      </NAlert>

      <NSpace vertical :size="10">
        <div
          v-for="row in taskRoutes"
          :key="row.task_type"
          class="route-row"
        >
          <div class="route-row-head">
            <NSpace align="center" :size="8" wrap>
              <strong style="font-size: 13px">{{ row.label }}</strong>
              <NTag size="tiny" :bordered="false" class="mono-text">{{ row.task_type }}</NTag>
              <NTag
                size="tiny"
                :type="row.effective_source === 'task_route' ? 'success' : 'default'"
                :bordered="false"
              >
                {{ formatTaskRouteSourceLabel(row.effective_source) }}
              </NTag>
              <span class="mono-text" style="font-size: 12px; opacity: 0.78">
                当前生效: {{ row.effective_config_name }} ({{ row.effective_model }}) ·
                {{ row.effective_timeout_seconds }}s
                <template v-if="row.effective_max_tokens"> · max {{ row.effective_max_tokens }}</template>
                <template v-if="row.effective_reasoning_effort"> · effort {{ row.effective_reasoning_effort }}</template>
              </span>
            </NSpace>
          </div>

          <div v-if="routeDrafts[row.task_type]" class="route-controls">
            <NSelect
              v-model:value="routeDrafts[row.task_type].llm_config_id"
              :options="routeConfigOptions"
              :disabled="!canManageLlm"
              clearable
              size="small"
              placeholder="平滑回退全局默认配置"
            />
            <NInputNumber
              v-model:value="routeDrafts[row.task_type].max_tokens"
              :disabled="!canManageLlm"
              :min="256"
              :max="65536"
              clearable
              size="small"
              placeholder="max_tokens"
            />
            <NSelect
              :value="routeDrafts[row.task_type].reasoning_effort ?? ''"
              :options="reasoningEffortOptions"
              :disabled="!canManageLlm"
              size="small"
              @update:value="
                (val: string) => {
                  if (routeDrafts[row.task_type]) {
                    routeDrafts[row.task_type].reasoning_effort = (val || null) as ReasoningEffort | null;
                  }
                }
              "
            />
            <NInputNumber
              v-model:value="routeDrafts[row.task_type].temperature"
              :disabled="!canManageLlm"
              :min="0"
              :max="2"
              :step="0.1"
              clearable
              size="small"
              placeholder="temperature"
            />
            <NInputNumber
              v-model:value="routeDrafts[row.task_type].timeout_seconds"
              :disabled="!canManageLlm"
              :min="10"
              :max="600"
              clearable
              size="small"
              placeholder="超时(s)"
            />
          </div>
        </div>
      </NSpace>
    </NCard>

    <NModal
      v-model:show="modalVisible"
      preset="card"
      :title="isEditMode ? '编辑 LLM 配置' : '新建 LLM 配置'"
      style="width: 540px; max-width: 95vw"
    >
      <NForm label-placement="left" label-width="100">
        <NFormItem label="配置名称" required>
          <NInput v-model:value="form.name" placeholder="例如：DeepSeek 生产默认" />
        </NFormItem>
        <NFormItem label="Provider" required>
          <NInput v-model:value="form.provider" placeholder="deepseek / openai / qwen" />
        </NFormItem>
        <NFormItem label="Base URL" required>
          <NInput v-model:value="form.base_url" placeholder="https://api.deepseek.com/v1" />
        </NFormItem>
        <NFormItem label="Model" required>
          <NInput v-model:value="form.model" placeholder="deepseek-chat" />
        </NFormItem>
        <NFormItem label="API Key" :required="!isEditMode">
          <NInput
            v-model:value="form.api_key"
            type="password"
            show-password-on="click"
            :placeholder="isEditMode ? '留空则保留原密钥不覆盖' : '请输入 sk-...'"
          />
        </NFormItem>
        <NFormItem label="设为默认">
          <NSwitch v-model:value="form.is_default" />
        </NFormItem>
        <NCollapse>
          <NCollapseItem title="高级推理与超时调优（可选，留空沿用全局默认）" name="tuning">
            <NFormItem label="超时秒数">
              <NInputNumber
                v-model:value="form.timeout_seconds"
                :min="10"
                :max="600"
                clearable
                placeholder="默认 180s（10~600）"
                style="width: 100%"
              />
            </NFormItem>
            <NFormItem label="推理强度">
              <NSelect
                :value="form.reasoning_effort ?? ''"
                :options="reasoningEffortOptions"
                @update:value="(val: string) => (form.reasoning_effort = (val || null) as ReasoningEffort | null)"
              />
            </NFormItem>
            <NFormItem label="输出上限 (max_tokens)">
              <NInputNumber
                v-model:value="form.max_tokens"
                :min="256"
                :max="65536"
                clearable
                placeholder="默认由模型自行决定（256~65536）"
                style="width: 100%"
              />
            </NFormItem>
            <NFormItem label="采样温度 (temperature)">
              <NInputNumber
                v-model:value="form.temperature"
                :min="0"
                :max="2"
                :step="0.1"
                clearable
                placeholder="默认 0.2（0.0~2.0）"
                style="width: 100%"
              />
            </NFormItem>
          </NCollapseItem>
        </NCollapse>
      </NForm>

      <template #footer>
        <NSpace justify="end">
          <NButton @click="modalVisible = false">取消</NButton>
          <NButton type="primary" :loading="saving" @click="handleSave">保存</NButton>
        </NSpace>
      </template>
    </NModal>
  </div>
</template>

<style scoped>
.route-row {
  padding: 10px 12px;
  border-radius: var(--ap-radius-md);
  border: 1px solid var(--ap-border);
  background: var(--ap-bg-subtle);
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.route-controls {
  display: grid;
  grid-template-columns: minmax(210px, 2fr) 120px 175px 115px 110px;
  gap: 8px;
  align-items: center;
}

@media (max-width: 960px) {
  .route-controls {
    grid-template-columns: 1fr 1fr;
  }
}
</style>
