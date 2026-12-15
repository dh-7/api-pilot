<script setup lang="ts">
import { computed, h, onMounted, reactive, ref } from 'vue';
import {
  NButton,
  NCard,
  NDataTable,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NPopconfirm,
  NSpace,
  NSwitch,
  NTag,
  useMessage,
  type DataTableColumns,
} from 'naive-ui';
import { Plus, RefreshCw } from 'lucide-vue-next';
import {
  createLlmConfig,
  deleteLlmConfig,
  listLlmConfigs,
  testLlmConfig,
  updateLlmConfig,
} from '@/api/llmConfigs';
import { extractApiErrorMessage } from '@/api/client';
import type { LLMConfigRead } from '@/api/types';
import { useAppStore } from '@/stores/app';
import { formatDateTime } from '@/utils/format';

const message = useMessage();
const appStore = useAppStore();

const configs = ref<LLMConfigRead[]>([]);
const loading = ref(false);
const testingId = ref<number | null>(null);
const modalVisible = ref(false);
const saving = ref(false);
const editingId = ref<number | null>(null);

const form = reactive({
  name: '',
  provider: 'deepseek',
  base_url: 'https://api.deepseek.com/v1',
  api_key: '',
  model: 'deepseek-chat',
  is_default: false,
});

const isEditMode = computed(() => editingId.value !== null);

async function loadConfigs(): Promise<void> {
  loading.value = true;
  try {
    configs.value = await listLlmConfigs();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    loading.value = false;
  }
}

function openCreateModal(): void {
  editingId.value = null;
  form.name = '';
  form.provider = 'deepseek';
  form.base_url = 'https://api.deepseek.com/v1';
  form.api_key = '';
  form.model = 'deepseek-chat';
  form.is_default = configs.value.length === 0;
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

  saving.value = true;
  try {
    if (isEditMode.value && editingId.value !== null) {
      await updateLlmConfig(editingId.value, {
        name: form.name.trim(),
        provider: form.provider.trim(),
        base_url: form.base_url.trim(),
        api_key: form.api_key.trim() ? form.api_key.trim() : undefined,
        model: form.model.trim(),
        is_default: form.is_default,
      });
      message.success('LLM 配置已更新');
    } else {
      await createLlmConfig({
        name: form.name.trim(),
        provider: form.provider.trim(),
        base_url: form.base_url.trim(),
        api_key: form.api_key.trim(),
        model: form.model.trim(),
        is_default: form.is_default,
      });
      message.success('LLM 配置已创建');
    }
    modalVisible.value = false;
    await loadConfigs();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    saving.value = false;
  }
}

async function handleSetDefault(row: LLMConfigRead): Promise<void> {
  try {
    await updateLlmConfig(row.id, { is_default: true });
    message.success(`已将「${row.name}」设为默认 LLM`);
    await loadConfigs();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  }
}

async function handleTest(row: LLMConfigRead): Promise<void> {
  testingId.value = row.id;
  try {
    const res = await testLlmConfig(row.id);
    message.success(`[${res.mode}] ${res.model}: ${res.message}`);
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    testingId.value = null;
  }
}

async function handleDelete(row: LLMConfigRead): Promise<void> {
  try {
    await deleteLlmConfig(row.id);
    message.success(`已删除配置「${row.name}」`);
    await loadConfigs();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  }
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
    title: '创建时间',
    key: 'created_at',
    width: 170,
    render: (row) => formatDateTime(row.created_at),
  },
  {
    title: '操作',
    key: 'actions',
    width: 280,
    fixed: 'right',
    render: (row) =>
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
            trigger: () => h(NButton, { size: 'tiny', type: 'error', quaternary: true }, () => '删除'),
            default: () => `确定删除 LLM 配置「${row.name}」吗？`,
          },
        ),
      ]),
  },
]);

onMounted(() => {
  void loadConfigs();
});
</script>

<template>
  <NCard title="全局 LLM 配置中心" :header-style="{ flexWrap: 'wrap', gap: '8px' }">
    <template #header-extra>
      <NSpace align="center" :size="8" wrap>
        <NTag v-if="appStore.health" size="small" type="info" :bordered="false">
          当前运行时模式: {{ appStore.health.llm_mode }}
        </NTag>
        <NButton size="small" :loading="loading" @click="loadConfigs">
          <template #icon>
            <RefreshCw :size="14" />
          </template>
          刷新
        </NButton>
        <NButton size="small" type="primary" @click="openCreateModal">
          <template #icon>
            <Plus :size="14" />
          </template>
          新建 LLM 配置
        </NButton>
      </NSpace>
    </template>

    <NDataTable
      :columns="columns"
      :data="configs"
      :loading="loading"
      :row-key="(row: LLMConfigRead) => row.id"
      :scroll-x="1050"
    />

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
      </NForm>

      <template #footer>
        <NSpace justify="end">
          <NButton @click="modalVisible = false">取消</NButton>
          <NButton type="primary" :loading="saving" @click="handleSave">保存</NButton>
        </NSpace>
      </template>
    </NModal>
  </NCard>
</template>
