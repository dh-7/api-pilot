<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue';
import { useRoute } from 'vue-router';
import {
  NButton,
  NCard,
  NCheckbox,
  NDataTable,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NPopconfirm,
  NSpace,
  NTag,
  NUpload,
  useMessage,
  type DataTableColumns,
  type UploadCustomRequestOptions,
} from 'naive-ui';
import { Download, Plus, RefreshCw, Upload } from 'lucide-vue-next';
import { extractApiErrorMessage } from '@/api/client';
import {
  createEnvironment,
  deleteEnvironment,
  exportEnvironmentsYaml,
  importEnvironmentsYaml,
  listEnvironments,
  updateEnvironment,
} from '@/api/environments';
import type { EnvironmentRead } from '@/api/types';
import KeyValueEditor from '@/components/common/KeyValueEditor.vue';
import { downloadTextFile, formatDateTime } from '@/utils/format';

const route = useRoute();
const message = useMessage();

const pid = computed(() => Number(route.params.pid));
const loading = ref(false);
const environments = ref<EnvironmentRead[]>([]);

const modalVisible = ref(false);
const saving = ref(false);
const editingEnvId = ref<number | null>(null);
const maskSecrets = ref(false);

const form = reactive({
  name: '',
  base_url: 'http://127.0.0.1:8001',
  global_vars: {} as Record<string, unknown>,
  secret_vars: {} as Record<string, unknown>,
});

const isEditMode = computed(() => editingEnvId.value !== null);

async function loadEnvironments(): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) {
    return;
  }
  loading.value = true;
  try {
    environments.value = await listEnvironments(pid.value);
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    loading.value = false;
  }
}

function openCreateModal(): void {
  editingEnvId.value = null;
  form.name = '';
  form.base_url = 'http://127.0.0.1:8001';
  form.global_vars = {};
  form.secret_vars = {};
  modalVisible.value = true;
}

function openEditModal(row: EnvironmentRead): void {
  editingEnvId.value = row.id;
  form.name = row.name;
  form.base_url = row.base_url;
  form.global_vars = { ...(row.global_vars || {}) };
  form.secret_vars = { ...(row.secret_vars_masked || {}) };
  modalVisible.value = true;
}

async function handleSave(): Promise<void> {
  if (!form.name.trim() || !form.base_url.trim()) {
    message.warning('请填写环境名称和 Base URL');
    return;
  }

  saving.value = true;
  try {
    if (isEditMode.value && editingEnvId.value !== null) {
      await updateEnvironment(pid.value, editingEnvId.value, {
        name: form.name.trim(),
        base_url: form.base_url.trim(),
        global_vars: form.global_vars,
        secret_vars: Object.fromEntries(Object.entries(form.secret_vars).map(([k, v]) => [k, String(v ?? '')])),
      });
      message.success('环境已更新');
    } else {
      await createEnvironment(pid.value, {
        name: form.name.trim(),
        base_url: form.base_url.trim(),
        global_vars: form.global_vars,
        secret_vars: Object.fromEntries(Object.entries(form.secret_vars).map(([k, v]) => [k, String(v ?? '')])),
      });
      message.success('环境已创建');
    }
    modalVisible.value = false;
    await loadEnvironments();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    saving.value = false;
  }
}

async function handleDelete(row: EnvironmentRead): Promise<void> {
  try {
    await deleteEnvironment(pid.value, row.id);
    message.success(`已删除环境「${row.name}」`);
    await loadEnvironments();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  }
}

async function handleExportYaml(): Promise<void> {
  try {
    const yamlText = await exportEnvironmentsYaml(pid.value, maskSecrets.value);
    downloadTextFile(`project_${pid.value}_environments.yaml`, yamlText);
    message.success('已导出 environments.yaml');
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  }
}

async function handleImportYaml(options: UploadCustomRequestOptions): Promise<void> {
  const file = options.file.file;
  if (!file) {
    options.onError();
    return;
  }
  try {
    const res = await importEnvironmentsYaml(pid.value, file);
    message.success(`环境 YAML 导入完成：新增 ${res.created}、更新 ${res.updated}`);
    await loadEnvironments();
    options.onFinish();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
    options.onError();
  }
}

const columns = computed<DataTableColumns<EnvironmentRead>>(() => [
  { title: 'ID', key: 'id', width: 64 },
  {
    title: '环境名称',
    key: 'name',
    width: 160,
    render: (row) => h('span', { style: { fontWeight: '600' } }, row.name),
  },
  {
    title: 'Base URL',
    key: 'base_url',
    ellipsis: { tooltip: true },
    render: (row) => h('span', { class: 'mono-text' }, row.base_url),
  },
  {
    title: '全局变量',
    key: 'global_vars',
    render: (row) => {
      const keys = Object.keys(row.global_vars || {});
      if (keys.length === 0) {
        return h('span', { style: { opacity: '0.5' } }, '无');
      }
      return h(
        NSpace,
        { size: 4, wrap: true },
        () => keys.slice(0, 4).map((k) => h(NTag, { size: 'tiny', class: 'mono-text' }, () => k)),
      );
    },
  },
  {
    title: '加密密钥变量',
    key: 'secret_keys',
    render: (row) => {
      const keys = row.secret_keys || [];
      if (keys.length === 0) {
        return h('span', { style: { opacity: '0.5' } }, '无');
      }
      return h(
        NSpace,
        { size: 4, wrap: true },
        () => keys.slice(0, 4).map((k) => h(NTag, { size: 'tiny', type: 'warning', class: 'mono-text' }, () => k)),
      );
    },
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
    width: 140,
    fixed: 'right',
    render: (row) =>
      h(NSpace, { size: 6 }, () => [
        h(NButton, { size: 'tiny', onClick: () => openEditModal(row) }, () => '编辑'),
        h(
          NPopconfirm,
          { onPositiveClick: () => handleDelete(row) },
          {
            trigger: () => h(NButton, { size: 'tiny', type: 'error', quaternary: true }, () => '删除'),
            default: () => `确定删除环境「${row.name}」吗？`,
          },
        ),
      ]),
  },
]);

watch(pid, () => {
  void loadEnvironments();
});

onMounted(() => {
  void loadEnvironments();
});
</script>

<template>
  <NCard title="测试环境配置">
    <template #header-extra>
      <NSpace align="center" :size="8">
        <NCheckbox v-model:checked="maskSecrets">导出脱敏</NCheckbox>
        <NButton size="small" @click="handleExportYaml">
          <template #icon><Download :size="14" /></template>
          导出 YAML
        </NButton>
        <NUpload accept=".yaml,.yml" :show-file-list="false" :custom-request="handleImportYaml">
          <NButton size="small">
            <template #icon><Upload :size="14" /></template>
            导入 YAML
          </NButton>
        </NUpload>
        <NButton size="small" :loading="loading" @click="loadEnvironments">
          <template #icon><RefreshCw :size="14" /></template>
          刷新
        </NButton>
        <NButton size="small" type="primary" @click="openCreateModal">
          <template #icon><Plus :size="14" /></template>
          新建环境
        </NButton>
      </NSpace>
    </template>

    <NDataTable
      :columns="columns"
      :data="environments"
      :loading="loading"
      :row-key="(row: EnvironmentRead) => row.id"
      :scroll-x="860"
    />

    <NModal
      v-model:show="modalVisible"
      preset="card"
      :title="isEditMode ? '编辑环境' : '新建环境'"
      style="width: 640px; max-width: 95vw"
    >
      <NForm label-placement="top">
        <NFormItem label="环境名称" required>
          <NInput v-model:value="form.name" placeholder="例如：local-target-app" />
        </NFormItem>
        <NFormItem label="Base URL" required>
          <NInput v-model:value="form.base_url" placeholder="http://127.0.0.1:8001" class="mono-text" />
        </NFormItem>
        <NFormItem label="全局变量 (global_vars)">
          <KeyValueEditor v-model="form.global_vars" highlight-sensitive />
        </NFormItem>
        <NFormItem label="静态加密密钥变量 (secret_vars，落库密文且不写入 YAML)">
          <KeyValueEditor v-model="form.secret_vars" highlight-sensitive />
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
