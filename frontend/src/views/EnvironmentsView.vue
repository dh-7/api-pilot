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
  NSwitch,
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
import type { DataSourceConfig, EnvironmentAuthConfig, EnvironmentRead } from '@/api/types';
import AuthConfigEditor from '@/components/environments/AuthConfigEditor.vue';
import DataSourcesEditor from '@/components/environments/DataSourcesEditor.vue';
import KeyValueEditor from '@/components/common/KeyValueEditor.vue';
import { useProjectStore } from '@/stores/project';
import { downloadTextFile, formatDateTime } from '@/utils/format';

const AUTH_PROFILE_KEY_RE = /^[a-zA-Z][a-zA-Z0-9_-]{0,31}$/;
const RESERVED_AUTH_PROFILES = new Set(['default', 'none']);

const route = useRoute();
const message = useMessage();
const projectStore = useProjectStore();

const pid = computed(() => Number(route.params.pid));
const loading = ref(false);
const environments = ref<EnvironmentRead[]>([]);

const modalVisible = ref(false);
const saving = ref(false);
const editingEnvId = ref<number | null>(null);
const maskSecrets = ref(false);
const authEditorRef = ref<InstanceType<typeof AuthConfigEditor> | null>(null);
const profileEditorRef = ref<InstanceType<typeof AuthConfigEditor> | null>(null);
const newProfileName = ref('');
const selectedProfileName = ref<string | null>(null);

const form = reactive({
  name: '',
  base_url: 'http://127.0.0.1:8001',
  global_vars: {} as Record<string, unknown>,
  secret_vars: {} as Record<string, unknown>,
  default_headers: {} as Record<string, unknown>,
  verify_tls: true,
  service_urls: {} as Record<string, unknown>,
  auth_config: null as EnvironmentAuthConfig | null,
  auth_profiles: {} as Record<string, EnvironmentAuthConfig>,
  data_sources: {} as Record<string, DataSourceConfig>,
});

const authProfileKeys = computed(() => Object.keys(form.auth_profiles).sort());

const stringSecretVars = computed<Record<string, string>>(() =>
  Object.fromEntries(
    Object.entries(form.secret_vars || {}).map(([k, v]) => [k, String(v ?? '')]),
  ),
);

const stringServiceUrls = computed<Record<string, string>>(() =>
  Object.fromEntries(
    Object.entries(form.service_urls || {}).map(([k, v]) => [k, String(v ?? '')]),
  ),
);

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
  form.default_headers = {};
  form.verify_tls = true;
  form.service_urls = {};
  form.auth_config = null;
  form.auth_profiles = {};
  form.data_sources = {};
  newProfileName.value = '';
  selectedProfileName.value = null;
  modalVisible.value = true;
}

function openEditModal(row: EnvironmentRead): void {
  editingEnvId.value = row.id;
  form.name = row.name;
  form.base_url = row.base_url;
  form.global_vars = { ...(row.global_vars || {}) };
  form.secret_vars = { ...(row.secret_vars_masked || {}) };
  form.default_headers = { ...(row.default_headers || {}) };
  form.verify_tls = row.verify_tls ?? true;
  form.service_urls = { ...(row.service_urls || {}) };
  form.auth_config = row.auth_config
    ? (JSON.parse(JSON.stringify(row.auth_config)) as EnvironmentAuthConfig)
    : null;
  form.auth_profiles = row.auth_profiles
    ? (JSON.parse(JSON.stringify(row.auth_profiles)) as Record<string, EnvironmentAuthConfig>)
    : {};
  form.data_sources = row.data_sources
    ? (JSON.parse(JSON.stringify(row.data_sources)) as Record<string, DataSourceConfig>)
    : {};
  newProfileName.value = '';
  const keys = Object.keys(form.auth_profiles).sort();
  selectedProfileName.value = keys[0] ?? null;
  modalVisible.value = true;
}

function addAuthProfile(): void {
  const key = newProfileName.value.trim();
  if (!key) {
    message.warning('请输入角色槽位名称（如 admin / buyer / tenant_b）');
    return;
  }
  if (!AUTH_PROFILE_KEY_RE.test(key) || RESERVED_AUTH_PROFILES.has(key.toLowerCase())) {
    message.error('角色槽位名须匹配 ^[a-zA-Z][a-zA-Z0-9_-]{0,31}$，且不能为 default 或 none');
    return;
  }
  if (key in form.auth_profiles) {
    selectedProfileName.value = key;
    newProfileName.value = '';
    return;
  }
  if (Object.keys(form.auth_profiles).length >= 20) {
    message.warning('单个环境最多支持 20 个多角色鉴权槽位');
    return;
  }
  form.auth_profiles[key] = {
    type: 'http_login',
    method: 'POST',
    path_or_url: '/api/login',
    headers: {},
    json_body: { username: key, password: `{{${key}_password}}` },
    form_body: null,
    extract_source: 'json',
    extract_expr: '$.data.access_token',
    export_var: `${key}_token`,
    inject_header: 'Authorization',
    token_prefix: 'Bearer',
    refresh_on_401: true,
  };
  selectedProfileName.value = key;
  newProfileName.value = '';
}

function removeAuthProfile(key: string): void {
  delete form.auth_profiles[key];
  if (selectedProfileName.value === key) {
    const rest = Object.keys(form.auth_profiles).sort();
    selectedProfileName.value = rest[0] ?? null;
  }
}

function updateActiveProfileConfig(val: EnvironmentAuthConfig | null): void {
  const key = selectedProfileName.value;
  if (!key || !val) return;
  form.auth_profiles[key] = val;
}

async function handleSave(): Promise<void> {
  if (!form.name.trim() || !form.base_url.trim()) {
    message.warning('请填写环境名称和 Base URL');
    return;
  }

  const authError = authEditorRef.value?.validate();
  if (authError) {
    message.error(authError);
    return;
  }
  const profileError = profileEditorRef.value?.validate();
  if (profileError) {
    message.error(`多角色槽位 [${selectedProfileName.value}]: ${profileError}`);
    return;
  }
  for (const [dsName, dsCfg] of Object.entries(form.data_sources || {})) {
    if (!dsCfg.dsn || !dsCfg.dsn.trim()) {
      message.warning(`数据源 [${dsName}] 缺少只读连接串 (DSN)`);
      return;
    }
  }

  const parsedAuthConfig: EnvironmentAuthConfig | null = form.auth_config;
  const serializedProfiles: Record<string, EnvironmentAuthConfig> = JSON.parse(
    JSON.stringify(form.auth_profiles),
  ) as Record<string, EnvironmentAuthConfig>;
  const serializedDataSources: Record<string, DataSourceConfig> = JSON.parse(
    JSON.stringify(form.data_sources),
  ) as Record<string, DataSourceConfig>;

  const stringHeaders = Object.fromEntries(
    Object.entries(form.default_headers).map(([k, v]) => [k, String(v ?? '')]),
  );
  const stringServices = Object.fromEntries(
    Object.entries(form.service_urls).map(([k, v]) => [k, String(v ?? '')]),
  );

  saving.value = true;
  try {
    if (isEditMode.value && editingEnvId.value !== null) {
      await updateEnvironment(pid.value, editingEnvId.value, {
        name: form.name.trim(),
        base_url: form.base_url.trim(),
        global_vars: form.global_vars,
        secret_vars: Object.fromEntries(Object.entries(form.secret_vars).map(([k, v]) => [k, String(v ?? '')])),
        default_headers: stringHeaders,
        verify_tls: form.verify_tls,
        service_urls: stringServices,
        auth_config: parsedAuthConfig,
        auth_profiles: serializedProfiles,
        data_sources: serializedDataSources,
      });
      message.success('环境已更新');
    } else {
      await createEnvironment(pid.value, {
        name: form.name.trim(),
        base_url: form.base_url.trim(),
        global_vars: form.global_vars,
        secret_vars: Object.fromEntries(Object.entries(form.secret_vars).map(([k, v]) => [k, String(v ?? '')])),
        default_headers: stringHeaders,
        verify_tls: form.verify_tls,
        service_urls: stringServices,
        auth_config: parsedAuthConfig,
        auth_profiles: serializedProfiles,
        data_sources: serializedDataSources,
      });
      message.success('环境已创建');
    }
    modalVisible.value = false;
    await Promise.all([loadEnvironments(), projectStore.loadProjectEnvironments(pid.value)]);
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
    await Promise.all([loadEnvironments(), projectStore.loadProjectEnvironments(pid.value)]);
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
    await Promise.all([loadEnvironments(), projectStore.loadProjectEnvironments(pid.value)]);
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
      style="width: 720px; max-width: 96vw"
    >
      <NForm label-placement="top">
        <NFormItem label="环境名称" required>
          <NInput v-model:value="form.name" placeholder="例如：local-target-app" />
        </NFormItem>
        <NFormItem label="Base URL" required>
          <NInput v-model:value="form.base_url" placeholder="http://127.0.0.1:8001" class="mono-text" />
        </NFormItem>
        <NFormItem label="全局变量 (global_vars)">
          <KeyValueEditor
            v-model="form.global_vars"
            highlight-sensitive
            sensitive-tooltip="该变量名包含敏感关键词，建议改存到下方的「静态加密密钥变量 (secret_vars)」以落库加密。"
          />
        </NFormItem>
        <NFormItem label="默认公共请求头 (default_headers)">
          <KeyValueEditor
            v-model="form.default_headers"
            raw-string
            highlight-sensitive
            sensitive-tooltip="该请求头包含敏感关键词，导出 YAML 开启脱敏时将被替换为掩码，运行快照也会自动脱敏。"
          />
        </NFormItem>
        <NFormItem label="微服务别名路由映射 (service_urls，供 @alias/path 使用)">
          <KeyValueEditor v-model="form.service_urls" raw-string />
        </NFormItem>
        <NFormItem label="TLS 证书校验 (verify_tls，测试自签证书时可关闭)">
          <NSwitch v-model:value="form.verify_tls" />
        </NFormItem>
        <NFormItem label="静态加密密钥变量 (secret_vars，落库密文且不写入 YAML)">
          <KeyValueEditor
            v-model="form.secret_vars"
            raw-string
            highlight-sensitive
            sensitive-tooltip="该值将以加密密文落库保存且不会写入导出的 YAML 文件，供 {{key}} 引用。"
          />
        </NFormItem>
        <NFormItem label="自动登录 / OAuth2 鉴权向导 (auth_config)">
          <AuthConfigEditor
            ref="authEditorRef"
            v-model="form.auth_config"
            :project-id="pid"
            :env-id="editingEnvId"
            :base-url="form.base_url"
            :verify-tls="form.verify_tls"
            :service-urls="stringServiceUrls"
            :global-vars="form.global_vars"
            :secret-vars="stringSecretVars"
          />
        </NFormItem>
        <NFormItem label="多角色身份槽位 (auth_profiles，供用例 auth_profile 指定)">
          <NSpace vertical style="width: 100%" :size="8">
            <NSpace :size="6" align="center" wrap>
              <NInput
                v-model:value="newProfileName"
                size="small"
                placeholder="新增角色名，如 admin / buyer"
                class="mono-text"
                style="width: 220px"
                @keyup.enter="addAuthProfile"
              />
              <NButton size="small" secondary @click="addAuthProfile">添加角色槽位</NButton>
              <NTag
                v-for="pk in authProfileKeys"
                :key="pk"
                size="small"
                class="mono-text"
                :type="selectedProfileName === pk ? 'primary' : 'default'"
                closable
                style="cursor: pointer"
                @click="selectedProfileName = pk"
                @close.stop="removeAuthProfile(pk)"
              >
                {{ pk }}
              </NTag>
            </NSpace>
            <AuthConfigEditor
              v-if="selectedProfileName && form.auth_profiles[selectedProfileName]"
              ref="profileEditorRef"
              :model-value="form.auth_profiles[selectedProfileName]"
              :project-id="pid"
              :env-id="editingEnvId"
              :profile-name="selectedProfileName"
              :base-url="form.base_url"
              :verify-tls="form.verify_tls"
              :service-urls="stringServiceUrls"
              :global-vars="form.global_vars"
              :secret-vars="stringSecretVars"
              @update:model-value="updateActiveProfileConfig"
            />
          </NSpace>
        </NFormItem>
        <NFormItem label="只读数据源 (data_sources，供用例 data_checks 引用)">
          <DataSourcesEditor v-model="form.data_sources" />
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
