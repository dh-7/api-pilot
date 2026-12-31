<script lang="ts">
import { ref as vueRef, type Ref } from 'vue';
import type { EnvironmentRead as EnvironmentReadRecord } from '@/api/types';

export interface EnvironmentsLoadControllerDeps {
  getPid: () => number;
  listEnvironments: (pid: number) => Promise<EnvironmentReadRecord[]>;
  onError?: (error: unknown) => void;
}

export interface EnvironmentsLoadController {
  loading: Ref<boolean>;
  environments: Ref<EnvironmentReadRecord[]>;
  error: Ref<unknown>;
  loadEnvironments: () => Promise<void>;
  resetForProjectChange: () => void;
}

/**
 * 环境列表加载控制器：以递增序号 + 目标项目 ID 双重守卫隔离并发与跨项目切换，
 * 仅当前请求可写入列表、记录错误或关闭共享 loading；过期失败静默丢弃不触发提示。
 */
export function createEnvironmentsLoadController(
  deps: EnvironmentsLoadControllerDeps,
): EnvironmentsLoadController {
  const loading = vueRef(false);
  const environments = vueRef<EnvironmentReadRecord[]>([]);
  const error = vueRef<unknown>(null);
  let currentSeq = 0;
  let targetPid: number | null = null;

  function isCurrent(seq: number, pid: number): boolean {
    return seq === currentSeq && targetPid === pid && deps.getPid() === pid;
  }

  async function loadEnvironments(): Promise<void> {
    const pid = deps.getPid();
    if (!Number.isInteger(pid) || pid <= 0) return;
    const seq = ++currentSeq;
    targetPid = pid;
    loading.value = true;
    try {
      const list = await deps.listEnvironments(pid);
      if (!isCurrent(seq, pid)) return;
      environments.value = list;
      error.value = null;
    } catch (err) {
      if (!isCurrent(seq, pid)) return;
      error.value = err;
      deps.onError?.(err);
    } finally {
      if (isCurrent(seq, pid)) {
        loading.value = false;
      }
    }
  }

  function resetForProjectChange(): void {
    currentSeq += 1;
    targetPid = null;
    loading.value = false;
    environments.value = [];
    error.value = null;
  }

  return {
    loading,
    environments,
    error,
    loadEnvironments,
    resetForProjectChange,
  };
}
</script>

<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue';
import { useRoute } from 'vue-router';
import {
  NButton,
  NCheckbox,
  NDataTable,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NPopconfirm,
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
import { Download, Globe, Plus, RefreshCw, Upload } from 'lucide-vue-next';
import { extractApiErrorMessage } from '@/api/client';
import { useAsyncAction } from '@/composables/useAsyncAction';
import { useWindowWidth } from '@/composables/useWindowWidth';
import {
  createEnvironment,
  deleteEnvironment,
  exportEnvironmentsYaml,
  importEnvironmentsYaml,
  listEnvironments,
  updateEnvironment,
} from '@/api/environments';
import type {
  DataSourceConfig,
  EnvironmentAuthConfig,
  EnvironmentRead,
  HelperHookConfig,
  PreVarPresetConfig,
} from '@/api/types';
import AuthConfigEditor from '@/components/environments/AuthConfigEditor.vue';
import DataSourcesEditor from '@/components/environments/DataSourcesEditor.vue';
import HelperHooksEditor from '@/components/environments/HelperHooksEditor.vue';
import PreVarPresetsEditor from '@/components/environments/PreVarPresetsEditor.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import KeyValueEditor from '@/components/common/KeyValueEditor.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import { useProjectStore } from '@/stores/project';
import { downloadTextFile, formatDateTime } from '@/utils/format';
import type { AvailableVariableItem } from '@/utils/templateCatalog';

const AUTH_PROFILE_KEY_RE = /^[a-zA-Z][a-zA-Z0-9_-]{0,31}$/;
const RESERVED_AUTH_PROFILES = new Set(['default', 'none']);

const route = useRoute();
const message = useMessage();
const { runAction } = useAsyncAction(message);
const projectStore = useProjectStore();
const windowWidth = useWindowWidth();
const isActionsFixed = computed(() => windowWidth.value >= 768);

const pid = computed(() => Number(route.params.pid));
const {
  loading,
  environments,
  loadEnvironments,
  resetForProjectChange: resetEnvironmentsLoadController,
} = createEnvironmentsLoadController({
  getPid: () => pid.value,
  listEnvironments,
  onError: (error) => message.error(extractApiErrorMessage(error)),
});

const modalVisible = ref(false);
const modalTab = ref('basic');
const saving = ref(false);
const editingEnvId = ref<number | null>(null);
const maskSecrets = ref(true);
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
  pre_var_presets: {} as Record<string, PreVarPresetConfig>,
  helper_hooks: {} as Record<string, HelperHookConfig>,
});

const authProfileKeys = computed(() => Object.keys(form.auth_profiles).sort());
const helperHookOptions = computed<SelectOption[]>(() =>
  Object.keys(form.helper_hooks || {})
    .sort()
    .map((k) => ({ label: `${k} (${form.helper_hooks[k]?.method || 'POST'})`, value: k })),
);
const envAvailableVariables = computed<AvailableVariableItem[]>(() => {
  const items: AvailableVariableItem[] = [];
  for (const k of Object.keys(form.global_vars || {})) {
    items.push({ name: k, snippet: `{{${k}}}`, origin: 'global', sourceLabel: '全局变量' });
  }
  for (const sk of Object.keys(form.secret_vars || {})) {
    items.push({ name: sk, snippet: `{{${sk}}}`, origin: 'secret', sourceLabel: '加密密钥' });
  }
  return items;
});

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

function resetEnvironmentForm(): void {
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
  form.pre_var_presets = {};
  form.helper_hooks = {};
  newProfileName.value = '';
  selectedProfileName.value = null;
  modalTab.value = 'basic';
}

function openCreateModal(): void {
  resetEnvironmentForm();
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
  form.pre_var_presets = row.pre_var_presets
    ? (JSON.parse(JSON.stringify(row.pre_var_presets)) as Record<string, PreVarPresetConfig>)
    : {};
  const mappedHooks: Record<string, HelperHookConfig> = {};
  for (const [hk, hcfg] of Object.entries(row.helper_hooks || {})) {
    mappedHooks[hk] = {
      url: hcfg.url,
      method: hcfg.method ?? 'POST',
      headers: { ...(hcfg.headers || {}) },
      secret_headers: { ...(hcfg.secret_headers_masked || {}) },
      timeout_seconds: hcfg.timeout_seconds ?? 5,
      max_response_bytes: hcfg.max_response_bytes ?? 262144,
      verify_tls: hcfg.verify_tls ?? null,
      description: hcfg.description ?? '',
    };
  }
  form.helper_hooks = mappedHooks;
  newProfileName.value = '';
  const keys = Object.keys(form.auth_profiles).sort();
  selectedProfileName.value = keys[0] ?? null;
  modalTab.value = 'basic';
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
  for (const [hName, hCfg] of Object.entries(form.helper_hooks || {})) {
    if (!hCfg.url || !hCfg.url.trim()) {
      message.warning(`外部 Helper [${hName}] 缺少目标 URL`);
      return;
    }
  }
  for (const [pName, pCfg] of Object.entries(form.pre_var_presets || {})) {
    if (!pCfg.steps || pCfg.steps.length === 0) {
      message.warning(`预处理预设 [${pName}] 至少需要 1 个步骤`);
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
  const serializedPresets: Record<string, PreVarPresetConfig> = JSON.parse(
    JSON.stringify(form.pre_var_presets),
  ) as Record<string, PreVarPresetConfig>;
  const serializedHooks: Record<string, HelperHookConfig> = JSON.parse(
    JSON.stringify(form.helper_hooks),
  ) as Record<string, HelperHookConfig>;

  const stringHeaders = Object.fromEntries(
    Object.entries(form.default_headers).map(([k, v]) => [k, String(v ?? '')]),
  );
  const stringServices = Object.fromEntries(
    Object.entries(form.service_urls).map(([k, v]) => [k, String(v ?? '')]),
  );

  const payload = {
    name: form.name.trim(),
    base_url: form.base_url.trim(),
    global_vars: form.global_vars,
    secret_vars: Object.fromEntries(
      Object.entries(form.secret_vars).map(([k, v]) => [k, String(v ?? '')]),
    ),
    default_headers: stringHeaders,
    verify_tls: form.verify_tls,
    service_urls: stringServices,
    auth_config: parsedAuthConfig,
    auth_profiles: serializedProfiles,
    data_sources: serializedDataSources,
    pre_var_presets: serializedPresets,
    helper_hooks: serializedHooks,
  };
  await runAction(
    async () => {
      if (isEditMode.value && editingEnvId.value !== null) {
        await updateEnvironment(pid.value, editingEnvId.value, payload);
        message.success('环境已更新');
      } else {
        await createEnvironment(pid.value, payload);
        message.success('环境已创建');
      }
      modalVisible.value = false;
      await Promise.all([loadEnvironments(), projectStore.loadProjectEnvironments(pid.value)]);
    },
    { loadingRef: saving },
  );
}

async function handleDelete(row: EnvironmentRead): Promise<void> {
  await runAction(async () => {
    await deleteEnvironment(pid.value, row.id);
    await Promise.all([loadEnvironments(), projectStore.loadProjectEnvironments(pid.value)]);
  }, { successMessage: `已删除环境「${row.name}」` });
}

async function handleExportYaml(): Promise<void> {
  await runAction(async () => {
    downloadTextFile(
      `project_${pid.value}_environments.yaml`,
      await exportEnvironmentsYaml(pid.value, maskSecrets.value),
    );
  }, { successMessage: '已导出 environments.yaml' });
}

async function handleImportYaml(options: UploadCustomRequestOptions): Promise<void> {
  const file = options.file.file;
  if (!file) {
    options.onError();
    return;
  }
  const ok = await runAction(async () => {
    const res = await importEnvironmentsYaml(pid.value, file);
    message.success(`环境 YAML 导入完成：新增 ${res.created}、更新 ${res.updated}`);
    await Promise.all([loadEnvironments(), projectStore.loadProjectEnvironments(pid.value)]);
    options.onFinish();
    return true;
  });
  if (!ok) options.onError();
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
    title: '预处理 / Helper',
    key: 'pre_vars_helpers',
    width: 150,
    render: (row) => {
      const presetCount = Object.keys(row.pre_var_presets || {}).length;
      const hookCount = Object.keys(row.helper_hooks || {}).length;
      if (presetCount === 0 && hookCount === 0) {
        return h('span', { style: { opacity: '0.5' } }, '无');
      }
      return h(NSpace, { size: 4, wrap: true }, () => [
        presetCount > 0
          ? h(NTag, { size: 'tiny', type: 'primary', bordered: false }, () => `预设 ${presetCount}`)
          : null,
        hookCount > 0
          ? h(NTag, { size: 'tiny', type: 'info', bordered: false }, () => `Helper ${hookCount}`)
          : null,
      ]);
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
    fixed: isActionsFixed.value ? 'right' : undefined,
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
  resetEnvironmentsLoadController();
  modalVisible.value = false;
  editingEnvId.value = null;
  resetEnvironmentForm();
  void loadEnvironments();
});

onMounted(() => {
  void loadEnvironments();
});
</script>

<template>
  <div class="ap-page">
    <PageHeader
      title="测试环境配置"
      subtitle="配置目标服务 Base URL、加密密钥变量、多角色自动登录鉴权与只读数据源。"
    >
      <template #title-extra>
        <NTag size="small" :bordered="false" class="mono-text">
          {{ environments.length }} 个环境
        </NTag>
      </template>
      <template #actions>
        <NCheckbox v-model:checked="maskSecrets">导出脱敏</NCheckbox>
        <NButton size="small" secondary @click="handleExportYaml">
          <template #icon><Download :size="14" /></template>
          导出 YAML
        </NButton>
        <NUpload accept=".yaml,.yml" :show-file-list="false" :custom-request="handleImportYaml">
          <NButton size="small" secondary>
            <template #icon><Upload :size="14" /></template>
            导入 YAML
          </NButton>
        </NUpload>
        <NButton
          size="small"
          quaternary
          :loading="loading"
          aria-label="刷新环境列表"
          title="刷新"
          @click="loadEnvironments"
        >
          <template #icon><RefreshCw :size="14" /></template>
        </NButton>
        <NButton size="small" type="primary" @click="openCreateModal">
          <template #icon><Plus :size="14" /></template>
          新建环境
        </NButton>
      </template>
    </PageHeader>

    <div class="ap-surface">
      <EmptyState
        v-if="!loading && environments.length === 0"
        :icon="Globe"
        title="尚未配置测试环境"
        description="添加测试环境（如本地靶场、测试服、预发环境）后，即可开展快速调试与测试集回归。"
      >
        <template #actions>
          <NButton size="small" type="primary" @click="openCreateModal">
            <template #icon><Plus :size="14" /></template>
            新建首个环境
          </NButton>
        </template>
      </EmptyState>

      <NDataTable
        v-else
        :columns="columns"
        :data="environments"
        :loading="loading"
        :row-key="(row: EnvironmentRead) => row.id"
        :scroll-x="860"
        size="small"
      />
    </div>

    <NModal
      v-model:show="modalVisible"
      preset="card"
      :title="isEditMode ? '编辑环境' : '新建环境'"
      style="width: 820px; max-width: 96vw"
    >
      <NTabs v-model:value="modalTab" type="line" size="small">
        <NTabPane name="basic" tab="基础与变量">
          <NForm label-placement="top" size="small">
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
          </NForm>
        </NTabPane>

        <NTabPane name="auth" tab="自动鉴权">
          <NForm label-placement="top" size="small">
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
          </NForm>
        </NTabPane>

        <NTabPane
          name="pre-vars-hooks"
          :tab="`预处理与 Helper (${Object.keys(form.pre_var_presets).length + Object.keys(form.helper_hooks).length})`"
        >
          <NForm label-placement="top" size="small">
            <NFormItem label="受控外部 HTTP Helper 端点 (helper_hooks)">
              <HelperHooksEditor
                v-model="form.helper_hooks"
                :project-id="pid"
                :env-id="editingEnvId"
                :verify-tls="form.verify_tls"
                :global-vars="form.global_vars"
                :secret-vars="stringSecretVars"
                :available-variables="envAvailableVariables"
              />
            </NFormItem>
            <NFormItem label="环境级可复用签名 / 预处理预设 (pre_var_presets)">
              <PreVarPresetsEditor
                v-model="form.pre_var_presets"
                :available-variables="envAvailableVariables"
                :helper-options="helperHookOptions"
              />
            </NFormItem>
          </NForm>
        </NTabPane>

        <NTabPane name="data-sources" :tab="`只读数据源 (${Object.keys(form.data_sources).length})`">
          <NForm label-placement="top" size="small">
            <NFormItem label="只读数据源 (data_sources，供用例 data_checks 引用)">
              <DataSourcesEditor v-model="form.data_sources" />
            </NFormItem>
          </NForm>
        </NTabPane>
      </NTabs>

      <template #footer>
        <NSpace justify="end">
          <NButton @click="modalVisible = false">取消</NButton>
          <NButton type="primary" :loading="saving" @click="handleSave">保存</NButton>
        </NSpace>
      </template>
    </NModal>
  </div>
</template>
