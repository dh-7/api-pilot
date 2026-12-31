<script lang="ts">
import type { EnvironmentAuthConfig as EnvironmentAuthConfigRecord } from '@/api/types';

export type AuthEditorMode = 'none' | 'oauth2_client_credentials' | 'http_login' | 'json';

export const AUTH_JSON_PARSE_ERROR = 'auth_config JSON 语法格式有误，请修正后再测试或保存';
export const AUTH_JSON_OBJECT_ERROR = 'auth_config JSON 必须是对象，不能是数组或基础值';

export interface AuthModeSwitchDecision {
  allowed: boolean;
  mode: AuthEditorMode;
  parsed: EnvironmentAuthConfigRecord | null;
  hydrate: boolean;
  emit: boolean;
  rawJsonError: string;
  notice: string;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * 结构化/JSON 模式切换决策：
 * - JSON 源码非空时，语法错误或非对象直接阻止切换并保持 json 模式；
 * - 跨类型（parsed.type !== nextMode）阻止静默 hydrate 覆写父级；
 * - 仅类型匹配才允许 hydrate 切换；切往 none 视为明确清空。
 */
export function evaluateAuthModeSwitch(
  currentMode: AuthEditorMode,
  nextMode: AuthEditorMode,
  jsonRaw: string,
): AuthModeSwitchDecision {
  if (nextMode === currentMode) {
    return {
      allowed: false,
      mode: currentMode,
      parsed: null,
      hydrate: false,
      emit: false,
      rawJsonError: '',
      notice: '',
    };
  }
  if (currentMode !== 'json' || nextMode === 'json') {
    return {
      allowed: true,
      mode: nextMode,
      parsed: null,
      hydrate: false,
      emit: true,
      rawJsonError: '',
      notice: '',
    };
  }
  const trimmed = jsonRaw.trim();
  if (!trimmed) {
    return {
      allowed: true,
      mode: nextMode,
      parsed: null,
      hydrate: false,
      emit: true,
      rawJsonError: '',
      notice: '',
    };
  }
  let parsedUnknown: unknown;
  try {
    parsedUnknown = JSON.parse(trimmed);
  } catch {
    return {
      allowed: false,
      mode: 'json',
      parsed: null,
      hydrate: false,
      emit: false,
      rawJsonError: AUTH_JSON_PARSE_ERROR,
      notice: 'JSON 源码存在语法错误，已保留当前草稿并阻止切换模式',
    };
  }
  if (!isPlainObject(parsedUnknown)) {
    return {
      allowed: false,
      mode: 'json',
      parsed: null,
      hydrate: false,
      emit: false,
      rawJsonError: AUTH_JSON_OBJECT_ERROR,
      notice: 'auth_config JSON 必须是对象，已保留当前草稿并阻止切换模式',
    };
  }
  if (nextMode === 'none') {
    return {
      allowed: true,
      mode: 'none',
      parsed: null,
      hydrate: false,
      emit: true,
      rawJsonError: '',
      notice: '',
    };
  }
  const parsedType = parsedUnknown.type;
  if (parsedType !== nextMode) {
    const actualType =
      typeof parsedType === 'string' && parsedType.trim() ? parsedType : '未指定';
    return {
      allowed: false,
      mode: 'json',
      parsed: null,
      hydrate: false,
      emit: false,
      rawJsonError: '',
      notice: `当前 JSON 的 type 为 ${actualType}，与目标模式 ${nextMode} 不一致，请先修正 type 或清空后再切换`,
    };
  }
  return {
    allowed: true,
    mode: nextMode,
    parsed: parsedUnknown as unknown as EnvironmentAuthConfigRecord,
    hydrate: true,
    emit: true,
    rawJsonError: '',
    notice: '',
  };
}

/** 仅当请求序号仍为最新且鉴权模式与发起时一致，才允许应用自检结果。 */
export function shouldApplyAuthTestResult(
  seq: number,
  currentSeq: number,
  snapshotMode: AuthEditorMode,
  currentMode: AuthEditorMode,
): boolean {
  return seq === currentSeq && snapshotMode === currentMode;
}
</script>

<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue';
import {
  NAlert,
  NButton,
  NForm,
  NFormItem,
  NInput,
  NRadioButton,
  NRadioGroup,
  NSelect,
  NSpace,
  NSwitch,
  NTag,
  useMessage,
  type SelectOption,
} from 'naive-ui';
import { CheckCircle2, Play, XCircle } from 'lucide-vue-next';
import { extractApiErrorMessage } from '@/api/client';
import { appendSsrfGuidance } from '@/utils/ssrfHint';
import { testEnvironmentAuth } from '@/api/environments';
import type {
  EnvironmentAuthConfig,
  EnvironmentAuthTestResponse,
  HttpLoginAuthConfig,
  OAuth2ClientCredentialsAuthConfig,
} from '@/api/types';
import CodeEditor from '@/components/common/CodeEditor.vue';
import KeyValueEditor from '@/components/common/KeyValueEditor.vue';
import TemplateInsertPopover from '@/components/common/TemplateInsertPopover.vue';
import {
  insertIntoNaiveInput,
  type AvailableVariableItem,
  type NaiveInputLike,
} from '@/utils/templateCatalog';

interface Props {
  modelValue: EnvironmentAuthConfig | null;
  projectId: number;
  envId?: number | null;
  profileName?: string | null;
  baseUrl: string;
  verifyTls: boolean;
  serviceUrls: Record<string, string>;
  globalVars: Record<string, unknown>;
  secretVars: Record<string, string>;
}

const props = defineProps<Props>();
const emit = defineEmits<{
  'update:modelValue': [value: EnvironmentAuthConfig | null];
}>();

const message = useMessage();
const mode = ref<AuthEditorMode>('none');
const jsonRaw = ref('');
const jsonEditorRef = ref<InstanceType<typeof CodeEditor> | null>(null);
const rawAuthJsonEditorRef = ref<InstanceType<typeof CodeEditor> | null>(null);
const oauthTokenUrlRef = ref<NaiveInputLike | null>(null);
const oauthClientIdRef = ref<NaiveInputLike | null>(null);
const oauthScopeRef = ref<NaiveInputLike | null>(null);
const oauthAudienceRef = ref<NaiveInputLike | null>(null);
const httpLoginPathRef = ref<NaiveInputLike | null>(null);
const httpLoginJsonError = ref('');
const rawJsonError = ref('');
const testing = ref(false);
const testResult = ref<EnvironmentAuthTestResponse | null>(null);
let testReqSeq = 0;
let syncingFromProps = false;

function invalidateAuthTest(): void {
  testReqSeq += 1;
  testResult.value = null;
  if (testing.value) {
    testing.value = false;
  }
}

const oauth2 = reactive<OAuth2ClientCredentialsAuthConfig>({
  type: 'oauth2_client_credentials',
  token_url: '/oauth/token',
  client_id: '',
  client_secret_key: '',
  scope: null,
  audience: null,
  inject_header: 'Authorization',
  token_prefix: 'Bearer',
  export_var: 'access_token',
  refresh_on_401: true,
});

const httpLoginBodyMode = ref<'none' | 'json' | 'form'>('json');
const httpLoginJsonBodyRaw = ref('{\n  "username": "admin",\n  "password": "{{login_password}}"\n}');
const httpLogin = reactive<HttpLoginAuthConfig>({
  type: 'http_login',
  method: 'POST',
  path_or_url: '/api/login',
  headers: {},
  json_body: { username: 'admin', password: '{{login_password}}' },
  form_body: null,
  extract_source: 'json',
  extract_expr: '$.data.access_token',
  export_var: 'access_token',
  inject_header: 'Authorization',
  token_prefix: 'Bearer',
  refresh_on_401: true,
});

const secretKeyOptions = computed<SelectOption[]>(() =>
  Object.keys(props.secretVars || {})
    .filter((k) => k.trim())
    .map((k) => ({ label: k, value: k })),
);

const availableVariables = computed<AvailableVariableItem[]>(() => {
  const items: AvailableVariableItem[] = [];
  for (const k of Object.keys(props.globalVars || {})) {
    items.push({ name: k, snippet: `{{${k}}}`, origin: 'global', sourceLabel: '当前环境全局变量' });
  }
  for (const sk of Object.keys(props.secretVars || {})) {
    items.push({ name: sk, snippet: `{{${sk}}}`, origin: 'secret', sourceLabel: '当前环境加密密钥' });
  }
  for (const alias of Object.keys(props.serviceUrls || {})) {
    items.push({ name: `@${alias}`, snippet: `@${alias}/`, origin: 'service_url', sourceLabel: '当前环境微服务路由' });
  }
  return items;
});

const httpMethodOptions: SelectOption[] = ['GET', 'POST', 'PUT', 'PATCH'].map((m) => ({
  label: m,
  value: m,
}));

const extractSourceOptions: SelectOption[] = [
  { label: 'JSONPath (json)', value: 'json' },
  { label: '响应头 (header)', value: 'header' },
  { label: 'Cookie (cookie)', value: 'cookie' },
];

function hydrateFromProps(cfg: EnvironmentAuthConfig | null): void {
  syncingFromProps = true;
  invalidateAuthTest();
  httpLoginJsonError.value = '';
  rawJsonError.value = '';
  if (!cfg) {
    mode.value = 'none';
    jsonRaw.value = '';
    syncingFromProps = false;
    return;
  }
  jsonRaw.value = JSON.stringify(cfg, null, 2);
  if (cfg.type === 'oauth2_client_credentials') {
    mode.value = 'oauth2_client_credentials';
    oauth2.token_url = cfg.token_url ?? '/oauth/token';
    oauth2.client_id = cfg.client_id ?? '';
    oauth2.client_secret_key = cfg.client_secret_key ?? '';
    oauth2.scope = cfg.scope ?? null;
    oauth2.audience = cfg.audience ?? null;
    oauth2.inject_header = cfg.inject_header ?? 'Authorization';
    oauth2.token_prefix = cfg.token_prefix ?? 'Bearer';
    oauth2.export_var = cfg.export_var ?? 'access_token';
    oauth2.refresh_on_401 = cfg.refresh_on_401 ?? true;
  } else if (cfg.type === 'http_login') {
    mode.value = 'http_login';
    httpLogin.method = cfg.method ?? 'POST';
    httpLogin.path_or_url = cfg.path_or_url ?? '/api/login';
    httpLogin.headers = { ...(cfg.headers ?? {}) };
    httpLogin.extract_source = cfg.extract_source ?? 'json';
    httpLogin.extract_expr = cfg.extract_expr ?? '$.access_token';
    httpLogin.export_var = cfg.export_var ?? 'access_token';
    httpLogin.inject_header = cfg.inject_header ?? 'Authorization';
    httpLogin.token_prefix = cfg.token_prefix ?? 'Bearer';
    httpLogin.refresh_on_401 = cfg.refresh_on_401 ?? true;
    if (cfg.form_body) {
      httpLoginBodyMode.value = 'form';
      httpLogin.form_body = { ...cfg.form_body };
      httpLogin.json_body = null;
      httpLoginJsonBodyRaw.value = '';
    } else if (cfg.json_body !== undefined && cfg.json_body !== null) {
      httpLoginBodyMode.value = 'json';
      httpLogin.json_body = JSON.parse(JSON.stringify(cfg.json_body));
      httpLogin.form_body = null;
      httpLoginJsonBodyRaw.value = JSON.stringify(cfg.json_body, null, 2);
    } else {
      httpLoginBodyMode.value = 'none';
      httpLogin.json_body = null;
      httpLogin.form_body = null;
      httpLoginJsonBodyRaw.value = '';
    }
  } else {
    mode.value = 'json';
  }
  syncingFromProps = false;
}

watch(
  () => props.envId,
  () => {
    hydrateFromProps(props.modelValue);
  },
);

watch(
  () => props.baseUrl,
  () => {
    invalidateAuthTest();
  },
);

watch(
  () => props.modelValue,
  (next) => {
    if (JSON.stringify(next ?? null) !== JSON.stringify(buildCurrentValue() ?? null)) {
      hydrateFromProps(next);
    }
  },
  { immediate: true, deep: true },
);

function buildCurrentValue(): EnvironmentAuthConfig | null {
  if (mode.value === 'none') {
    return null;
  }
  if (mode.value === 'oauth2_client_credentials') {
    return {
      type: 'oauth2_client_credentials',
      token_url: oauth2.token_url.trim(),
      client_id: oauth2.client_id.trim(),
      client_secret_key: oauth2.client_secret_key.trim(),
      ...(oauth2.scope?.trim() ? { scope: oauth2.scope.trim() } : { scope: null }),
      ...(oauth2.audience?.trim() ? { audience: oauth2.audience.trim() } : { audience: null }),
      inject_header: oauth2.inject_header?.trim() || 'Authorization',
      token_prefix: oauth2.token_prefix ?? 'Bearer',
      export_var: oauth2.export_var?.trim() || 'access_token',
      refresh_on_401: oauth2.refresh_on_401 ?? true,
    };
  }
  if (mode.value === 'http_login') {
    let parsedJsonBody: unknown = null;
    let parsedFormBody: Record<string, unknown> | null = null;
    if (httpLoginBodyMode.value === 'json' && httpLoginJsonBodyRaw.value.trim()) {
      try {
        parsedJsonBody = JSON.parse(httpLoginJsonBodyRaw.value);
      } catch {
        parsedJsonBody = httpLogin.json_body;
      }
    } else if (httpLoginBodyMode.value === 'form') {
      parsedFormBody = { ...(httpLogin.form_body ?? {}) };
    }
    return {
      type: 'http_login',
      method: httpLogin.method ?? 'POST',
      path_or_url: httpLogin.path_or_url.trim(),
      headers: { ...(httpLogin.headers ?? {}) },
      json_body: parsedJsonBody,
      form_body: parsedFormBody,
      extract_source: httpLogin.extract_source ?? 'json',
      extract_expr: httpLogin.extract_expr.trim(),
      export_var: httpLogin.export_var?.trim() || 'access_token',
      inject_header: httpLogin.inject_header?.trim() || 'Authorization',
      token_prefix: httpLogin.token_prefix ?? 'Bearer',
      refresh_on_401: httpLogin.refresh_on_401 ?? true,
    };
  }
  if (!jsonRaw.value.trim()) {
    return null;
  }
  try {
    const parsed = JSON.parse(jsonRaw.value) as unknown;
    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
      return parsed as EnvironmentAuthConfig;
    }
  } catch {
    return props.modelValue;
  }
  return null;
}

function emitUpdate(): void {
  if (syncingFromProps) return;
  invalidateAuthTest();
  const val = buildCurrentValue();
  if (mode.value !== 'json') {
    jsonRaw.value = val ? JSON.stringify(val, null, 2) : '';
  }
  emit('update:modelValue', val);
}

function handleModeChange(nextMode: AuthEditorMode): void {
  const decision = evaluateAuthModeSwitch(mode.value, nextMode, jsonRaw.value);
  if (!decision.allowed) {
    if (decision.rawJsonError) rawJsonError.value = decision.rawJsonError;
    if (decision.notice) message.warning(decision.notice);
    return;
  }
  httpLoginJsonError.value = '';
  rawJsonError.value = '';
  invalidateAuthTest();
  if (decision.hydrate && decision.parsed) {
    hydrateFromProps(decision.parsed);
  } else if (nextMode === 'json') {
    const current = buildCurrentValue();
    jsonRaw.value = current ? JSON.stringify(current, null, 2) : '';
  }
  mode.value = decision.mode;
  if (decision.emit) emitUpdate();
}

function handleJsonRawInput(raw: string): void {
  invalidateAuthTest();
  jsonRaw.value = raw;
  if (!raw.trim()) {
    rawJsonError.value = '';
    emit('update:modelValue', null);
    return;
  }
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
      rawJsonError.value = '';
      emit('update:modelValue', parsed as EnvironmentAuthConfig);
    } else {
      rawJsonError.value = 'auth_config JSON 必须是对象，不能是数组或基础值';
    }
  } catch {
    rawJsonError.value = 'auth_config JSON 语法格式有误，请修正后再测试或保存';
  }
}

function handleHttpLoginJsonInput(raw: string): void {
  httpLoginJsonBodyRaw.value = raw;
  if (!raw.trim()) {
    httpLoginJsonError.value = '';
    emitUpdate();
    return;
  }
  try {
    JSON.parse(raw);
    httpLoginJsonError.value = '';
  } catch {
    httpLoginJsonError.value = '登录请求体 JSON 语法格式有误，请修正后再测试或保存';
  }
  emitUpdate();
}

function validate(): string | null {
  if (mode.value === 'json') {
    if (!jsonRaw.value.trim()) {
      rawJsonError.value = '';
      return null;
    }
    try {
      const parsed = JSON.parse(jsonRaw.value) as unknown;
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        rawJsonError.value = 'auth_config JSON 必须是对象，不能是数组或基础值';
        return rawJsonError.value;
      }
      rawJsonError.value = '';
      return null;
    } catch {
      rawJsonError.value = 'auth_config JSON 语法格式有误，请修正后再测试或保存';
      return rawJsonError.value;
    }
  }
  if (mode.value === 'http_login' && httpLoginBodyMode.value === 'json' && httpLoginJsonBodyRaw.value.trim()) {
    try {
      JSON.parse(httpLoginJsonBodyRaw.value);
      httpLoginJsonError.value = '';
      return null;
    } catch {
      httpLoginJsonError.value = '登录请求体 JSON 语法格式有误，请修正后再测试或保存';
      return httpLoginJsonError.value;
    }
  }
  rawJsonError.value = '';
  httpLoginJsonError.value = '';
  return null;
}

defineExpose({ validate });

async function handleTestAuth(): Promise<void> {
  if (!props.baseUrl.trim()) {
    message.warning('请先填写 Base URL');
    return;
  }
  const validationError = validate();
  if (validationError) {
    message.error(validationError);
    return;
  }
  let authPayload: EnvironmentAuthConfig | null = null;
  if (mode.value === 'json') {
    if (jsonRaw.value.trim()) {
      authPayload = JSON.parse(jsonRaw.value) as EnvironmentAuthConfig;
    }
  } else {
    authPayload = buildCurrentValue();
  }
  if (!authPayload) {
    message.warning('请先启用并填写 OAuth2 或 HTTP 登录配置');
    return;
  }
  const seq = ++testReqSeq;
  const modeSnapshot = mode.value;
  testing.value = true;
  testResult.value = null;
  try {
    const result = await testEnvironmentAuth(props.projectId, {
      env_id: props.envId ?? null,
      base_url: props.baseUrl.trim(),
      verify_tls: props.verifyTls,
      service_urls: props.serviceUrls,
      global_vars: props.globalVars,
      secret_vars: props.secretVars,
      auth_config: authPayload,
      ...(props.profileName ? { profile_name: props.profileName } : {}),
    });
    if (!shouldApplyAuthTestResult(seq, testReqSeq, modeSnapshot, mode.value)) {
      return;
    }
    testResult.value = result;
  } catch (error) {
    if (!shouldApplyAuthTestResult(seq, testReqSeq, modeSnapshot, mode.value)) {
      return;
    }
    message.error(extractApiErrorMessage(error));
  } finally {
    if (seq === testReqSeq) {
      testing.value = false;
    }
  }
}
</script>

<template>
  <div class="auth-editor-box">
    <div class="auth-toolbar">
      <NRadioGroup :value="mode" :disabled="testing" size="small" @update:value="handleModeChange">
        <NRadioButton value="none">关闭</NRadioButton>
        <NRadioButton value="oauth2_client_credentials">OAuth2 凭据</NRadioButton>
        <NRadioButton value="http_login">HTTP 登录接口</NRadioButton>
        <NRadioButton value="json">JSON 源码</NRadioButton>
      </NRadioGroup>

      <NButton
        v-if="mode !== 'none'"
        size="small"
        type="success"
        secondary
        :loading="testing"
        @click="handleTestAuth"
      >
        <template #icon><Play :size="13" /></template>
        测试登录连通性
      </NButton>
    </div>

    <div v-if="mode === 'oauth2_client_credentials'" class="auth-panel">
      <NForm label-placement="top" size="small">
        <div class="grid-2">
          <NFormItem label="Token 端点 (token_url，支持 /path 或 @alias/path)" required>
            <NSpace :size="4" :wrap="false" style="width: 100%">
              <NInput
                ref="oauthTokenUrlRef"
                v-model:value="oauth2.token_url"
                class="mono-text"
                placeholder="/oauth/token"
                style="flex: 1; min-width: 0"
                @update:value="emitUpdate"
              />
              <TemplateInsertPopover
                :variables="availableVariables"
                button-label="{x}"
                @insert="
                  (s) =>
                    insertIntoNaiveInput(oauthTokenUrlRef, oauth2.token_url, s, (val) => {
                      oauth2.token_url = val;
                      emitUpdate();
                    })
                "
              />
            </NSpace>
          </NFormItem>
          <NFormItem label="Client ID" required>
            <NSpace :size="4" :wrap="false" style="width: 100%">
              <NInput
                ref="oauthClientIdRef"
                v-model:value="oauth2.client_id"
                class="mono-text"
                placeholder="client_id 或 {{client_id}}"
                style="flex: 1; min-width: 0"
                @update:value="emitUpdate"
              />
              <TemplateInsertPopover
                :variables="availableVariables"
                button-label="{x}"
                @insert="
                  (s) =>
                    insertIntoNaiveInput(oauthClientIdRef, oauth2.client_id, s, (val) => {
                      oauth2.client_id = val;
                      emitUpdate();
                    })
                "
              />
            </NSpace>
          </NFormItem>
        </div>

        <div class="grid-2">
          <NFormItem label="Secret 变量键名 (client_secret_key，选纯键名不带 {{}})" required>
            <NSelect
              v-model:value="oauth2.client_secret_key"
              :options="secretKeyOptions"
              filterable
              tag
              placeholder="选择或输入 secret_vars 键名"
              @update:value="emitUpdate"
            />
          </NFormItem>
          <NFormItem label="Scope（可选）">
            <NSpace :size="4" :wrap="false" style="width: 100%">
              <NInput
                ref="oauthScopeRef"
                :value="oauth2.scope ?? ''"
                class="mono-text"
                placeholder="read write"
                style="flex: 1; min-width: 0"
                @update:value="
                  (v) => {
                    oauth2.scope = v || null;
                    emitUpdate();
                  }
                "
              />
              <TemplateInsertPopover
                :variables="availableVariables"
                button-label="{x}"
                @insert="
                  (s) =>
                    insertIntoNaiveInput(oauthScopeRef, oauth2.scope ?? '', s, (val) => {
                      oauth2.scope = val || null;
                      emitUpdate();
                    })
                "
              />
            </NSpace>
          </NFormItem>
        </div>

        <div class="grid-2">
          <NFormItem label="Audience（可选，支持 {{var}}）">
            <NSpace :size="4" :wrap="false" style="width: 100%">
              <NInput
                ref="oauthAudienceRef"
                :value="oauth2.audience ?? ''"
                class="mono-text"
                placeholder="https://api.example.com"
                style="flex: 1; min-width: 0"
                @update:value="
                  (v) => {
                    oauth2.audience = v || null;
                    emitUpdate();
                  }
                "
              />
              <TemplateInsertPopover
                :variables="availableVariables"
                button-label="{x}"
                @insert="
                  (s) =>
                    insertIntoNaiveInput(oauthAudienceRef, oauth2.audience ?? '', s, (val) => {
                      oauth2.audience = val || null;
                      emitUpdate();
                    })
                "
              />
            </NSpace>
          </NFormItem>
        </div>

        <div class="grid-4">
          <NFormItem label="注入请求头">
            <NInput v-model:value="oauth2.inject_header" class="mono-text" @update:value="emitUpdate" />
          </NFormItem>
          <NFormItem label="Token 前缀">
            <NInput v-model:value="oauth2.token_prefix" class="mono-text" @update:value="emitUpdate" />
          </NFormItem>
          <NFormItem label="导出变量名">
            <NInput v-model:value="oauth2.export_var" class="mono-text" @update:value="emitUpdate" />
          </NFormItem>
          <NFormItem label="401 自动续期">
            <NSwitch v-model:value="oauth2.refresh_on_401" @update:value="emitUpdate" />
          </NFormItem>
        </div>
      </NForm>
    </div>

    <div v-else-if="mode === 'http_login'" class="auth-panel">
      <NAlert type="info" size="small" style="margin-bottom: 10px">
        敏感密码或密钥字段（如 password / secret / token）必须通过
        <span class="mono-text">{{ '\{\{secret_key\}\}' }}</span>
        引用上方“静态加密密钥变量”中的键，禁止明文硬编码。
      </NAlert>
      <NForm label-placement="top" size="small">
        <div class="grid-method-path">
          <NFormItem label="登录方法">
            <NSelect
              v-model:value="httpLogin.method"
              :options="httpMethodOptions"
              @update:value="emitUpdate"
            />
          </NFormItem>
          <NFormItem label="登录地址 (支持 /login 或 @auth/login)" required>
            <NSpace :size="4" :wrap="false" style="width: 100%">
              <NInput
                ref="httpLoginPathRef"
                v-model:value="httpLogin.path_or_url"
                class="mono-text"
                placeholder="/api/auth/login"
                style="flex: 1; min-width: 0"
                @update:value="emitUpdate"
              />
              <TemplateInsertPopover
                :variables="availableVariables"
                button-label="{x}"
                @insert="
                  (s) =>
                    insertIntoNaiveInput(httpLoginPathRef, httpLogin.path_or_url, s, (val) => {
                      httpLogin.path_or_url = val;
                      emitUpdate();
                    })
                "
              />
            </NSpace>
          </NFormItem>
        </div>

        <NFormItem label="登录请求头 (headers)">
          <KeyValueEditor
            :model-value="httpLogin.headers ?? {}"
            raw-string
            highlight-sensitive
            :available-variables="availableVariables"
            sensitive-tooltip="该请求头包含敏感关键词，运行快照、日志与导出预览中将自动脱敏保护。"
            @update:model-value="
              (val) => {
                httpLogin.headers = val;
                emitUpdate();
              }
            "
          />
        </NFormItem>

        <NFormItem label="登录请求体模式">
          <NSpace vertical style="width: 100%" :size="8">
            <NRadioGroup
              :value="httpLoginBodyMode"
              size="small"
              @update:value="
                (m) => {
                  httpLoginBodyMode = m;
                  httpLoginJsonError = '';
                  emitUpdate();
                }
              "
            >
              <NRadioButton value="none">无 Body</NRadioButton>
              <NRadioButton value="json">JSON Body</NRadioButton>
              <NRadioButton value="form">Form Body</NRadioButton>
            </NRadioGroup>

            <CodeEditor
              v-if="httpLoginBodyMode === 'json'"
              ref="jsonEditorRef"
              :model-value="httpLoginJsonBodyRaw"
              language="json"
              min-height="100px"
              max-height="200px"
              @update:model-value="handleHttpLoginJsonInput"
            >
              <template #toolbar-extra>
                <TemplateInsertPopover
                  :variables="availableVariables"
                  @insert="(s) => jsonEditorRef?.insertText(s)"
                />
              </template>
            </CodeEditor>
            <NAlert
              v-if="httpLoginBodyMode === 'json' && httpLoginJsonError"
              type="error"
              size="small"
            >
              {{ httpLoginJsonError }}
            </NAlert>

            <KeyValueEditor
              v-else-if="httpLoginBodyMode === 'form'"
              :model-value="httpLogin.form_body ?? {}"
              raw-string
              highlight-sensitive
              :available-variables="availableVariables"
              sensitive-tooltip="该字段包含敏感关键词，建议通过 {{secret_key}} 引用上方加密密钥变量。"
              @update:model-value="
                (val) => {
                  httpLogin.form_body = val;
                  emitUpdate();
                }
              "
            />
          </NSpace>
        </NFormItem>

        <div class="grid-2">
          <NFormItem label="Token 提取来源">
            <NSelect
              v-model:value="httpLogin.extract_source"
              :options="extractSourceOptions"
              @update:value="emitUpdate"
            />
          </NFormItem>
          <NFormItem label="提取表达式 (如 $.data.access_token)" required>
            <NInput
              v-model:value="httpLogin.extract_expr"
              class="mono-text"
              placeholder="$.data.token"
              @update:value="emitUpdate"
            />
          </NFormItem>
        </div>

        <div class="grid-4">
          <NFormItem label="注入请求头">
            <NInput v-model:value="httpLogin.inject_header" class="mono-text" @update:value="emitUpdate" />
          </NFormItem>
          <NFormItem label="Token 前缀">
            <NInput v-model:value="httpLogin.token_prefix" class="mono-text" @update:value="emitUpdate" />
          </NFormItem>
          <NFormItem label="导出变量名">
            <NInput v-model:value="httpLogin.export_var" class="mono-text" @update:value="emitUpdate" />
          </NFormItem>
          <NFormItem label="401 自动续期">
            <NSwitch v-model:value="httpLogin.refresh_on_401" @update:value="emitUpdate" />
          </NFormItem>
        </div>
      </NForm>
    </div>

    <div v-else-if="mode === 'json'" class="auth-panel">
      <CodeEditor
        ref="rawAuthJsonEditorRef"
        :model-value="jsonRaw"
        language="json"
        min-height="120px"
        max-height="240px"
        @update:model-value="handleJsonRawInput"
      >
        <template #toolbar-extra>
          <TemplateInsertPopover
            :variables="availableVariables"
            @insert="(s) => rawAuthJsonEditorRef?.insertText(s)"
          />
        </template>
      </CodeEditor>
      <NAlert v-if="rawJsonError" type="error" size="small" style="margin-top: 8px">
        {{ rawJsonError }}
      </NAlert>
    </div>

    <NAlert
      v-if="testResult"
      :type="testResult.ok ? 'success' : 'error'"
      size="small"
      style="margin-top: 10px"
    >
      <template #icon>
        <CheckCircle2 v-if="testResult.ok" :size="16" />
        <XCircle v-else :size="16" />
      </template>
      <div v-if="testResult.ok">
        登录自检通过！
        <NSpace :size="6" style="margin-top: 4px" wrap>
          <NTag size="tiny" type="success">HTTP {{ testResult.status_code ?? '-' }}</NTag>
          <NTag size="tiny">{{ testResult.duration_ms }} ms</NTag>
          <NTag size="tiny" class="mono-text">注入: {{ testResult.inject_header }}</NTag>
          <NTag size="tiny" class="mono-text">变量: {{ '\{\{' + (testResult.export_var || 'access_token') + '\}\}' }}</NTag>
          <NTag size="tiny" type="warning" class="mono-text">{{ testResult.token_preview }}</NTag>
        </NSpace>
      </div>
      <div v-else style="white-space: pre-line">
        登录自检失败（HTTP {{ testResult.status_code ?? 'ERR' }}，{{ testResult.duration_ms }} ms）：{{ appendSsrfGuidance(testResult.error_msg || '') }}
      </div>
    </NAlert>
  </div>
</template>

<style scoped>
.auth-editor-box {
  width: 100%;
  border: 1px solid var(--ap-border-subtle);
  border-radius: 8px;
  padding: 10px 12px;
}

.auth-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.auth-panel {
  margin-top: 12px;
}

.grid-method-path {
  display: grid;
  grid-template-columns: 120px 1fr;
  gap: 10px;
}

@media (max-width: 640px) {
  .grid-method-path {
    grid-template-columns: 1fr;
  }
}
</style>
