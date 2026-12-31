<script lang="ts">
export interface LoginPostUser {
  must_change_password?: boolean;
}

export interface ForcePasswordChangeTarget {
  path: '/projects';
  query: { forcePasswordChange: '1' };
}

export type PostLoginTarget = string | ForcePasswordChangeTarget;

/**
 * 统一登录成功后的落脚目标：
 * - 强制改密账号忽略受保护深链 redirect，统一落到 /projects 供 AppShell 引导改密；
 * - 普通账号仅接受站内单斜杠路径，拒绝协议相对 URL 等开放重定向。
 */
export function resolvePostLoginTarget(
  user: LoginPostUser | null | undefined,
  rawRedirect: unknown,
): PostLoginTarget {
  if (user?.must_change_password) {
    return { path: '/projects', query: { forcePasswordChange: '1' } };
  }
  const redirect = typeof rawRedirect === 'string' ? rawRedirect : '/projects';
  return redirect.startsWith('/') && !redirect.startsWith('//') ? redirect : '/projects';
}
</script>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import { useI18n } from 'vue-i18n';
import { useRoute, useRouter } from 'vue-router';
import {
  NAlert,
  NButton,
  NDivider,
  NForm,
  NFormItem,
  NInput,
  NSpace,
  useMessage,
} from 'naive-ui';
import { CheckCircle2, Compass, Lock, Moon, ShieldAlert, Sun } from 'lucide-vue-next';
import { exchangeOidcCode, getOidcAuthorizeUrl } from '@/api/auth';
import { ApiClientError, extractApiErrorMessage } from '@/api/client';
import type { LoginResponse } from '@/api/types';
import { useAppStore } from '@/stores/app';
import { useAuthStore } from '@/stores/auth';
import { useProjectStore } from '@/stores/project';

const route = useRoute();
const router = useRouter();
const { t } = useI18n();
const message = useMessage();
const appStore = useAppStore();
const authStore = useAuthStore();
const projectStore = useProjectStore();
const appVersion = __APP_VERSION__;

const form = reactive({
  username: '',
  password: '',
});
const submitting = ref(false);
const oidcHandling = ref(false);
const retryingBootstrap = ref(false);
const oidcRetryAvailable = ref(false);
const pendingOidcCode = ref('');
const errorText = ref('');
const manualLoginLocked = computed(
  () => submitting.value || oidcHandling.value || retryingBootstrap.value,
);

const telemetryRows = computed(() => [
  {
    method: 'POST',
    variant: 'post',
    path: '/api/v1/orders',
    status: '200 OK',
    latency: '38 ms',
    note: t('login.telemetryOk1'),
    ok: true,
  },
  {
    method: 'GET',
    variant: 'get',
    path: '/api/v1/orders/{{order_id}}',
    status: '403',
    latency: '19 ms',
    note: t('login.telemetryOk2'),
    ok: true,
  },
  {
    method: 'POST',
    variant: 'put',
    path: '/api/v1/orders (quantity=-1)',
    status: '200 ERR',
    latency: '44 ms',
    note: t('login.telemetryErr'),
    ok: false,
  },
]);

async function handleRetryBootstrap(): Promise<void> {
  if (retryingBootstrap.value || oidcHandling.value) {
    return;
  }
  retryingBootstrap.value = true;
  try {
    await authStore.bootstrap(true);
    if (!authStore.bootstrapError && (!authStore.authEnabled || authStore.authenticated)) {
      await router.replace(resolvePostLoginTarget(authStore.user, '/projects'));
    }
  } finally {
    retryingBootstrap.value = false;
  }
}

async function handleSubmit(): Promise<void> {
  if (manualLoginLocked.value) {
    return;
  }
  if (!form.username.trim() || !form.password) {
    errorText.value = t('login.emptyCredentials');
    return;
  }
  submitting.value = true;
  errorText.value = '';
  oidcRetryAvailable.value = false;
  try {
    const user = await authStore.login(form.username.trim(), form.password);
    message.success(t('login.welcomeBack', { username: user.username }));
    if (!user.must_change_password) {
      void projectStore.loadProjects();
    }
    await router.replace(resolvePostLoginTarget(user, route.query.redirect));
  } catch (err) {
    errorText.value = extractApiErrorMessage(err);
  } finally {
    submitting.value = false;
  }
}

function handleSsoLogin(): void {
  if (manualLoginLocked.value) {
    return;
  }
  window.location.assign(getOidcAuthorizeUrl());
}

function resolveErrorStatus(err: unknown): number {
  if (err instanceof ApiClientError) {
    return err.status;
  }
  if (err && typeof err === 'object' && 'status' in err) {
    const status = (err as { status?: unknown }).status;
    return typeof status === 'number' ? status : 0;
  }
  return 0;
}

function isTerminalOidcExchangeError(err: unknown): boolean {
  const status = resolveErrorStatus(err);
  return status >= 400 && status < 500 && status !== 408 && status !== 429;
}

async function exchangeOidcForLogin(code: string): Promise<LoginResponse | null> {
  try {
    return await exchangeOidcCode(code);
  } catch (err) {
    if (isTerminalOidcExchangeError(err)) {
      // 终态无效码无法重放，清理 URL 中的 oidc_code；网络抖动或上游 5xx 保留 URL 供刷新/重试
      pendingOidcCode.value = '';
      clearOidcCodeFromUrl();
    } else {
      oidcRetryAvailable.value = true;
    }
    errorText.value = extractApiErrorMessage(err);
    return null;
  }
}

async function runOidcExchange(rawCode: string): Promise<void> {
  const code = rawCode.trim();
  if (!code || oidcHandling.value) {
    return;
  }
  oidcHandling.value = true;
  oidcRetryAvailable.value = false;
  pendingOidcCode.value = code;
  errorText.value = '';
  try {
    const loginRes = await exchangeOidcForLogin(code);
    if (!loginRes) {
      return;
    }
    // 一次性交换码已成功换取：立即清理 URL，避免刷新重放
    pendingOidcCode.value = '';
    clearOidcCodeFromUrl();
    try {
      const user = await authStore.loginWithToken(loginRes.access_token);
      message.success(t('login.ssoSuccess', { username: loginRes.user.username }));
      if (!user.must_change_password) {
        void projectStore.loadProjects();
      }
      await router.replace(resolvePostLoginTarget(user, route.query.redirect));
    } catch (err) {
      errorText.value = extractApiErrorMessage(err);
    }
  } finally {
    oidcHandling.value = false;
  }
}

async function handleRetryOidcExchange(): Promise<void> {
  if (!pendingOidcCode.value || oidcHandling.value || retryingBootstrap.value) {
    return;
  }
  await runOidcExchange(pendingOidcCode.value);
}

function clearOidcCodeFromUrl(): void {
  if (typeof window !== 'undefined') {
    window.history.replaceState({}, '', '/login');
  }
}

onMounted(async () => {
  // 挂载阶段 bootstrap 探测/重试期间锁住手工登录提交，避免与 OIDC 换取并发写 token
  retryingBootstrap.value = true;
  try {
    await authStore.bootstrap();
  } finally {
    retryingBootstrap.value = false;
  }
  const rawOidcCode =
    typeof route.query.oidc_code === 'string' ? route.query.oidc_code.trim() : '';
  if (!rawOidcCode) {
    return;
  }
  await runOidcExchange(rawOidcCode);
});
</script>

<template>
  <div class="login-shell">
    <section class="login-showcase" :aria-label="t('login.showcaseAria')">
      <div class="showcase-top">
        <div class="showcase-brand">
          <span class="showcase-mark">
            <Compass :size="18" />
          </span>
          <span class="showcase-brand-text">ApiPilot</span>
        </div>
        <span class="showcase-badge mono-text">v{{ appVersion }}</span>
      </div>

      <div class="showcase-body">
        <h1 class="showcase-heading">{{ t('login.heading') }}</h1>
        <p class="showcase-copy">
          {{ t('login.copy') }}
        </p>

        <div class="telemetry-panel">
          <div class="telemetry-head">
            <div class="telemetry-head-left">
              <span class="ap-status-dot is-ok" />
              <span class="mono-text">suite / orders-regression</span>
            </div>
            <span class="telemetry-head-right mono-text">isolated pytest worker</span>
          </div>

          <div class="telemetry-list">
            <div
              v-for="row in telemetryRows"
              :key="row.path"
              class="telemetry-row"
              :class="{ 'is-alert': !row.ok }"
            >
              <div class="telemetry-row-top">
                <span class="telemetry-method mono-text" :class="`is-${row.variant}`">
                  {{ row.method }}
                </span>
                <span class="telemetry-path mono-text">{{ row.path }}</span>
                <span class="telemetry-status mono-text" :class="row.ok ? 'is-ok' : 'is-err'">
                  {{ row.status }}
                </span>
                <span class="telemetry-latency mono-text">{{ row.latency }}</span>
              </div>
              <div class="telemetry-row-note">
                <CheckCircle2 v-if="row.ok" :size="12" class="note-icon-ok" />
                <ShieldAlert v-else :size="12" class="note-icon-err" />
                <span>{{ row.note }}</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      <div class="showcase-foot mono-text">
        <span>OpenAPI 3.x / Swagger 2.0 / HAR / cURL</span>
        <span>Pytest Isolated Engine · RBAC · Audit</span>
      </div>
    </section>

    <section class="login-form-pane">
      <div class="login-pane-top">
        <div class="mobile-brand">
          <span class="showcase-mark">
            <Compass :size="16" />
          </span>
          <span class="mobile-brand-name">ApiPilot</span>
        </div>
        <NSpace align="center" :size="6">
          <NButton
            size="small"
            quaternary
            class="mono-text"
            data-testid="login-locale-toggle"
            :aria-label="t('common.switchLocaleAria')"
            :title="t('common.switchLocaleTitle')"
            @click="appStore.toggleLocale()"
          >
            {{ appStore.locale === 'zh-CN' ? 'EN' : '中文' }}
          </NButton>
          <NButton
            size="small"
            quaternary
            circle
            :aria-label="t('common.toggleThemeAria')"
            :title="appStore.isDark ? t('common.switchToLight') : t('common.switchToDark')"
            @click="appStore.toggleTheme()"
          >
            <template #icon>
              <Sun v-if="appStore.isDark" :size="16" />
              <Moon v-else :size="16" />
            </template>
          </NButton>
        </NSpace>
      </div>

      <div class="login-form-box">
        <div class="form-intro">
          <h2 class="form-title">{{ t('login.formTitle') }}</h2>
          <p class="form-subtitle">{{ t('login.formSubtitle') }}</p>
        </div>

        <NAlert
          v-if="authStore.bootstrapError"
          type="warning"
          :bordered="true"
          style="margin-bottom: 16px"
        >
          <div>{{ t('login.bootstrapFailed', { error: authStore.bootstrapError }) }}</div>
          <NButton
            size="tiny"
            type="warning"
            secondary
            :loading="retryingBootstrap"
            :disabled="oidcHandling"
            style="margin-top: 8px"
            @click="handleRetryBootstrap"
          >
            {{ t('login.retryDetect') }}
          </NButton>
        </NAlert>

        <NAlert v-if="errorText" type="error" :bordered="true" style="margin-bottom: 16px">
          <div>{{ errorText }}</div>
          <NButton
            v-if="oidcRetryAvailable"
            size="tiny"
            type="error"
            secondary
            :loading="oidcHandling"
            style="margin-top: 8px"
            @click="handleRetryOidcExchange"
          >
            {{ t('fatal.retry') }}
          </NButton>
        </NAlert>

        <NForm label-placement="top" @submit.prevent="handleSubmit">
          <NFormItem :label="t('login.usernameLabel')">
            <NInput
              v-model:value="form.username"
              size="large"
              autofocus
              :placeholder="t('login.usernamePlaceholder')"
              autocomplete="username"
              @keyup.enter="handleSubmit"
            />
          </NFormItem>
          <NFormItem :label="t('login.passwordLabel')">
            <NInput
              v-model:value="form.password"
              size="large"
              type="password"
              show-password-on="click"
              :placeholder="t('login.passwordPlaceholder')"
              autocomplete="current-password"
              @keyup.enter="handleSubmit"
            />
          </NFormItem>
          <NSpace vertical :size="12" style="margin-top: 6px">
            <NButton
              type="primary"
              block
              size="large"
              :loading="submitting"
              :disabled="manualLoginLocked"
              @click="handleSubmit"
            >
              <template #icon><Lock :size="15" /></template>
              {{ t('login.submitBtn') }}
            </NButton>
            <template v-if="authStore.oidcEnabled">
              <NDivider style="margin: 6px 0">{{ t('login.ssoDivider') }}</NDivider>
              <NButton
                secondary
                block
                size="large"
                :disabled="manualLoginLocked"
                @click="handleSsoLogin"
              >
                {{ t('login.ssoButton', { provider: authStore.oidcProviderName }) }}
              </NButton>
            </template>
          </NSpace>
        </NForm>
      </div>

      <div class="login-pane-foot">
        {{ t('login.footerNote') }}
      </div>
    </section>
  </div>
</template>

<style scoped>
.login-shell {
  min-height: 100vh;
  display: grid;
  grid-template-columns: minmax(0, 1.18fr) minmax(360px, 0.82fr);
  background: var(--ap-bg-surface);
}

.login-showcase {
  position: relative;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  padding: 36px 48px;
  background-color: #0d1522;
  background-image: radial-gradient(rgba(148, 163, 184, 0.16) 1px, transparent 1px);
  background-size: 22px 22px;
  color: #eef2f6;
  border-right: 1px solid rgba(148, 163, 184, 0.14);
}

.showcase-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.showcase-brand {
  display: inline-flex;
  align-items: center;
  gap: 10px;
}

.showcase-mark {
  width: 30px;
  height: 30px;
  border-radius: 7px;
  background: #0d9488;
  color: #ffffff;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.showcase-brand-text {
  font-size: 17px;
  font-weight: 700;
  letter-spacing: -0.025em;
  color: #f8fafc;
}

.showcase-badge {
  font-size: 11.5px;
  padding: 2px 8px;
  border-radius: 4px;
  background: rgba(20, 184, 166, 0.16);
  color: #5eead4;
  border: 1px solid rgba(94, 234, 212, 0.22);
}

.showcase-body {
  max-width: 560px;
  margin: auto 0;
  padding: 28px 0;
}

.showcase-heading {
  margin: 0 0 14px;
  font-size: 30px;
  font-weight: 650;
  line-height: 1.24;
  letter-spacing: -0.025em;
  color: #f8fafc;
}

.showcase-copy {
  margin: 0 0 28px;
  font-size: 14px;
  line-height: 1.7;
  color: #94a3b8;
  max-width: 52ch;
}

.telemetry-panel {
  border-radius: 10px;
  background: rgba(15, 23, 42, 0.86);
  border: 1px solid rgba(148, 163, 184, 0.2);
  overflow: hidden;
  box-shadow: 0 18px 42px rgba(0, 0, 0, 0.35);
}

.telemetry-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 14px;
  background: rgba(30, 41, 59, 0.55);
  border-bottom: 1px solid rgba(148, 163, 184, 0.14);
  font-size: 12px;
  color: #cbd5e1;
}

.telemetry-head-left {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.telemetry-head-right {
  font-size: 11px;
  color: #64748b;
}

.telemetry-list {
  display: flex;
  flex-direction: column;
}

.telemetry-row {
  padding: 11px 14px;
  border-bottom: 1px solid rgba(148, 163, 184, 0.1);
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.telemetry-row:last-child {
  border-bottom: none;
}

.telemetry-row.is-alert {
  background: rgba(248, 113, 113, 0.06);
}

.telemetry-row-top {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 12px;
}

.telemetry-method {
  min-width: 46px;
  text-align: center;
  padding: 2px 5px;
  border-radius: 4px;
  font-size: 10.5px;
  font-weight: 700;
}

.telemetry-method.is-get {
  background: rgba(56, 189, 248, 0.16);
  color: #38bdf8;
}

.telemetry-method.is-post {
  background: rgba(52, 211, 153, 0.16);
  color: #34d399;
}

.telemetry-method.is-put {
  background: rgba(251, 191, 36, 0.16);
  color: #fbbf24;
}

.telemetry-path {
  flex: 1;
  min-width: 0;
  color: #e2e8f0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.telemetry-status {
  font-size: 11px;
  font-weight: 600;
}

.telemetry-status.is-ok {
  color: #34d399;
}

.telemetry-status.is-err {
  color: #f87171;
}

.telemetry-latency {
  font-size: 11px;
  color: #64748b;
  min-width: 42px;
  text-align: right;
}

.telemetry-row-note {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 11.5px;
  color: #94a3b8;
  padding-left: 54px;
}

.note-icon-ok {
  color: #34d399;
  flex-shrink: 0;
}

.note-icon-err {
  color: #f87171;
  flex-shrink: 0;
}

.showcase-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  font-size: 11.5px;
  color: #64748b;
}

.login-form-pane {
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  padding: 24px 36px;
  background: var(--ap-bg-surface);
}

.login-pane-top {
  display: flex;
  align-items: center;
  justify-content: flex-end;
}

.mobile-brand {
  display: none;
  align-items: center;
  gap: 8px;
  margin-right: auto;
}

.mobile-brand-name {
  font-size: 16px;
  font-weight: 700;
  color: var(--ap-text-1);
}

.login-form-box {
  width: 100%;
  max-width: 368px;
  margin: auto;
  padding: 24px 0;
}

.form-intro {
  margin-bottom: 24px;
}

.form-title {
  margin: 0 0 6px;
  font-size: 22px;
  font-weight: 650;
  letter-spacing: -0.02em;
  color: var(--ap-text-1);
}

.form-subtitle {
  margin: 0;
  font-size: 13px;
  color: var(--ap-text-2);
}

.login-pane-foot {
  text-align: center;
  font-size: 12px;
  color: var(--ap-text-3);
}

@media (max-width: 959px) {
  .login-shell {
    grid-template-columns: 1fr;
  }

  .login-showcase {
    display: none;
  }

  .mobile-brand {
    display: inline-flex;
  }

  .login-form-pane {
    padding: 20px 20px 24px;
  }
}
</style>
