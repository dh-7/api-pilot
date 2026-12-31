import { computed, ref } from 'vue';
import { defineStore } from 'pinia';
import {
  AUTH_TOKEN_STORAGE_KEY,
  extractApiErrorMessage,
  resetUnauthorizedGuard,
} from '@/api/client';
import { fetchAuthStatus, fetchCurrentUser, loginWithPassword, logoutSession } from '@/api/auth';
import type { AuthStatusResponse, UserRead } from '@/api/types';
import { safeGetItem, safeRemoveItem, safeSetItem } from '@/utils/safeStorage';

const INVALID_AUTH_STATUS_MESSAGE = '认证状态响应格式异常，请稍后重试';

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isUserLike(value: unknown): boolean {
  if (!isRecord(value)) {
    return false;
  }
  const hasUsername = typeof value.username === 'string' && value.username.trim().length > 0;
  const hasId = typeof value.id === 'number' && Number.isFinite(value.id);
  return hasUsername || hasId;
}

/** 对 /auth/status 的 200 响应做运行时结构校验，防止反代回退 HTML 或残缺对象绕过鉴权。 */
function isValidAuthStatusResponse(value: unknown): value is AuthStatusResponse {
  if (!isRecord(value)) {
    return false;
  }
  if (typeof value.auth_enabled !== 'boolean' || typeof value.authenticated !== 'boolean') {
    return false;
  }
  if (value.authenticated === true && !isUserLike(value.user)) {
    return false;
  }
  return true;
}

export const useAuthStore = defineStore('auth', () => {
  const initialized = ref(false);
  const bootstrapError = ref('');
  const authEnabled = ref(false);
  const authenticated = ref(false);
  const oidcEnabled = ref(false);
  const oidcProviderName = ref('Enterprise SSO');
  const user = ref<UserRead | null>(null);
  const token = ref<string>(safeGetItem('local', AUTH_TOKEN_STORAGE_KEY) ?? '');

  const isSuperadmin = computed(() => Boolean(user.value?.is_superadmin));

  let inFlightBootstrap: Promise<void> | null = null;

  async function bootstrap(force = false): Promise<void> {
    if (initialized.value && !force) {
      return;
    }
    if (!force && inFlightBootstrap) {
      return inFlightBootstrap;
    }
    const task: Promise<void> = (async () => {
      try {
        const rawStatus: unknown = await fetchAuthStatus();
        if (!isValidAuthStatusResponse(rawStatus)) {
          // Fail-Closed：畸形响应一律视为未认证并清掉残留凭据，同时保留重试能力
          authEnabled.value = true;
          authenticated.value = false;
          user.value = null;
          initialized.value = false;
          bootstrapError.value = INVALID_AUTH_STATUS_MESSAGE;
          setToken('');
          return;
        }
        const status = rawStatus;
        bootstrapError.value = '';
        authEnabled.value = status.auth_enabled;
        authenticated.value = status.authenticated;
        oidcEnabled.value = status.oidc_enabled === true;
        oidcProviderName.value =
          typeof status.oidc_provider_name === 'string' && status.oidc_provider_name.trim()
            ? status.oidc_provider_name
            : 'Enterprise SSO';
        user.value = status.authenticated ? status.user : null;
        if (!status.authenticated && (token.value || safeGetItem('local', AUTH_TOKEN_STORAGE_KEY))) {
          // 清理本地残余失效 token，防止后续请求持续携带旧头触发 401 循环
          setToken('');
        }
        initialized.value = true;
      } catch (err) {
        // Fail-Closed：认证服务不可达时禁止默认放行，允许用户重试探测
        authEnabled.value = true;
        authenticated.value = false;
        user.value = null;
        initialized.value = false;
        bootstrapError.value = extractApiErrorMessage(err);
      }
    })().finally(() => {
      if (inFlightBootstrap === task) {
        inFlightBootstrap = null;
      }
    });
    inFlightBootstrap = task;
    return task;
  }

  async function login(username: string, password: string): Promise<UserRead> {
    const res = await loginWithPassword(username, password);
    bootstrapError.value = '';
    setToken(res.access_token);
    authenticated.value = true;
    user.value = res.user;
    initialized.value = true;
    return res.user;
  }

  async function loginWithToken(nextToken: string): Promise<UserRead> {
    setToken(nextToken);
    try {
      const current = await fetchCurrentUser();
      bootstrapError.value = '';
      authenticated.value = true;
      user.value = current;
      initialized.value = true;
      return current;
    } catch (err) {
      setToken('');
      authenticated.value = false;
      user.value = null;
      throw err;
    }
  }

  function setToken(nextToken: string): void {
    token.value = nextToken;
    if (nextToken) {
      resetUnauthorizedGuard();
      safeSetItem('local', AUTH_TOKEN_STORAGE_KEY, nextToken);
    } else {
      safeRemoveItem('local', AUTH_TOKEN_STORAGE_KEY);
    }
  }

  function clearLocalSession(): void {
    setToken('');
    if (authEnabled.value) {
      authenticated.value = false;
      user.value = null;
    }
  }

  async function logout(): Promise<void> {
    if (authEnabled.value && token.value) {
      // 先携带当前有效 Bearer Token 吊销服务端会话，再清空本地凭据避免无头请求
      try {
        await logoutSession();
      } catch {
        // 忽略远端吊销异常，确保本地会话始终彻底清理
      }
    }
    clearLocalSession();
  }

  return {
    initialized,
    bootstrapError,
    authEnabled,
    authenticated,
    oidcEnabled,
    oidcProviderName,
    user,
    token,
    isSuperadmin,
    bootstrap,
    login,
    loginWithToken,
    setToken,
    clearLocalSession,
    logout,
  };
});
