import { computed, ref } from 'vue';
import { defineStore } from 'pinia';
import {
  AUTH_TOKEN_STORAGE_KEY,
  extractApiErrorMessage,
  resetUnauthorizedGuard,
} from '@/api/client';
import { fetchAuthStatus, fetchCurrentUser, loginWithPassword, logoutSession } from '@/api/auth';
import type { UserRead } from '@/api/types';

export const useAuthStore = defineStore('auth', () => {
  const initialized = ref(false);
  const bootstrapError = ref('');
  const authEnabled = ref(false);
  const authenticated = ref(false);
  const oidcEnabled = ref(false);
  const oidcProviderName = ref('Enterprise SSO');
  const user = ref<UserRead | null>(null);
  const token = ref<string>(
    typeof window !== 'undefined' ? (window.localStorage.getItem(AUTH_TOKEN_STORAGE_KEY) ?? '') : '',
  );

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
        const status = await fetchAuthStatus();
        bootstrapError.value = '';
        authEnabled.value = status.auth_enabled;
        authenticated.value = status.authenticated;
        oidcEnabled.value = Boolean(status.oidc_enabled);
        oidcProviderName.value = status.oidc_provider_name || 'Enterprise SSO';
        user.value = status.user;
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
    }
    if (typeof window !== 'undefined') {
      if (nextToken) {
        window.localStorage.setItem(AUTH_TOKEN_STORAGE_KEY, nextToken);
      } else {
        window.localStorage.removeItem(AUTH_TOKEN_STORAGE_KEY);
      }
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