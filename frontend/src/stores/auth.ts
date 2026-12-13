import { computed, ref } from 'vue';
import { defineStore } from 'pinia';
import { AUTH_TOKEN_STORAGE_KEY } from '@/api/client';
import { fetchAuthStatus, fetchCurrentUser, loginWithPassword, logoutSession } from '@/api/auth';
import type { UserRead } from '@/api/types';

export const useAuthStore = defineStore('auth', () => {
  const initialized = ref(false);
  const authEnabled = ref(false);
  const authenticated = ref(false);
  const oidcEnabled = ref(false);
  const oidcProviderName = ref('Enterprise SSO');
  const user = ref<UserRead | null>(null);
  const token = ref<string>(
    typeof window !== 'undefined' ? (window.localStorage.getItem(AUTH_TOKEN_STORAGE_KEY) ?? '') : '',
  );

  const isSuperadmin = computed(() => Boolean(user.value?.is_superadmin));

  async function bootstrap(force = false): Promise<void> {
    if (initialized.value && !force) {
      return;
    }
    try {
      const status = await fetchAuthStatus();
      authEnabled.value = status.auth_enabled;
      authenticated.value = status.authenticated;
      oidcEnabled.value = Boolean(status.oidc_enabled);
      oidcProviderName.value = status.oidc_provider_name || 'Enterprise SSO';
      user.value = status.user;
    } catch {
      authEnabled.value = false;
      authenticated.value = true;
    } finally {
      initialized.value = true;
    }
  }

  async function login(username: string, password: string): Promise<UserRead> {
    const res = await loginWithPassword(username, password);
    token.value = res.access_token;
    if (typeof window !== 'undefined') {
      window.localStorage.setItem(AUTH_TOKEN_STORAGE_KEY, res.access_token);
    }
    authenticated.value = true;
    user.value = res.user;
    initialized.value = true;
    return res.user;
  }

  async function loginWithToken(nextToken: string): Promise<UserRead> {
    setToken(nextToken);
    try {
      const current = await fetchCurrentUser();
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
    if (typeof window !== 'undefined') {
      if (nextToken) {
        window.localStorage.setItem(AUTH_TOKEN_STORAGE_KEY, nextToken);
      } else {
        window.localStorage.removeItem(AUTH_TOKEN_STORAGE_KEY);
      }
    }
  }

  function logout(): void {
    if (authEnabled.value && token.value) {
      // 尽量通知服务端递增 token_version 以吊销旧 JWT，同时立即清理本地凭据
      void logoutSession().catch(() => undefined);
    }
    setToken('');
    if (authEnabled.value) {
      authenticated.value = false;
      user.value = null;
    }
  }

  return {
    initialized,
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
    logout,
  };
});