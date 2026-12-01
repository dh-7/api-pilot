import { computed, ref } from 'vue';
import { defineStore } from 'pinia';
import { AUTH_TOKEN_STORAGE_KEY } from '@/api/client';
import { fetchAuthStatus, loginWithPassword } from '@/api/auth';
import type { UserRead } from '@/api/types';

export const useAuthStore = defineStore('auth', () => {
  const initialized = ref(false);
  const authEnabled = ref(false);
  const authenticated = ref(false);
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

  function logout(): void {
    token.value = '';
    if (typeof window !== 'undefined') {
      window.localStorage.removeItem(AUTH_TOKEN_STORAGE_KEY);
    }
    if (authEnabled.value) {
      authenticated.value = false;
      user.value = null;
    }
  }

  return {
    initialized,
    authEnabled,
    authenticated,
    user,
    token,
    isSuperadmin,
    bootstrap,
    login,
    logout,
  };
});