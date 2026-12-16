import { afterEach, describe, expect, it, vi } from 'vitest';
import { createPinia, setActivePinia } from 'pinia';
import type { AxiosAdapter, InternalAxiosRequestConfig } from 'axios';
import {
  AUTH_TOKEN_STORAGE_KEY,
  ApiClientError,
  apiClient,
  extractApiErrorMessage,
  isUnauthorizedGuardLocked,
  parseTotalCountHeader,
  resetUnauthorizedGuard,
} from '@/api/client';
import { useAuthStore } from '@/stores/auth';

function stubWindowStorage(initial: Record<string, string> = {}) {
  const store = new Map<string, string>(Object.entries(initial));
  const dispatched: string[] = [];
  vi.stubGlobal('window', {
    localStorage: {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => {
        store.set(k, v);
      },
      removeItem: (k: string) => {
        store.delete(k);
      },
    },
    dispatchEvent: (ev: { type: string }) => {
      dispatched.push(ev.type);
      return true;
    },
  });
  vi.stubGlobal(
    'CustomEvent',
    class {
      type: string;
      constructor(type: string) {
        this.type = type;
      }
    },
  );
  return { store, dispatched };
}

describe('apiClient 401 guard resilience & auth logout sequencing', () => {
  afterEach(() => {
    resetUnauthorizedGuard();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('deduplicates 5 concurrent 401 responses into a single apipilot:unauthorized event', async () => {
    const { store, dispatched } = stubWindowStorage({
      [AUTH_TOKEN_STORAGE_KEY]: 'jwt-stale-token',
    });
    const adapter: AxiosAdapter = async (config: InternalAxiosRequestConfig) => {
      throw {
        isAxiosError: true,
        config,
        response: { status: 401, data: { detail: 'Token expired' } },
        message: 'Unauthorized',
      };
    };

    const results = await Promise.allSettled([
      apiClient.get('/api/v1/projects', { adapter }),
      apiClient.get('/api/v1/projects/1/cases', { adapter }),
      apiClient.get('/api/v1/projects/1/suites', { adapter }),
      apiClient.get('/api/v1/projects/1/runs', { adapter }),
      apiClient.get('/api/v1/projects/1/endpoints', { adapter }),
    ]);

    expect(results.every((r) => r.status === 'rejected')).toBe(true);
    expect(dispatched).toEqual(['apipilot:unauthorized']);
    expect(store.has(AUTH_TOKEN_STORAGE_KEY)).toBe(false);
    expect(isUnauthorizedGuardLocked()).toBe(true);
  });

  it('does not dispatch apipilot:unauthorized for /auth/login, /auth/status, or /auth/logout 401s', async () => {
    const { store, dispatched } = stubWindowStorage({
      [AUTH_TOKEN_STORAGE_KEY]: 'jwt-keep',
    });
    const adapter: AxiosAdapter = async (config: InternalAxiosRequestConfig) => {
      throw {
        isAxiosError: true,
        config,
        response: { status: 401, data: { detail: 'Invalid credentials' } },
        message: 'Unauthorized',
      };
    };

    for (const url of [
      '/api/v1/auth/login',
      '/api/v1/auth/status',
      '/api/v1/auth/logout',
      '/api/v1/auth/oidc/exchange',
    ]) {
      await expect(apiClient.post(url, {}, { adapter })).rejects.toBeInstanceOf(ApiClientError);
    }
    expect(dispatched).toEqual([]);
    expect(store.get(AUTH_TOKEN_STORAGE_KEY)).toBe('jwt-keep');
    expect(isUnauthorizedGuardLocked()).toBe(false);
  });

  it('unlocks unauthorized guard when request interceptor attaches fresh Bearer token or setToken runs', async () => {
    const { store, dispatched } = stubWindowStorage({
      [AUTH_TOKEN_STORAGE_KEY]: 'jwt-old',
    });
    const fail401: AxiosAdapter = async (config: InternalAxiosRequestConfig) => {
      throw {
        isAxiosError: true,
        config,
        response: { status: 401, data: { detail: 'Expired' } },
        message: 'Unauthorized',
      };
    };

    await expect(apiClient.get('/api/v1/projects', { adapter: fail401 })).rejects.toBeInstanceOf(
      ApiClientError,
    );
    expect(isUnauthorizedGuardLocked()).toBe(true);
    expect(dispatched).toHaveLength(1);

    setActivePinia(createPinia());
    const authStore = useAuthStore();
    authStore.setToken('jwt-new-login');
    expect(isUnauthorizedGuardLocked()).toBe(false);
    expect(store.get(AUTH_TOKEN_STORAGE_KEY)).toBe('jwt-new-login');

    // 再发一次 401 应当能够再次正常触发 1 次事件
    await expect(apiClient.get('/api/v1/projects', { adapter: fail401 })).rejects.toBeInstanceOf(
      ApiClientError,
    );
    expect(dispatched).toHaveLength(2);
  });

  it('sends Authorization Bearer token during active logout before clearing local storage', async () => {
    const { store } = stubWindowStorage({
      [AUTH_TOKEN_STORAGE_KEY]: 'jwt-valid-to-revoke',
    });
    let capturedAuthHeader = '';
    const adapter: AxiosAdapter = async (config: InternalAxiosRequestConfig) => {
      capturedAuthHeader = String(config.headers?.Authorization ?? '');
      return {
        data: { logged_out: true },
        status: 200,
        statusText: 'OK',
        headers: {},
        config,
      };
    };
    const origAdapter = apiClient.defaults.adapter;
    apiClient.defaults.adapter = adapter;

    try {
      setActivePinia(createPinia());
      const authStore = useAuthStore();
      authStore.authEnabled = true;
      authStore.authenticated = true;
      authStore.setToken('jwt-valid-to-revoke');

      await authStore.logout();

      expect(capturedAuthHeader).toBe('Bearer jwt-valid-to-revoke');
      expect(authStore.token).toBe('');
      expect(authStore.authenticated).toBe(false);
      expect(store.has(AUTH_TOKEN_STORAGE_KEY)).toBe(false);
    } finally {
      apiClient.defaults.adapter = origAdapter;
    }
  });

  it('clears local session cleanly even when server /auth/logout fails', async () => {
    const { store } = stubWindowStorage({
      [AUTH_TOKEN_STORAGE_KEY]: 'jwt-broken',
    });
    vi.spyOn(apiClient, 'post').mockRejectedValueOnce(new ApiClientError('Gateway timeout', 504));

    setActivePinia(createPinia());
    const authStore = useAuthStore();
    authStore.authEnabled = true;
    authStore.authenticated = true;
    authStore.setToken('jwt-broken');

    await authStore.logout();

    expect(authStore.token).toBe('');
    expect(authStore.authenticated).toBe(false);
    expect(store.has(AUTH_TOKEN_STORAGE_KEY)).toBe(false);
  });

  it('attaches Bearer token from localStorage automatically and preserves explicit Authorization header', async () => {
    stubWindowStorage({ [AUTH_TOKEN_STORAGE_KEY]: 'jwt-auto' });
    let seenAuth1 = '';
    let seenAuth2 = '';
    const adapter1: AxiosAdapter = async (config) => {
      seenAuth1 = String(config.headers?.Authorization ?? '');
      return { data: {}, status: 200, statusText: 'OK', headers: {}, config };
    };
    const adapter2: AxiosAdapter = async (config) => {
      seenAuth2 = String(config.headers?.Authorization ?? '');
      return { data: {}, status: 200, statusText: 'OK', headers: {}, config };
    };

    await apiClient.get('/api/v1/projects', { adapter: adapter1 });
    await apiClient.get('/api/v1/projects', {
      adapter: adapter2,
      headers: { Authorization: 'Bearer custom-override' },
    });

    expect(seenAuth1).toBe('Bearer jwt-auto');
    expect(seenAuth2).toBe('Bearer custom-override');
  });

  it('extractApiErrorMessage handles all error shapes cleanly', () => {
    expect(extractApiErrorMessage(new ApiClientError('Forbidden', 403))).toBe('Forbidden');
    expect(
      extractApiErrorMessage({
        isAxiosError: true,
        response: { data: { detail: 'Explicit backend detail' } },
        message: 'Request failed',
      }),
    ).toBe('Explicit backend detail');
    expect(
      extractApiErrorMessage({
        isAxiosError: true,
        response: { data: { detail: [{ msg: 'Invalid value' }] } },
        message: 'Validation failed',
      }),
    ).toBe('Invalid value');
    expect(extractApiErrorMessage(new Error('Plain JS error'))).toBe('Plain JS error');
    expect(extractApiErrorMessage(42)).toBe('请求发生未知错误');
  });

  it('parseTotalCountHeader ignores negative or non-numeric values and falls back', () => {
    expect(parseTotalCountHeader({ 'x-total-count': '-5' }, 12)).toBe(12);
    expect(parseTotalCountHeader({ 'x-total-count': 'abc' }, 7)).toBe(7);
    expect(parseTotalCountHeader({ 'X-Total-Count': ' 99 ' }, 0)).toBe(99);
    expect(parseTotalCountHeader(null, -3)).toBe(0);
  });
});
