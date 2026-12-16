import { afterEach, describe, expect, it, vi } from 'vitest';
import { createPinia, setActivePinia } from 'pinia';
import {
  AUTH_TOKEN_STORAGE_KEY,
  ApiClientError,
  apiClient,
  extractApiErrorMessage,
  parseTotalCountHeader,
  resetUnauthorizedGuard,
} from '@/api/client';
import { exchangeOidcCode, getOidcAuthorizeUrl } from '@/api/auth';
import { useAuthStore } from '@/stores/auth';

describe('auth & api client security baseline', () => {
  afterEach(() => {
    resetUnauthorizedGuard();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('extracts FastAPI string and validation array errors cleanly', () => {
    expect(extractApiErrorMessage(new ApiClientError('Denied', 403))).toBe('Denied');
    expect(
      extractApiErrorMessage({
        isAxiosError: true,
        response: {
          data: {
            detail: [{ loc: ['body', 'base_url'], msg: 'Field required' }],
          },
        },
        message: 'Bad Request',
      }),
    ).toBe('body.base_url: Field required');
  });

  it('clears stored token and dispatches apipilot:unauthorized on 401 responses', async () => {
    const store = new Map<string, string>([[AUTH_TOKEN_STORAGE_KEY, 'jwt-old-1']]);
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
    vi.stubGlobal('CustomEvent', class {
      type: string;
      constructor(type: string) {
        this.type = type;
      }
    });

    const adapterSpy = vi.fn().mockRejectedValue({
      isAxiosError: true,
      config: { url: '/api/v1/projects' },
      response: { status: 401, data: { detail: 'Access token has been revoked' } },
      message: 'Unauthorized',
    });

    await expect(
      apiClient.get('/api/v1/projects', { adapter: adapterSpy }),
    ).rejects.toMatchObject({
      status: 401,
      detail: 'Access token has been revoked',
    });

    expect(store.has(AUTH_TOKEN_STORAGE_KEY)).toBe(false);
    expect(dispatched).toEqual(['apipilot:unauthorized']);
  });

  it('calls backend logout revocation and clears auth store state', async () => {
    const store = new Map<string, string>([[AUTH_TOKEN_STORAGE_KEY, 'jwt-active']]);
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
    });
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValue({ data: { logged_out: true } });

    setActivePinia(createPinia());
    const authStore = useAuthStore();
    authStore.authEnabled = true;
    authStore.authenticated = true;
    authStore.setToken('jwt-active');
    authStore.user = {
      id: 1,
      username: 'admin',
      email: 'admin@example.com',
      is_superadmin: true,
      is_active: true,
      must_change_password: true,
      last_login_at: null,
      created_at: '2026-01-01T00:00:00Z',
    };

    await authStore.logout();

    expect(postSpy).toHaveBeenCalledWith('/api/v1/auth/logout');
    expect(authStore.token).toBe('');
    expect(authStore.authenticated).toBe(false);
    expect(authStore.user).toBeNull();
    expect(store.has(AUTH_TOKEN_STORAGE_KEY)).toBe(false);
  });

  it('clearLocalSession wipes auth state without firing /auth/logout', () => {
    const store = new Map<string, string>([[AUTH_TOKEN_STORAGE_KEY, 'jwt-expired']]);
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
    });
    const postSpy = vi.spyOn(apiClient, 'post');

    setActivePinia(createPinia());
    const authStore = useAuthStore();
    authStore.authEnabled = true;
    authStore.authenticated = true;
    authStore.setToken('jwt-expired');

    authStore.clearLocalSession();

    expect(postSpy).not.toHaveBeenCalled();
    expect(authStore.token).toBe('');
    expect(authStore.authenticated).toBe(false);
    expect(authStore.user).toBeNull();
    expect(store.has(AUTH_TOKEN_STORAGE_KEY)).toBe(false);
  });

  it('loginWithToken cleans up token when /auth/me fails', async () => {
    const store = new Map<string, string>();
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
    });
    vi.spyOn(apiClient, 'get').mockRejectedValueOnce(new ApiClientError('Unauthorized', 401));

    setActivePinia(createPinia());
    const authStore = useAuthStore();
    await expect(authStore.loginWithToken('bad-token')).rejects.toThrow('Unauthorized');
    expect(authStore.token).toBe('');
    expect(authStore.authenticated).toBe(false);
    expect(store.has(AUTH_TOKEN_STORAGE_KEY)).toBe(false);
  });

  it('fails closed when /auth/status probe fails and allows retry', async () => {
    vi.spyOn(apiClient, 'get').mockRejectedValueOnce(new ApiClientError('Bad Gateway', 502));
    setActivePinia(createPinia());
    const authStore = useAuthStore();
    await authStore.bootstrap();

    expect(authStore.authEnabled).toBe(true);
    expect(authStore.authenticated).toBe(false);
    expect(authStore.initialized).toBe(false);
    expect(authStore.bootstrapError).toBe('Bad Gateway');
  });

  it('uses redirect=true for OIDC authorize and exchanges one-time oidc_code', async () => {
    expect(getOidcAuthorizeUrl()).toBe('/api/v1/auth/oidc/authorize?redirect=true');
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValueOnce({
      data: { access_token: 'mock-jwt-from-exchange', token_type: 'bearer', expires_in_seconds: 3600 },
    });
    const res = await exchangeOidcCode('one-time-code-xyz');
    expect(postSpy).toHaveBeenCalledWith('/api/v1/auth/oidc/exchange', { code: 'one-time-code-xyz' });
    expect(res.access_token).toBe('mock-jwt-from-exchange');
  });

  it('parses X-Total-Count response header with fallback', () => {
    expect(parseTotalCountHeader({ 'x-total-count': '42' }, 5)).toBe(42);
    expect(parseTotalCountHeader({ 'X-Total-Count': 18 }, 5)).toBe(18);
    expect(parseTotalCountHeader({}, 5)).toBe(5);
  });
});
