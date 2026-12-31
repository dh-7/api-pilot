import { afterEach, describe, expect, it, vi } from 'vitest';
import { createPinia, setActivePinia } from 'pinia';
import type { AxiosAdapter, InternalAxiosRequestConfig } from 'axios';
import {
  AUTH_TOKEN_STORAGE_KEY,
  ApiClientError,
  apiClient,
  isUnauthorizedGuardLocked,
  resetUnauthorizedGuard,
} from '@/api/client';
import { useAiJobsStore } from '@/stores/aiJobs';
import { useAuthStore } from '@/stores/auth';
import { useProjectStore } from '@/stores/project';
import {
  appendQuickDebugHistory,
  clearAllQuickDebugStorage,
  loadQuickDebugHistory,
  loadQuickDebugTabs,
  saveQuickDebugTabs,
  type QuickDebugTabDraft,
} from '@/utils/quickDebugStorage';
import {
  resolveStorage,
  safeGetItem,
  safeRemoveItem,
  safeSetItem,
} from '@/utils/safeStorage';
import { stubWindowStorage } from './setupHelpers';

function stubThrowingStorageProperty(name: 'localStorage' | 'sessionStorage'): () => void {
  const original = Object.getOwnPropertyDescriptor(globalThis, name);
  Object.defineProperty(globalThis, name, {
    configurable: true,
    enumerable: true,
    get() {
      throw new DOMException('blocked', 'SecurityError');
    },
  });
  return () => {
    if (original) {
      Object.defineProperty(globalThis, name, original);
    } else {
      Reflect.deleteProperty(globalThis, name);
    }
  };
}

function makeDraft(): QuickDebugTabDraft {
  return {
    id: 'tab-1',
    title: '调试',
    method: 'GET',
    path: '/ping',
    headers: {},
    query: {},
    cookies: {},
    bodyMode: 'none',
    jsonBodyRaw: '',
    rawBodyRaw: '',
    authProfile: null,
  };
}

describe('R2-D1a 安全存储、Auth Fail-Closed、会话竞态与任务首轮发现重试', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    resetUnauthorizedGuard();
  });

  it('P2-083: Storage getter 抛 SecurityError 时 safeStorage 与各调用方安全降级', () => {
    const restoreLocal = stubThrowingStorageProperty('localStorage');
    const restoreSession = stubThrowingStorageProperty('sessionStorage');
    try {
      expect(resolveStorage('local')).toBeNull();
      expect(resolveStorage('session')).toBeNull();
      expect(safeGetItem('local', 'any-key')).toBeNull();
      expect(safeSetItem('local', 'any-key', 'v')).toBe(false);
      expect(safeRemoveItem('local', 'any-key')).toBe(false);

      expect(() => clearAllQuickDebugStorage()).not.toThrow();
      expect(loadQuickDebugTabs(1)).toEqual([]);
      expect(loadQuickDebugHistory(1)).toEqual([]);
      expect(() => saveQuickDebugTabs(1, [makeDraft()])).not.toThrow();
      expect(() =>
        appendQuickDebugHistory(
          1,
          {
            id: 'hist-1',
            timestamp: '2026-12-31T00:00:00Z',
            method: 'GET',
            path: '/ping',
            status: '200',
            statusCode: 200,
            durationMs: 12,
            authProfile: null,
            draft: makeDraft(),
          },
          [],
        ),
      ).not.toThrow();

      setActivePinia(createPinia());
      const authStore = useAuthStore();
      expect(authStore.token).toBe('');
      expect(() => authStore.setToken('blocked-token')).not.toThrow();
      expect(authStore.token).toBe('blocked-token');

      const projectStore = useProjectStore();
      expect(projectStore.activeProjectId).toBeNull();
      expect(() => projectStore.setActiveProjectId(3)).not.toThrow();
      expect(projectStore.activeProjectId).toBe(3);
      expect(() => projectStore.setActiveEnvId(3, 9)).not.toThrow();
    } finally {
      restoreLocal();
      restoreSession();
    }
  });

  it('P1-67: /auth/status 返回 HTML 字符串时 bootstrap Fail-Closed 且允许重试', async () => {
    const { store } = stubWindowStorage({ [AUTH_TOKEN_STORAGE_KEY]: 'stale-html-token' });
    const getSpy = vi
      .spyOn(apiClient, 'get')
      .mockResolvedValueOnce({ data: '<!doctype html><html><body>gateway</body></html>' })
      .mockResolvedValueOnce({
        data: { auth_enabled: true, authenticated: false, user: null },
      });
    setActivePinia(createPinia());
    const authStore = useAuthStore();

    await authStore.bootstrap();

    expect(authStore.bootstrapError).toBe('认证状态响应格式异常，请稍后重试');
    expect(authStore.authEnabled).toBe(true);
    expect(authStore.authenticated).toBe(false);
    expect(authStore.user).toBeNull();
    expect(authStore.initialized).toBe(false);
    expect(authStore.token).toBe('');
    expect(store.has(AUTH_TOKEN_STORAGE_KEY)).toBe(false);

    // 畸形响应不得卡死后续重试
    await authStore.bootstrap();
    expect(getSpy).toHaveBeenCalledTimes(2);
    expect(authStore.bootstrapError).toBe('');
    expect(authStore.initialized).toBe(true);
  });

  it('P1-67: /auth/status 返回空对象时 bootstrap Fail-Closed 并清除 stale token', async () => {
    const { store } = stubWindowStorage({ [AUTH_TOKEN_STORAGE_KEY]: 'stale-object-token' });
    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({ data: {} });
    setActivePinia(createPinia());
    const authStore = useAuthStore();

    await authStore.bootstrap();

    expect(authStore.bootstrapError).toBe('认证状态响应格式异常，请稍后重试');
    expect(authStore.authenticated).toBe(false);
    expect(authStore.user).toBeNull();
    expect(authStore.initialized).toBe(false);
    expect(authStore.token).toBe('');
    expect(store.has(AUTH_TOKEN_STORAGE_KEY)).toBe(false);
  });

  it('P2-076: bootstrap 返回未认证时清除本地 stale token', async () => {
    const { store } = stubWindowStorage({ [AUTH_TOKEN_STORAGE_KEY]: 'stale-jwt' });
    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      data: { auth_enabled: true, authenticated: false, user: null },
    });
    setActivePinia(createPinia());
    const authStore = useAuthStore();
    expect(authStore.token).toBe('stale-jwt');

    await authStore.bootstrap();

    expect(authStore.authenticated).toBe(false);
    expect(authStore.initialized).toBe(true);
    expect(authStore.token).toBe('');
    expect(store.has(AUTH_TOKEN_STORAGE_KEY)).toBe(false);
  });

  it('P2-076: 旧 token 请求迟到返回 401 时不误清新会话 token 且不派发全局登出事件', async () => {
    resetUnauthorizedGuard();
    const { store, dispatched } = stubWindowStorage({
      [AUTH_TOKEN_STORAGE_KEY]: 'old-token',
    });
    const adapter: AxiosAdapter = async (config: InternalAxiosRequestConfig) => {
      // 请求发出后用户已重新登录并切换到新 token
      store.set(AUTH_TOKEN_STORAGE_KEY, 'new-token');
      throw {
        isAxiosError: true,
        config,
        response: { status: 401, data: { detail: 'Token expired' } },
        message: 'Unauthorized',
      };
    };

    await expect(
      apiClient.get('/api/v1/projects', { adapter }),
    ).rejects.toBeInstanceOf(ApiClientError);

    expect(store.get(AUTH_TOKEN_STORAGE_KEY)).toBe('new-token');
    expect(dispatched).toEqual([]);
    expect(isUnauthorizedGuardLocked()).toBe(false);
  });

  it('P2-084: 首轮任务发现 500 后无活跃任务也按退避重试并在成功后停止', async () => {
    vi.useFakeTimers();
    setActivePinia(createPinia());
    const store = useAiJobsStore();
    const getSpy = vi
      .spyOn(apiClient, 'get')
      .mockRejectedValueOnce(new ApiClientError('Server Error', 500))
      .mockResolvedValueOnce({ data: [] })
      .mockResolvedValue({ data: [] });

    store.bindProject(1);
    await Promise.resolve();
    await Promise.resolve();

    expect(getSpy).toHaveBeenCalledTimes(1);
    expect(store.activeCount).toBe(0);
    expect(store.pollError).toBeNull();
    expect(store.initialDiscoveryDone).toBe(false);

    await vi.advanceTimersByTimeAsync(2900);
    expect(getSpy).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(200);
    expect(getSpy).toHaveBeenCalledTimes(2);
    expect(store.initialDiscoveryDone).toBe(true);

    await vi.advanceTimersByTimeAsync(60000);
    expect(getSpy).toHaveBeenCalledTimes(2);
  });
});
