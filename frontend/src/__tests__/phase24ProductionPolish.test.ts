import { afterEach, describe, expect, it, vi } from 'vitest';
import { createPinia, setActivePinia } from 'pinia';
import { classifyAuthStorageSyncEvent } from '@/App.vue';
import { AUTH_TOKEN_STORAGE_KEY, apiClient, ApiClientError } from '@/api/client';
import { exportEnvironmentsYaml } from '@/api/environments';
import { exportProjectBundle } from '@/api/projects';
import type { AiGenerationJobRead } from '@/api/types';
import { useAiJobsStore } from '@/stores/aiJobs';
import { useProjectStore } from '@/stores/project';
import {
  clearAllQuickDebugStorage,
  sanitizeDraftForSession,
  type QuickDebugTabDraft,
} from '@/utils/quickDebugStorage';

function makeJob(overrides: Partial<AiGenerationJobRead> = {}): AiGenerationJobRead {
  return {
    id: 1,
    project_id: 10,
    job_type: 'endpoint',
    title: 'POST /orders',
    status: 'running',
    current_stage: 'generating',
    stage_message: '生成中...',
    progress_completed: 0,
    progress_total: 1,
    request_payload: {},
    result_summary: {},
    created_at: '2026-12-25T00:00:00Z',
    updated_at: '2026-12-25T00:00:00Z',
    ...overrides,
  };
}

function createMemoryStorage(): Storage {
  const data = new Map<string, string>();
  return {
    get length() {
      return data.size;
    },
    clear() {
      data.clear();
    },
    getItem(key: string) {
      return data.has(key) ? (data.get(key) ?? null) : null;
    },
    key(index: number) {
      return Array.from(data.keys())[index] ?? null;
    },
    removeItem(key: string) {
      data.delete(key);
    },
    setItem(key: string, value: string) {
      data.set(key, String(value));
    },
  };
}

describe('Phase 24 frontend production polish', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    if (typeof sessionStorage !== 'undefined') sessionStorage.clear();
    if (typeof localStorage !== 'undefined') localStorage.clear();
    vi.unstubAllGlobals();
  });

  it('projectStore.resetAll clears projects, activeProjectId, and environments', () => {
    const mockLocal = createMemoryStorage();
    vi.stubGlobal('localStorage', mockLocal);
    setActivePinia(createPinia());
    const store = useProjectStore();
    store.projects = [
      { id: 1, name: 'Demo', description: '', auto_approve_on_trial_pass: false, created_at: '' },
    ];
    store.setActiveProjectId(1);
    store.setActiveEnvId(1, 5);
    expect(mockLocal.getItem('apipilot_active_project_id')).toBe('1');

    store.resetAll();
    expect(store.projects).toEqual([]);
    expect(store.activeProjectId).toBeNull();
    expect(mockLocal.getItem('apipilot_active_project_id')).toBeNull();
  });

  it('clearAllQuickDebugStorage deletes every prefixed key without skipping indices', () => {
    const mockSession = createMemoryStorage();
    vi.stubGlobal('sessionStorage', mockSession);
    mockSession.setItem('apipilot_quick_debug_tabs_1', '[]');
    mockSession.setItem('apipilot_quick_debug_history_1', '[]');
    mockSession.setItem('apipilot_quick_debug_tabs_2', '[]');
    mockSession.setItem('other_app_key', 'keep');

    clearAllQuickDebugStorage();
    expect(mockSession.getItem('apipilot_quick_debug_tabs_1')).toBeNull();
    expect(mockSession.getItem('apipilot_quick_debug_history_1')).toBeNull();
    expect(mockSession.getItem('apipilot_quick_debug_tabs_2')).toBeNull();
    expect(mockSession.getItem('other_app_key')).toBe('keep');
  });

  it('sanitizes mixed template rawBody, session cookies, and redis AUTH args while preserving legacy contract', () => {
    const baseDraft: QuickDebugTabDraft = {
      id: 't1',
      title: '调试',
      method: 'POST',
      path: '/login',
      headers: {},
      query: {},
      cookies: { JSESSIONID: 'sess-xyz', lang: 'zh', auth_token: 'raw-tok' },
      bodyMode: 'raw',
      jsonBodyRaw: '{"token":"{{t}}","password":"realpwd",',
      rawBodyRaw: 'token={{t}}&password=realpwd',
      authProfile: null,
      dataChecks: [
        {
          id: 'dc1',
          type: 'redis_cmd',
          source: 'default',
          target: 'default',
          redis_cmd: 'AUTH',
          redis_args: ['AUTH', 'my-redis-secret-value'],
        } as never,
      ],
    };

    const mixed = sanitizeDraftForSession(baseDraft);
    expect(mixed.rawBodyRaw).toBe('token={{t}}&password=***');
    expect(mixed.jsonBodyRaw).toContain('"token":"{{t}}"');
    expect(mixed.jsonBodyRaw).toContain('"password":"***"');
    expect(mixed.cookies.JSESSIONID).toBe('');
    expect(mixed.cookies.auth_token).toBe('');
    expect(mixed.cookies.lang).toBe('zh');
    expect(mixed.dataChecks?.[0]?.redis_args).toEqual(['AUTH', '']);

    // 无 {{ 占位符时保持清空契约
    const noPlaceholder = sanitizeDraftForSession({
      ...baseDraft,
      rawBodyRaw: 'password=dummy',
    });
    expect(noPlaceholder.rawBodyRaw).toBe('');
  });

  it('exports default to mask_secrets=true on both bundle and environment API helpers', async () => {
    const getSpy = vi.spyOn(apiClient, 'get').mockResolvedValue({ data: 'ok: true' });
    await exportProjectBundle(42);
    await exportEnvironmentsYaml(42);
    expect(getSpy).toHaveBeenNthCalledWith(
      1,
      '/api/v1/projects/42/export-bundle',
      expect.objectContaining({ params: { mask_secrets: true } }),
    );
    expect(getSpy).toHaveBeenNthCalledWith(
      2,
      '/api/v1/projects/42/environments/export-yaml',
      expect.objectContaining({ params: { mask_secrets: true } }),
    );
  });

  it('useAiJobsStore prevents overlapping in-flight refreshJobs requests', async () => {
    setActivePinia(createPinia());
    const store = useAiJobsStore();
    store.activeProjectId = 10;

    let resolveReq: ((val: { data: AiGenerationJobRead[] }) => void) | null = null;
    const getSpy = vi.spyOn(apiClient, 'get').mockImplementation(
      () =>
        new Promise((resolve) => {
          resolveReq = resolve as (val: { data: AiGenerationJobRead[] }) => void;
        }) as never,
    );

    const p1 = store.refreshJobs();
    const p2 = store.refreshJobs();
    expect(getSpy).toHaveBeenCalledTimes(1);
    resolveReq!({ data: [] });
    await Promise.all([p1, p2]);
  });

  it('clearAllQuickDebugStorage is safe without sessionStorage and production auth sync classifies logout/resync/ignore', () => {
    const origDesc = Object.getOwnPropertyDescriptor(globalThis, 'sessionStorage');
    Object.defineProperty(globalThis, 'sessionStorage', { value: undefined, configurable: true });
    try {
      expect(() => clearAllQuickDebugStorage()).not.toThrow();
    } finally {
      if (origDesc) {
        Object.defineProperty(globalThis, 'sessionStorage', origDesc);
      }
    }

    // 直接验证 App.vue handleStorageEvent 共用的生产函数：清空 token/整库登出、令牌替换重同步、其余忽略
    const authContext = { authEnabled: true, currentToken: 'token-current' };
    expect(
      classifyAuthStorageSyncEvent(
        { key: AUTH_TOKEN_STORAGE_KEY, newValue: null },
        authContext,
      ),
    ).toBe('logout');
    expect(
      classifyAuthStorageSyncEvent({ key: AUTH_TOKEN_STORAGE_KEY, newValue: '' }, authContext),
    ).toBe('logout');
    expect(classifyAuthStorageSyncEvent({ key: null, newValue: null }, authContext)).toBe(
      'logout',
    );
    expect(
      classifyAuthStorageSyncEvent(
        { key: AUTH_TOKEN_STORAGE_KEY, newValue: 'token-replaced' },
        authContext,
      ),
    ).toBe('resync');
    expect(
      classifyAuthStorageSyncEvent(
        { key: AUTH_TOKEN_STORAGE_KEY, newValue: 'token-current' },
        authContext,
      ),
    ).toBe('ignore');
    expect(
      classifyAuthStorageSyncEvent({ key: 'apipilot_theme_dark', newValue: null }, authContext),
    ).toBe('ignore');
    expect(
      classifyAuthStorageSyncEvent(
        { key: AUTH_TOKEN_STORAGE_KEY, newValue: null },
        { ...authContext, authEnabled: false },
      ),
    ).toBe('ignore');
    expect(
      classifyAuthStorageSyncEvent(
        { key: AUTH_TOKEN_STORAGE_KEY, newValue: 'token-replaced' },
        { ...authContext, sameStorageArea: false },
      ),
    ).toBe('ignore');
  });

  it('useAiJobsStore stops polling immediately on ApiClientError 403', async () => {
    vi.useFakeTimers();
    setActivePinia(createPinia());
    const store = useAiJobsStore();
    store.upsertJob(makeJob({ id: 1, project_id: 10, status: 'running' }));
    store.activeProjectId = 10;

    const getSpy = vi
      .spyOn(apiClient, 'get')
      .mockRejectedValue(new ApiClientError('Forbidden', 403));

    await store.refreshJobs();
    expect(getSpy).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(10000);
    expect(getSpy).toHaveBeenCalledTimes(1);
  });

  it('useAiJobsStore backs off and trips circuit breaker after 5 consecutive 5xx errors', async () => {
    vi.useFakeTimers();
    setActivePinia(createPinia());
    const store = useAiJobsStore();
    store.activeProjectId = 10;
    store.upsertJob(makeJob({ id: 2, project_id: 10, status: 'running' }));

    const getSpy = vi
      .spyOn(apiClient, 'get')
      .mockRejectedValue(new ApiClientError('Server Error', 500));

    await store.refreshJobs(); // fail 1 -> next 3000ms
    await vi.advanceTimersByTimeAsync(2900);
    expect(getSpy).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(200); // fail 2 -> next 6000ms
    expect(getSpy).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(6100); // fail 3 -> next 12000ms
    expect(getSpy).toHaveBeenCalledTimes(3);
    await vi.advanceTimersByTimeAsync(12100); // fail 4 -> next 30000ms
    expect(getSpy).toHaveBeenCalledTimes(4);
    await vi.advanceTimersByTimeAsync(30100); // fail 5 -> trip
    expect(getSpy).toHaveBeenCalledTimes(5);
    expect(store.pollError).toBeTruthy();

    // 熔断后不再自动轮询
    await vi.advanceTimersByTimeAsync(60000);
    expect(getSpy).toHaveBeenCalledTimes(5);

    // 重新打开抽屉可自动恢复轮询
    getSpy.mockResolvedValueOnce({ data: [makeJob({ id: 2, project_id: 10, status: 'completed' })] });
    store.openDrawer();
    await vi.advanceTimersByTimeAsync(10);
    expect(store.pollError).toBeNull();
    expect(getSpy).toHaveBeenCalledTimes(6);
  });
});
