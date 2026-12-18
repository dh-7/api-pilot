import { afterEach, describe, expect, it, vi } from 'vitest';
import { createPinia, setActivePinia } from 'pinia';
import { ApiClientError, apiClient } from '@/api/client';
import {
  captureGlobalError,
  clearGlobalError,
  resetGlobalErrorBoundary,
  shouldIgnoreGlobalError,
  useGlobalErrorBoundary,
} from '@/composables/useGlobalErrorBoundary';
import { useAppStore } from '@/stores/app';
import { useProjectStore } from '@/stores/project';

function stubWindowStorage(initial: Record<string, string> = {}) {
  const store = new Map<string, string>(Object.entries(initial));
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
  return store;
}

describe('useGlobalErrorBoundary, useAppStore & useProjectStore', () => {
  afterEach(() => {
    resetGlobalErrorBoundary();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('captures unexpected runtime errors, masks secrets, and clears cleanly', () => {
    const { fatalError, errorCount } = useGlobalErrorBoundary();
    expect(fatalError.value).toBeNull();

    const captured = captureGlobalError(
      new Error('Crash with Bearer secret.jwt.token and sk-secretvalue1234'),
      'render',
    );
    expect(captured).toBe(true);
    expect(errorCount.value).toBe(1);
    expect(fatalError.value?.source).toBe('render');
    expect(fatalError.value?.message).toContain('Bearer ***');
    expect(fatalError.value?.message).toContain('sk-***');
    expect(fatalError.value?.message).not.toContain('secret.jwt.token');

    clearGlobalError();
    expect(fatalError.value).toBeNull();
    expect(errorCount.value).toBe(1);
  });

  it('ignores ApiClientError and canceled/aborted request errors', () => {
    const { fatalError, errorCount } = useGlobalErrorBoundary();
    expect(shouldIgnoreGlobalError(new ApiClientError('Bad Request', 400))).toBe(true);
    expect(shouldIgnoreGlobalError({ code: 'ERR_CANCELED' })).toBe(true);
    expect(shouldIgnoreGlobalError({ name: 'AbortError' })).toBe(true);

    expect(captureGlobalError(new ApiClientError('Handled locally', 422))).toBe(false);
    expect(captureGlobalError({ code: 'ERR_CANCELED' })).toBe(false);
    expect(fatalError.value).toBeNull();
    expect(errorCount.value).toBe(0);
  });

  it('truncates overly long fatal error messages to 240 chars plus ellipsis', () => {
    const longMsg = 'X'.repeat(400);
    captureGlobalError(new Error(longMsg), 'unhandledrejection');
    const { fatalError } = useGlobalErrorBoundary();
    expect(fatalError.value?.message.length).toBe(243);
    expect(fatalError.value?.message.endsWith('...')).toBe(true);
  });

  it('persists theme and sidebar collapse state in useAppStore', () => {
    const store = stubWindowStorage({ apipilot_theme_dark: 'true' });
    setActivePinia(createPinia());
    const appStore = useAppStore();

    expect(appStore.isDark).toBe(true);
    appStore.toggleTheme();
    expect(appStore.isDark).toBe(false);
    expect(store.get('apipilot_theme_dark')).toBe('false');

    appStore.setSidebarCollapsed(true);
    expect(appStore.sidebarCollapsed).toBe(true);
    expect(store.get('apipilot_sidebar_collapsed')).toBe('true');
  });

  it('handles refreshHealth success and failure cleanly in useAppStore', async () => {
    setActivePinia(createPinia());
    const appStore = useAppStore();
    vi.spyOn(apiClient, 'get')
      .mockResolvedValueOnce({
        data: { status: 'ok', app: 'ApiPilot', env: 'dev', llm_mode: 'mock' },
      })
      .mockRejectedValueOnce(new Error('Connection refused'));

    await appStore.refreshHealth();
    expect(appStore.health?.status).toBe('ok');
    expect(appStore.healthError).toBeNull();

    await appStore.refreshHealth();
    expect(appStore.health).toBeNull();
    expect(appStore.healthError).toBe('Connection refused');
  });

  it('switches and clears activeProjectId with storage persistence in useProjectStore', () => {
    const store = stubWindowStorage({ apipilot_active_project_id: '7' });
    setActivePinia(createPinia());
    const projectStore = useProjectStore();

    expect(projectStore.activeProjectId).toBe(7);
    projectStore.setActiveProjectId(15);
    expect(projectStore.activeProjectId).toBe(15);
    expect(store.get('apipilot_active_project_id')).toBe('15');

    projectStore.setActiveProjectId(null);
    expect(projectStore.activeProjectId).toBeNull();
    expect(store.has('apipilot_active_project_id')).toBe(false);
  });

  it('computes activeProject from loaded projects and records loadErrors', async () => {
    setActivePinia(createPinia());
    const projectStore = useProjectStore();
    vi.spyOn(apiClient, 'get')
      .mockResolvedValueOnce({
        data: [
          {
            id: 5,
            name: 'Orders API',
            description: 'demo',
            auto_approve_on_trial_pass: false,
            created_at: '2026-01-01T00:00:00Z',
          },
        ],
      })
      .mockRejectedValueOnce(new Error('Load projects failed'));

    await projectStore.loadProjects();
    projectStore.setActiveProjectId(5);
    expect(projectStore.activeProject?.name).toBe('Orders API');

    await projectStore.loadProjects();
    expect(projectStore.loadError).toBe('Load projects failed');
  });

  it('clears stale activeProjectId from localStorage when missing in loaded projects', async () => {
    const store = stubWindowStorage({ apipilot_active_project_id: '99' });
    setActivePinia(createPinia());
    const projectStore = useProjectStore();
    expect(projectStore.activeProjectId).toBe(99);

    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      data: [
        {
          id: 1,
          name: 'Demo',
          description: '',
          auto_approve_on_trial_pass: false,
          created_at: '2026-01-01T00:00:00Z',
        },
      ],
    });

    await projectStore.loadProjects();
    expect(projectStore.activeProjectId).toBeNull();
    expect(store.has('apipilot_active_project_id')).toBe(false);
  });

  it('works safely in bare Node environment without global window or localStorage', () => {
    setActivePinia(createPinia());
    const appStore = useAppStore();
    const projectStore = useProjectStore();

    appStore.toggleTheme();
    projectStore.setActiveProjectId(9);
    expect(appStore.isDark).toBe(true);
    expect(projectStore.activeProjectId).toBe(9);
  });
});
