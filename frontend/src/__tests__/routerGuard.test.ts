import { afterEach, describe, expect, it, vi } from 'vitest';
import { defineComponent, h } from 'vue';
import { createMemoryHistory, type RouteRecordRaw } from 'vue-router';
import { createPinia, setActivePinia } from 'pinia';
import { apiClient, ApiClientError } from '@/api/client';
import { appRoutes, createAppRouter } from '@/router';
import { useAuthStore } from '@/stores/auth';
import { useProjectStore } from '@/stores/project';

const StubView = defineComponent({
  name: 'StubRouteView',
  render: () => h('div'),
});

function buildStubbedRoutes(records: RouteRecordRaw[]): RouteRecordRaw[] {
  return records.map((rec) => {
    const cloned: RouteRecordRaw = {
      ...rec,
      ...(rec.component ? { component: StubView } : {}),
      ...(rec.children ? { children: buildStubbedRoutes(rec.children) } : {}),
    } as RouteRecordRaw;
    return cloned;
  });
}

function makeUser(isSuperadmin: boolean) {
  return {
    id: isSuperadmin ? 1 : 2,
    username: isSuperadmin ? 'admin' : 'dev',
    email: 'user@example.com',
    is_superadmin: isSuperadmin,
    is_active: true,
    must_change_password: false,
    last_login_at: null,
    created_at: '2026-01-01T00:00:00Z',
  };
}

describe('router navigation guards & project sync (Node memory history)', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('redirects unauthenticated users to /login with redirect query', async () => {
    setActivePinia(createPinia());
    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      data: { auth_enabled: true, authenticated: false, user: null },
    });

    const router = createAppRouter(createMemoryHistory(), buildStubbedRoutes(appRoutes));
    await router.push('/projects/12/cases?page=2');
    await router.isReady();

    expect(router.currentRoute.value.name).toBe('login');
    expect(router.currentRoute.value.query.redirect).toBe('/projects/12/cases?page=2');
  });

  it('blocks protected routes when /auth/status probe fails (Fail-Closed)', async () => {
    setActivePinia(createPinia());
    vi.spyOn(apiClient, 'get').mockRejectedValue(new ApiClientError('Service Unavailable', 503));

    const router = createAppRouter(createMemoryHistory(), buildStubbedRoutes(appRoutes));
    await router.push('/projects');
    await router.isReady();

    const authStore = useAuthStore();
    expect(authStore.bootstrapError).toBe('Service Unavailable');
    expect(router.currentRoute.value.name).toBe('login');
    expect(router.currentRoute.value.query.redirect).toBe('/projects');
  });

  it('redirects authenticated users away from /login to /projects', async () => {
    setActivePinia(createPinia());
    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      data: { auth_enabled: true, authenticated: true, user: makeUser(false) },
    });

    const router = createAppRouter(createMemoryHistory(), buildStubbedRoutes(appRoutes));
    await router.push('/login');
    await router.isReady();

    expect(router.currentRoute.value.path).toBe('/projects');
  });

  it('blocks non-superadmin users from /admin and redirects to /projects', async () => {
    setActivePinia(createPinia());
    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      data: { auth_enabled: true, authenticated: true, user: makeUser(false) },
    });

    const router = createAppRouter(createMemoryHistory(), buildStubbedRoutes(appRoutes));
    await router.push('/admin');
    await router.isReady();

    expect(router.currentRoute.value.path).toBe('/projects');
  });

  it('allows superadmin users to access /admin', async () => {
    setActivePinia(createPinia());
    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      data: { auth_enabled: true, authenticated: true, user: makeUser(true) },
    });

    const router = createAppRouter(createMemoryHistory(), buildStubbedRoutes(appRoutes));
    await router.push('/admin');
    await router.isReady();

    expect(router.currentRoute.value.name).toBe('admin-ops');
    expect(router.currentRoute.value.path).toBe('/admin');
  });

  it('synchronizes projectStore.activeProjectId when entering /projects/:pid/*', async () => {
    setActivePinia(createPinia());
    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      data: { auth_enabled: true, authenticated: true, user: makeUser(false) },
    });

    const router = createAppRouter(createMemoryHistory(), buildStubbedRoutes(appRoutes));
    await router.push('/projects/42/endpoints');
    await router.isReady();

    const projectStore = useProjectStore();
    expect(router.currentRoute.value.name).toBe('project-endpoints');
    expect(projectStore.activeProjectId).toBe(42);
  });

  it('allows navigation when AUTH_ENABLED=false without requiring login', async () => {
    setActivePinia(createPinia());
    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      data: { auth_enabled: false, authenticated: false, user: null },
    });

    const router = createAppRouter(createMemoryHistory(), buildStubbedRoutes(appRoutes));
    await router.push('/admin');
    await router.isReady();

    expect(router.currentRoute.value.name).toBe('admin-ops');
  });

  it('updates document.title when document exists and avoids crash in bare Node', async () => {
    setActivePinia(createPinia());
    vi.spyOn(apiClient, 'get').mockResolvedValue({
      data: { auth_enabled: false, authenticated: false, user: null },
    });

    const fakeDoc = { title: '' };
    vi.stubGlobal('document', fakeDoc);

    const router = createAppRouter(createMemoryHistory(), buildStubbedRoutes(appRoutes));
    await router.push('/settings/llm');
    await router.isReady();

    expect(fakeDoc.title).toContain('全局 LLM 配置中心');
    expect(router.currentRoute.value.name).toBe('llm-settings');
  });
});
