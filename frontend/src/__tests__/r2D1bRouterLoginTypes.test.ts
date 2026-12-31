import { afterEach, describe, expect, it, vi } from 'vitest';
import { defineComponent, h } from 'vue';
import { createMemoryHistory, type RouteRecordRaw } from 'vue-router';
import { createPinia, setActivePinia } from 'pinia';
import { AUTH_TOKEN_STORAGE_KEY, apiClient } from '@/api/client';
import { appRoutes, createAppRouter } from '@/router';
import { classifyAuthStorageSyncEvent } from '@/App.vue';
import { resolvePostLoginTarget } from '@/views/LoginView.vue';
import type {
  EnvironmentAuthTestRequest,
  MockStubUpdate,
  TestCaseBatchReviewRequest,
  TestCaseBatchReviewResponse,
} from '@/api/types';

type Expect<T extends true> = T;
type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2)
  ? true
  : false;

export type EnvironmentAuthTestRequestHasProfileName = Expect<
  Equal<EnvironmentAuthTestRequest['profile_name'], string | null | undefined>
>;
export type EnvironmentAuthTestRequestDropsLegacyFields = Expect<
  Equal<
    'auth_profiles' extends keyof EnvironmentAuthTestRequest
      ? true
      : 'data_sources' extends keyof EnvironmentAuthTestRequest
        ? true
        : false,
    false
  >
>;
export type BatchReviewRequestTightened = Expect<
  Equal<TestCaseBatchReviewRequest['review_status'], 'approved' | 'rejected'>
>;
export type BatchReviewResponseTightened = Expect<
  Equal<TestCaseBatchReviewResponse['review_status'], 'approved' | 'rejected'>
>;
export type MockStubUpdateNameNonNullable = Expect<
  Equal<MockStubUpdate['name'], string | undefined>
>;
export type MockStubUpdateMethodNonNullable = Expect<
  Equal<MockStubUpdate['method'], string | undefined>
>;
export type MockStubUpdatePathPatternNonNullable = Expect<
  Equal<MockStubUpdate['path_pattern'], string | undefined>
>;
export type MockStubUpdateStatusCodeNonNullable = Expect<
  Equal<MockStubUpdate['status_code'], number | undefined>
>;
export type MockStubUpdateDelayMsNonNullable = Expect<
  Equal<MockStubUpdate['delay_ms'], number | undefined>
>;
export type MockStubUpdateEnabledNonNullable = Expect<
  Equal<MockStubUpdate['enabled'], boolean | undefined>
>;
export type MockStubUpdateMatchQueryNonNullable = Expect<
  Equal<MockStubUpdate['match_query'], Record<string, string> | undefined>
>;
export type MockStubUpdateMatchHeadersNonNullable = Expect<
  Equal<MockStubUpdate['match_headers'], Record<string, string> | undefined>
>;
export type MockStubUpdateResponseHeadersNonNullable = Expect<
  Equal<MockStubUpdate['response_headers'], Record<string, string> | undefined>
>;
export type MockStubUpdateEndpointIdNullable = Expect<
  Equal<MockStubUpdate['endpoint_id'], number | null | undefined>
>;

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

function makeUser(isSuperadmin: boolean, mustChangePassword: boolean) {
  return {
    id: isSuperadmin ? 1 : 2,
    username: isSuperadmin ? 'admin' : 'dev',
    email: 'user@example.com',
    is_superadmin: isSuperadmin,
    is_active: true,
    must_change_password: mustChangePassword,
    last_login_at: null,
    created_at: '2026-01-01T00:00:00Z',
  };
}

function seedAuthStatus(user: ReturnType<typeof makeUser> | null): void {
  vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
    data: { auth_enabled: true, authenticated: user !== null, user },
  });
}

describe('R2-D1b P2-076 跨 Tab token 替换同步', () => {
  it('classifyAuthStorageSyncEvent 区分 resync / logout / ignore', () => {
    const context = { authEnabled: true, currentToken: 'token-old' };

    expect(
      classifyAuthStorageSyncEvent(
        { key: AUTH_TOKEN_STORAGE_KEY, newValue: 'token-new' },
        context,
      ),
    ).toBe('resync');
    expect(
      classifyAuthStorageSyncEvent(
        { key: AUTH_TOKEN_STORAGE_KEY, newValue: 'token-old' },
        context,
      ),
    ).toBe('ignore');
    expect(
      classifyAuthStorageSyncEvent({ key: AUTH_TOKEN_STORAGE_KEY, newValue: null }, context),
    ).toBe('logout');
    expect(
      classifyAuthStorageSyncEvent({ key: AUTH_TOKEN_STORAGE_KEY, newValue: '' }, context),
    ).toBe('logout');
    expect(classifyAuthStorageSyncEvent({ key: null, newValue: null }, context)).toBe('logout');
    expect(
      classifyAuthStorageSyncEvent({ key: 'apipilot_theme_dark', newValue: 'dark' }, context),
    ).toBe('ignore');
    expect(
      classifyAuthStorageSyncEvent(
        { key: AUTH_TOKEN_STORAGE_KEY, newValue: 'token-new' },
        { ...context, authEnabled: false },
      ),
    ).toBe('ignore');
    expect(
      classifyAuthStorageSyncEvent(
        { key: AUTH_TOKEN_STORAGE_KEY, newValue: 'token-new' },
        { ...context, sameStorageArea: false },
      ),
    ).toBe('ignore');
  });
});

describe('R2-D1b P2-077 强制改密路由门禁', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('must_change_password 用户访问 /projects/1/cases 被重定向到 /projects?forcePasswordChange=1', async () => {
    setActivePinia(createPinia());
    seedAuthStatus(makeUser(false, true));

    const router = createAppRouter(createMemoryHistory(), buildStubbedRoutes(appRoutes));
    await router.push('/projects/1/cases?page=2');
    await router.isReady();

    expect(router.currentRoute.value.path).toBe('/projects');
    expect(router.currentRoute.value.query.forcePasswordChange).toBe('1');
  });

  it('must_change_password 超管访问 /admin 被重定向，而 /projects 白名单直接放行不循环', async () => {
    setActivePinia(createPinia());
    seedAuthStatus(makeUser(true, true));

    const adminRouter = createAppRouter(createMemoryHistory(), buildStubbedRoutes(appRoutes));
    await adminRouter.push('/admin');
    await adminRouter.isReady();

    expect(adminRouter.currentRoute.value.path).toBe('/projects');
    expect(adminRouter.currentRoute.value.query.forcePasswordChange).toBe('1');

    setActivePinia(createPinia());
    seedAuthStatus(makeUser(false, true));

    const projectsRouter = createAppRouter(createMemoryHistory(), buildStubbedRoutes(appRoutes));
    await projectsRouter.push('/projects');
    await projectsRouter.isReady();

    expect(projectsRouter.currentRoute.value.name).toBe('projects');
    expect(projectsRouter.currentRoute.value.query.forcePasswordChange).toBeUndefined();

    await projectsRouter.push('/projects?forcePasswordChange=1');
    expect(projectsRouter.currentRoute.value.path).toBe('/projects');
    expect(projectsRouter.currentRoute.value.query.forcePasswordChange).toBe('1');
  });
});

describe('R2-D1b P2-086 登录落脚与强制改密引导', () => {
  it('resolvePostLoginTarget 在 must_change_password=true 时丢弃受保护深链 redirect', () => {
    expect(
      resolvePostLoginTarget({ must_change_password: true }, '/projects/1/cases?page=2'),
    ).toEqual({
      path: '/projects',
      query: { forcePasswordChange: '1' },
    });
    expect(resolvePostLoginTarget({ must_change_password: true }, '/admin')).toEqual({
      path: '/projects',
      query: { forcePasswordChange: '1' },
    });
  });

  it('resolvePostLoginTarget 普通账号保留安全站内深链并拦截开放重定向', () => {
    expect(
      resolvePostLoginTarget({ must_change_password: false }, '/projects/1/cases?page=2'),
    ).toBe('/projects/1/cases?page=2');
    expect(resolvePostLoginTarget({ must_change_password: true }, '//evil.example/x')).toEqual({
      path: '/projects',
      query: { forcePasswordChange: '1' },
    });
    expect(resolvePostLoginTarget({ must_change_password: false }, '//evil.example/x')).toBe(
      '/projects',
    );
    expect(resolvePostLoginTarget({ must_change_password: false }, 'https://evil.example')).toBe(
      '/projects',
    );
    expect(resolvePostLoginTarget(null, undefined)).toBe('/projects');
  });
});

describe('R2-D1b P2-080 前后端类型契约对齐', () => {
  it('EnvironmentAuthTestRequest 接受 profile_name 且不再接受后端忽略字段', () => {
    const payload: EnvironmentAuthTestRequest = {
      env_id: 3,
      profile_name: 'admin-slot',
      auth_config: null,
    };
    expect(payload.profile_name).toBe('admin-slot');
  });

  it('TestCaseBatchReviewRequest/Response 与 MockStubUpdate 契约在编译期成立', () => {
    const reviewRequest: TestCaseBatchReviewRequest = {
      case_ids: [1, 2],
      review_status: 'approved',
    };
    const reviewResponse: TestCaseBatchReviewResponse = {
      updated: 2,
      review_status: 'rejected',
      case_ids: [1, 2],
    };
    const mockUpdate: MockStubUpdate = {
      endpoint_id: null,
      name: 'stub',
      method: 'GET',
      path_pattern: '/orders',
      status_code: 200,
      delay_ms: 20,
      enabled: false,
      match_query: {},
      match_headers: {},
      response_headers: {},
      response_body: null,
    };

    expect(reviewRequest.review_status).toBe('approved');
    expect(reviewResponse.review_status).toBe('rejected');
    expect(mockUpdate.enabled).toBe(false);
  });
});
