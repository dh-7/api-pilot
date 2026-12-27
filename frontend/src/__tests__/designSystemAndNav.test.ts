import { describe, expect, it, vi } from 'vitest';
import { createPinia, setActivePinia } from 'pinia';
import { apiClient } from '@/api/client';
import type { EnvironmentRead, ProjectRead } from '@/api/types';
import { useTablePage } from '@/composables/useTablePage';
import { useAuthStore } from '@/stores/auth';
import { darkThemeOverrides, lightThemeOverrides } from '@/styles/theme';
import {
  buildCommandItems,
  filterCommandItems,
  groupCommandItems,
} from '@/utils/commandPalette';
import {
  PROJECT_NAV_GROUPS,
  flattenProjectNavItems,
  getVisibleGlobalNavItems,
} from '@/utils/navigation';

const sampleProjects: ProjectRead[] = [
  {
    id: 1,
    name: '电商订单中心',
    description: '核心交易接口回归',
    auto_approve_on_trial_pass: false,
    created_at: '2026-01-01T00:00:00Z',
  },
  {
    id: 2,
    name: '支付网关',
    description: '清结算接口测试',
    auto_approve_on_trial_pass: false,
    created_at: '2026-01-02T00:00:00Z',
  },
];

const sampleEnvs: EnvironmentRead[] = [
  {
    id: 10,
    project_id: 1,
    name: 'staging-shanghai',
    base_url: 'https://staging.example.com',
    global_vars: {},
    secret_vars_masked: {},
    secret_keys: [],
    default_headers: {},
    verify_tls: true,
    service_urls: {},
    auth_config: null,
    auth_profiles: {},
    data_sources: {},
    created_at: '2026-01-01T00:00:00Z',
  },
  {
    id: 11,
    project_id: 1,
    name: 'local-target',
    base_url: 'http://127.0.0.1:8001',
    global_vars: {},
    secret_vars_masked: {},
    secret_keys: [],
    default_headers: {},
    verify_tls: true,
    service_urls: {},
    auth_config: null,
    auth_profiles: {},
    data_sources: {},
    created_at: '2026-01-01T00:00:00Z',
  },
];

describe('navigation lifecycle groups & global visibility', () => {
  it('organizes all 10 project routes into 4 non-overlapping lifecycle groups', () => {
    expect(PROJECT_NAV_GROUPS).toHaveLength(4);
    const flattened = flattenProjectNavItems();
    const keys = flattened.map((item) => item.key);
    expect(new Set(keys).size).toBe(10);
    expect(keys).toEqual([
      'overview',
      'endpoints',
      'cases',
      'debug',
      'data-files',
      'suites',
      'runs',
      'environments',
      'quality-ops',
      'access',
    ]);
  });

  it('filters superadmin-only global navigation items accurately', () => {
    const memberItems = getVisibleGlobalNavItems(false).map((i) => i.key);
    const adminItems = getVisibleGlobalNavItems(true).map((i) => i.key);
    expect(memberItems).toEqual(['projects', 'llm-settings']);
    expect(adminItems).toEqual(['projects', 'llm-settings', 'admin']);
  });
});

describe('commandPalette engine', () => {
  it('builds workspace, environment, action, project, and global commands', () => {
    const items = buildCommandItems({
      activeProjectId: 1,
      activeNavKey: 'endpoints',
      activeEnvId: 10,
      isProjectWorkspace: true,
      isDark: false,
      sidebarCollapsed: false,
      canAccessAdmin: true,
      projects: sampleProjects,
      environments: sampleEnvs,
    });

    const groups = groupCommandItems(items);
    expect(groups.map((g) => g.group)).toEqual([
      'workspace',
      'environments',
      'actions',
      'projects',
      'global',
    ]);

    const currentEnv = items.find((i) => i.id === 'env-10');
    expect(currentEnv?.active).toBe(true);
    expect(currentEnv?.badge).toBe('当前');

    const currentNav = items.find((i) => i.id === 'nav-endpoints');
    expect(currentNav?.active).toBe(true);
  });

  it('omits project-scoped commands when outside a project workspace', () => {
    const items = buildCommandItems({
      activeProjectId: null,
      activeEnvId: null,
      isProjectWorkspace: false,
      isDark: true,
      sidebarCollapsed: false,
      canAccessAdmin: false,
      projects: sampleProjects,
      environments: [],
    });

    expect(items.some((i) => i.group === 'workspace')).toBe(false);
    expect(items.some((i) => i.id === 'act-ai-jobs')).toBe(false);
    expect(items.some((i) => i.id === 'global-admin')).toBe(false);
    expect(items.find((i) => i.id === 'act-theme')?.label).toBe('切换为浅色主题');
  });

  it('matches Chinese labels, English aliases, and multi-token queries case-insensitively', () => {
    const items = buildCommandItems({
      activeProjectId: 1,
      activeNavKey: 'overview',
      activeEnvId: 11,
      isProjectWorkspace: true,
      isDark: false,
      sidebarCollapsed: false,
      canAccessAdmin: true,
      projects: sampleProjects,
      environments: sampleEnvs,
    });

    const debugMatches = filterCommandItems(items, 'postman');
    expect(debugMatches.some((i) => i.id === 'nav-debug')).toBe(true);

    const envMatches = filterCommandItems(items, 'staging example');
    expect(envMatches.map((i) => i.id)).toEqual(['env-10']);

    const projectMatches = filterCommandItems(items, '支付');
    expect(projectMatches.map((i) => i.id)).toEqual(['proj-2']);
  });
});

describe('dual theme overrides completeness', () => {
  it('defines calibrated deep teal-emerald tokens for both light and dark modes', () => {
    expect(lightThemeOverrides.common?.primaryColor).toBe('#0d9488');
    expect(darkThemeOverrides.common?.primaryColor).toBe('#14b8a6');
    expect(lightThemeOverrides.Layout?.siderColor).toBeTruthy();
    expect(darkThemeOverrides.Layout?.siderColor).toBeTruthy();
    expect(lightThemeOverrides.Menu?.itemColorActive).toBeTruthy();
    expect(darkThemeOverrides.Menu?.itemColorActive).toBeTruthy();
    expect(lightThemeOverrides.DataTable?.thColor).toBeTruthy();
    expect(darkThemeOverrides.DataTable?.thColor).toBeTruthy();
    expect(lightThemeOverrides.Input?.color).toBe('#ffffff');
    expect(darkThemeOverrides.Input?.color).toBe('#0e1420');
    expect(darkThemeOverrides.Button?.textColorPrimary).toBe('#ffffff');
  });
});

describe('audit remediation regressions (P0-4, P0-5, P1-15)', () => {
  it('deduplicates concurrent authStore.bootstrap() calls into a single /auth/status request', async () => {
    setActivePinia(createPinia());
    const getSpy = vi.spyOn(apiClient, 'get').mockResolvedValue({
      data: { auth_enabled: true, authenticated: false, user: null },
    });
    const authStore = useAuthStore();
    await Promise.all([authStore.bootstrap(), authStore.bootstrap(), authStore.bootstrap()]);
    expect(getSpy).toHaveBeenCalledTimes(1);
    expect(authStore.initialized).toBe(true);
    getSpy.mockRestore();
  });

  it('clamps page back to last non-empty page when tail page is deleted empty', () => {
    const { pagination, clampPageIfOutOfRange } = useTablePage(20);
    pagination.page = 3;
    expect(clampPageIfOutOfRange(20, 0)).toBe(true);
    expect(pagination.page).toBe(1);
    // total=0 时不回退（真正空项目）
    pagination.page = 1;
    expect(clampPageIfOutOfRange(0, 0)).toBe(false);
    // 有数据时不回退
    pagination.page = 2;
    expect(clampPageIfOutOfRange(40, 20)).toBe(false);
    expect(pagination.page).toBe(2);
  });

  it('restricts commandPalette items to local theme toggle when mustChangePassword is true', () => {
    const items = buildCommandItems({
      activeProjectId: 1,
      activeNavKey: 'cases',
      activeEnvId: 10,
      isProjectWorkspace: true,
      isDark: false,
      sidebarCollapsed: false,
      canAccessAdmin: true,
      mustChangePassword: true,
      projects: sampleProjects,
      environments: sampleEnvs,
    });
    expect(items.map((i) => i.id)).toEqual(['act-theme']);
  });
});
