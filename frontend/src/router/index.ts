import {
  createMemoryHistory,
  createRouter,
  createWebHistory,
  type RouteRecordRaw,
  type Router,
  type RouterHistory,
} from 'vue-router';
import { translate } from '@/locales';
import { useAuthStore } from '@/stores/auth';
import { useProjectStore } from '@/stores/project';

declare module 'vue-router' {
  interface RouteMeta {
    title?: string;
    titleKey?: string;
    requiresProject?: boolean;
    navKey?: string;
    public?: boolean;
    requiresSuperadmin?: boolean;
  }
}

export const appRoutes: RouteRecordRaw[] = [
  {
    path: '/',
    redirect: '/projects',
  },
  {
    path: '/login',
    name: 'login',
    component: () => import('@/views/LoginView.vue'),
    meta: {
      title: '登录',
      titleKey: 'routes.login',
      requiresProject: false,
      public: true,
    },
  },
  {
    path: '/projects',
    name: 'projects',
    component: () => import('@/views/ProjectsView.vue'),
    meta: {
      title: '项目广场',
      titleKey: 'routes.projects',
      requiresProject: false,
      navKey: 'projects',
    },
  },
  {
    path: '/projects/:pid',
    redirect: (to) => `/projects/${String(to.params.pid)}/overview`,
  },
  {
    path: '/projects/:pid/overview',
    name: 'project-overview',
    component: () => import('@/views/ProjectOverviewView.vue'),
    meta: {
      title: '项目概览',
      titleKey: 'routes.overview',
      requiresProject: true,
      navKey: 'overview',
    },
  },
  {
    path: '/projects/:pid/endpoints',
    name: 'project-endpoints',
    component: () => import('@/views/EndpointsView.vue'),
    meta: {
      title: '接口资产 & AI 生成',
      titleKey: 'routes.endpoints',
      requiresProject: true,
      navKey: 'endpoints',
    },
  },
  {
    path: '/projects/:pid/cases',
    name: 'project-cases',
    component: () => import('@/views/CasesView.vue'),
    meta: {
      title: '测试用例库',
      titleKey: 'routes.cases',
      requiresProject: true,
      navKey: 'cases',
    },
  },
  {
    path: '/projects/:pid/debug',
    name: 'project-debug',
    component: () => import('@/views/QuickDebugView.vue'),
    meta: {
      title: '快速调试工作台',
      titleKey: 'routes.debug',
      requiresProject: true,
      navKey: 'debug',
    },
  },
  {
    path: '/projects/:pid/data-files',
    name: 'project-data-files',
    component: () => import('@/views/DataFilesView.vue'),
    meta: {
      title: 'DDT 数据文件',
      titleKey: 'routes.dataFiles',
      requiresProject: true,
      navKey: 'data-files',
    },
  },
  {
    path: '/projects/:pid/suites',
    name: 'project-suites',
    component: () => import('@/views/SuitesView.vue'),
    meta: {
      title: '测试集编排',
      titleKey: 'routes.suites',
      requiresProject: true,
      navKey: 'suites',
    },
  },
  {
    path: '/projects/:pid/runs',
    name: 'project-runs',
    component: () => import('@/views/RunsView.vue'),
    meta: {
      title: '运行历史',
      titleKey: 'routes.runs',
      requiresProject: true,
      navKey: 'runs',
    },
  },
  {
    path: '/projects/:pid/runs/:rid',
    name: 'project-run-detail',
    component: () => import('@/views/RunDetailView.vue'),
    meta: {
      title: '执行报告与诊断',
      titleKey: 'routes.runDetail',
      requiresProject: true,
      navKey: 'runs',
    },
  },
  {
    path: '/projects/:pid/environments',
    name: 'project-environments',
    component: () => import('@/views/EnvironmentsView.vue'),
    meta: {
      title: '环境配置',
      titleKey: 'routes.environments',
      requiresProject: true,
      navKey: 'environments',
    },
  },
  {
    path: '/projects/:pid/quality-ops',
    name: 'project-quality-ops',
    component: () => import('@/views/QualityOpsView.vue'),
    meta: {
      title: '质量运营 & 定时回归',
      titleKey: 'routes.qualityOps',
      requiresProject: true,
      navKey: 'quality-ops',
    },
  },
  {
    path: '/projects/:pid/access',
    name: 'project-access',
    component: () => import('@/views/ProjectAccessView.vue'),
    meta: {
      title: '协作 & 安全审计',
      titleKey: 'routes.access',
      requiresProject: true,
      navKey: 'access',
    },
  },
  {
    path: '/settings/llm',
    name: 'llm-settings',
    component: () => import('@/views/LlmSettingsView.vue'),
    meta: {
      title: '全局 LLM 配置中心',
      titleKey: 'routes.llmSettings',
      requiresProject: false,
      navKey: 'llm-settings',
    },
  },
  {
    path: '/admin',
    name: 'admin-ops',
    component: () => import('@/views/AdminOpsView.vue'),
    meta: {
      title: '系统运维控制台',
      titleKey: 'routes.adminOps',
      requiresProject: false,
      navKey: 'admin',
      requiresSuperadmin: true,
    },
  },
  {
    path: '/:pathMatch(.*)*',
    name: 'not-found',
    component: () => import('@/views/NotFoundView.vue'),
    meta: {
      title: '页面不存在',
      titleKey: 'routes.notFound',
      requiresProject: false,
    },
  },
];

export function createAppRouter(
  history?: RouterHistory,
  customRoutes: RouteRecordRaw[] = appRoutes,
): Router {
  const resolvedHistory =
    history ?? (typeof window !== 'undefined' ? createWebHistory() : createMemoryHistory());

  const instance = createRouter({
    history: resolvedHistory,
    routes: customRoutes,
  });

  instance.beforeEach(async (to) => {
    const authStore = useAuthStore();
    await authStore.bootstrap();

    if (to.meta.public) {
      if (to.name === 'login' && authStore.authenticated && authStore.authEnabled) {
        return { path: '/projects' };
      }
      return true;
    }

    if (authStore.bootstrapError || (authStore.authEnabled && !authStore.authenticated)) {
      return {
        name: 'login',
        query: { redirect: to.fullPath },
      };
    }

    if (
      authStore.authEnabled &&
      authStore.authenticated &&
      authStore.user?.must_change_password === true &&
      to.path !== '/projects' &&
      to.path !== '/login'
    ) {
      // 强制改密账号仅允许落在 /projects（AppShell 展示改密横幅与入口）与 /login，避免深链满屏 403
      return { path: '/projects', query: { forcePasswordChange: '1' } };
    }

    if (to.meta.requiresSuperadmin && authStore.authEnabled && !authStore.isSuperadmin) {
      return { path: '/projects' };
    }

    return true;
  });

  instance.afterEach((to) => {
    const resolvedTitle = to.meta.titleKey ? translate(to.meta.titleKey) : to.meta.title;
    const pageTitle = resolvedTitle ? `${resolvedTitle} · ApiPilot` : 'ApiPilot';
    if (typeof document !== 'undefined') {
      document.title = pageTitle;
    }

    const rawPid = to.params.pid;
    if (rawPid !== undefined) {
      const parsed = Number(rawPid);
      if (Number.isInteger(parsed) && parsed > 0) {
        const projectStore = useProjectStore();
        projectStore.setActiveProjectId(parsed);
      }
    }
  });

  return instance;
}

export const router = createAppRouter();