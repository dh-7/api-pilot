import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router';
import { useProjectStore } from '@/stores/project';

declare module 'vue-router' {
  interface RouteMeta {
    title?: string;
    requiresProject?: boolean;
    navKey?: string;
  }
}

const routes: RouteRecordRaw[] = [
  {
    path: '/',
    redirect: '/projects',
  },
  {
    path: '/projects',
    name: 'projects',
    component: () => import('@/views/ProjectsView.vue'),
    meta: {
      title: '项目广场',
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
      requiresProject: true,
      navKey: 'cases',
    },
  },
  {
    path: '/projects/:pid/data-files',
    name: 'project-data-files',
    component: () => import('@/views/DataFilesView.vue'),
    meta: {
      title: 'DDT 数据文件',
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
      requiresProject: true,
      navKey: 'quality-ops',
    },
  },
  {
    path: '/settings/llm',
    name: 'llm-settings',
    component: () => import('@/views/LlmSettingsView.vue'),
    meta: {
      title: '全局 LLM 配置中心',
      requiresProject: false,
      navKey: 'llm-settings',
    },
  },
  {
    path: '/:pathMatch(.*)*',
    name: 'not-found',
    component: () => import('@/views/NotFoundView.vue'),
    meta: {
      title: '页面不存在',
      requiresProject: false,
    },
  },
];

export const router = createRouter({
  history: createWebHistory(),
  routes,
});

router.afterEach((to) => {
  const pageTitle = to.meta.title ? `${to.meta.title} · ApiPilot` : 'ApiPilot';
  document.title = pageTitle;

  const rawPid = to.params.pid;
  if (rawPid !== undefined) {
    const parsed = Number(rawPid);
    if (Number.isInteger(parsed) && parsed > 0) {
      const projectStore = useProjectStore();
      projectStore.setActiveProjectId(parsed);
    }
  }
});
