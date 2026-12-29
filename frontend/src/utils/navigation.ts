import { translate } from '@/locales';

export type ProjectNavIconName =
  | 'overview'
  | 'endpoints'
  | 'cases'
  | 'debug'
  | 'data-files'
  | 'suites'
  | 'runs'
  | 'environments'
  | 'quality-ops'
  | 'access';

export type GlobalNavIconName = 'projects' | 'llm-settings' | 'admin';

export interface ProjectNavItem {
  key: ProjectNavIconName;
  label: string;
  description: string;
  keywords: string[];
}

export interface ProjectNavGroup {
  key: string;
  label: string;
  items: ProjectNavItem[];
}

export interface GlobalNavItem {
  key: GlobalNavIconName;
  routeName: string;
  path: string;
  label: string;
  description: string;
  requiresSuperadmin?: boolean;
  keywords: string[];
}

interface ProjectNavItemSchema {
  key: ProjectNavIconName;
  i18nKey: string;
  keywords: string[];
}

interface ProjectNavGroupSchema {
  key: string;
  i18nKey: string;
  items: ProjectNavItemSchema[];
}

interface GlobalNavItemSchema {
  key: GlobalNavIconName;
  routeName: string;
  path: string;
  i18nKey: string;
  requiresSuperadmin?: boolean;
  keywords: string[];
}

const PROJECT_NAV_SCHEMA: ProjectNavGroupSchema[] = [
  {
    key: 'group-workbench',
    i18nKey: 'nav.groups.workbench',
    items: [
      {
        key: 'overview',
        i18nKey: 'nav.project.overview',
        keywords: ['overview', 'dashboard', 'home', '概览', '首页', '总览'],
      },
    ],
  },
  {
    key: 'group-assets',
    i18nKey: 'nav.groups.assets',
    items: [
      {
        key: 'endpoints',
        i18nKey: 'nav.project.endpoints',
        keywords: ['api', 'endpoints', 'openapi', 'swagger', 'mock', 'ai', '接口', '契约'],
      },
      {
        key: 'cases',
        i18nKey: 'nav.project.cases',
        keywords: ['cases', 'test', 'yaml', 'review', '用例', '草稿', '审核'],
      },
      {
        key: 'debug',
        i18nKey: 'nav.project.debug',
        keywords: ['debug', 'postman', 'http', 'request', '调试', '发包'],
      },
      {
        key: 'data-files',
        i18nKey: 'nav.project.dataFiles',
        keywords: ['ddt', 'data', 'csv', 'excel', '数据', '参数化'],
      },
    ],
  },
  {
    key: 'group-execution',
    i18nKey: 'nav.groups.execution',
    items: [
      {
        key: 'suites',
        i18nKey: 'nav.project.suites',
        keywords: ['suites', 'runner', 'pytest', '测试集', '套件', '编排'],
      },
      {
        key: 'runs',
        i18nKey: 'nav.project.runs',
        keywords: ['runs', 'report', 'diagnosis', 'repair', '运行', '报告', '诊断', '自愈'],
      },
    ],
  },
  {
    key: 'group-governance',
    i18nKey: 'nav.groups.governance',
    items: [
      {
        key: 'environments',
        i18nKey: 'nav.project.environments',
        keywords: ['env', 'environments', 'auth', 'secret', '环境', '变量', '鉴权'],
      },
      {
        key: 'quality-ops',
        i18nKey: 'nav.project.qualityOps',
        keywords: ['cron', 'schedule', 'flaky', 'trend', '定时', '趋势', '运营', '飞书'],
      },
      {
        key: 'access',
        i18nKey: 'nav.project.access',
        keywords: ['access', 'rbac', 'member', 'token', 'audit', '权限', '成员', '审计', '用量'],
      },
    ],
  },
];

const GLOBAL_NAV_SCHEMA: GlobalNavItemSchema[] = [
  {
    key: 'projects',
    routeName: 'projects',
    path: '/projects',
    i18nKey: 'nav.global.projects',
    keywords: ['projects', 'bundle', 'home', '项目', '广场'],
  },
  {
    key: 'llm-settings',
    routeName: 'llm-settings',
    path: '/settings/llm',
    i18nKey: 'nav.global.llmSettings',
    keywords: ['llm', 'ai', 'model', 'deepseek', 'openai', '模型', '配置'],
  },
  {
    key: 'admin',
    routeName: 'admin-ops',
    path: '/admin',
    i18nKey: 'nav.global.admin',
    requiresSuperadmin: true,
    keywords: ['admin', 'ops', 'backup', 'users', '运维', '备份', '用户'],
  },
];

/**
 * 项目工作区侧边栏按测试生命周期组织的 4 大分组（实时响应当前 i18n 语言）。
 */
export function getProjectNavGroups(): ProjectNavGroup[] {
  return PROJECT_NAV_SCHEMA.map((group) => ({
    key: group.key,
    label: translate(group.i18nKey),
    items: group.items.map((item) => ({
      key: item.key,
      label: translate(`${item.i18nKey}.label`),
      description: translate(`${item.i18nKey}.description`),
      keywords: item.keywords,
    })),
  }));
}

export function getGlobalNavItems(): GlobalNavItem[] {
  return GLOBAL_NAV_SCHEMA.map((item) => ({
    key: item.key,
    routeName: item.routeName,
    path: item.path,
    label: translate(`${item.i18nKey}.label`),
    description: translate(`${item.i18nKey}.description`),
    requiresSuperadmin: item.requiresSuperadmin,
    keywords: item.keywords,
  }));
}

// 兼容既有静态常量导入
export const PROJECT_NAV_GROUPS: ProjectNavGroup[] = getProjectNavGroups();
export const GLOBAL_NAV_ITEMS: GlobalNavItem[] = getGlobalNavItems();

export function flattenProjectNavItems(): ProjectNavItem[] {
  return getProjectNavGroups().flatMap((group) => group.items);
}

export function getVisibleGlobalNavItems(canAccessAdmin: boolean): GlobalNavItem[] {
  return getGlobalNavItems().filter((item) => !item.requiresSuperadmin || canAccessAdmin);
}
