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

/**
 * 项目工作区侧边栏按测试生命周期组织的 4 大分组。
 * 同时作为 AppShell 侧边栏与 Ctrl+K 命令面板的单一事实源。
 */
export const PROJECT_NAV_GROUPS: ProjectNavGroup[] = [
  {
    key: 'group-workbench',
    label: '工作台',
    items: [
      {
        key: 'overview',
        label: '项目概览',
        description: '查看项目资产统计、新手引导与近期执行批次',
        keywords: ['overview', 'dashboard', 'home', '概览', '首页', '总览'],
      },
    ],
  },
  {
    key: 'group-assets',
    label: '资产与调试',
    items: [
      {
        key: 'endpoints',
        label: '接口资产 & AI',
        description: '导入 OpenAPI / HAR / cURL、契约 Mock 与 AI 生成用例',
        keywords: ['api', 'endpoints', 'openapi', 'swagger', 'mock', 'ai', '接口', '契约'],
      },
      {
        key: 'cases',
        label: '测试用例库',
        description: '管理八大要素标准化用例、模块树、审核流与批量编辑',
        keywords: ['cases', 'test', 'yaml', 'review', '用例', '草稿', '审核'],
      },
      {
        key: 'debug',
        label: '快速调试',
        description: '多标签页实时发包调试并一键沉淀为标准化用例',
        keywords: ['debug', 'postman', 'http', 'request', '调试', '发包'],
      },
      {
        key: 'data-files',
        label: 'DDT 数据文件',
        description: '编辑与导入导出参数化测试数据集 (YAML / CSV / Excel)',
        keywords: ['ddt', 'data', 'csv', 'excel', '数据', '参数化'],
      },
    ],
  },
  {
    key: 'group-execution',
    label: '编排与执行',
    items: [
      {
        key: 'suites',
        label: '测试集编排',
        description: '拖拽排序用例依赖链、设置并发度并触发套件执行',
        keywords: ['suites', 'runner', 'pytest', '测试集', '套件', '编排'],
      },
      {
        key: 'runs',
        label: '运行历史与诊断',
        description: '追踪执行批次、断言快照、AI 根因诊断与受控自愈',
        keywords: ['runs', 'report', 'diagnosis', 'repair', '运行', '报告', '诊断', '自愈'],
      },
    ],
  },
  {
    key: 'group-governance',
    label: '治理与配置',
    items: [
      {
        key: 'environments',
        label: '环境配置',
        description: '维护 Base URL、加密密钥、自动登录鉴权与只读数据源',
        keywords: ['env', 'environments', 'auth', 'secret', '环境', '变量', '鉴权'],
      },
      {
        key: 'quality-ops',
        label: '质量运营 & 定时',
        description: '配置 5 段 Cron 定时回归、IM 通知、趋势与 Flaky 雷达',
        keywords: ['cron', 'schedule', 'flaky', 'trend', '定时', '趋势', '运营', '飞书'],
      },
      {
        key: 'access',
        label: '协作 & 安全审计',
        description: '项目成员 RBAC、CI API Token、实名审计与 LLM 用量账单',
        keywords: ['access', 'rbac', 'member', 'token', 'audit', '权限', '成员', '审计', '用量'],
      },
    ],
  },
];

export const GLOBAL_NAV_ITEMS: GlobalNavItem[] = [
  {
    key: 'projects',
    routeName: 'projects',
    path: '/projects',
    label: '项目广场',
    description: '浏览、搜索、新建或导入导出整项目 Bundle',
    keywords: ['projects', 'bundle', 'home', '项目', '广场'],
  },
  {
    key: 'llm-settings',
    routeName: 'llm-settings',
    path: '/settings/llm',
    label: 'LLM 配置中心',
    description: '管理 DeepSeek / OpenAI 兼容模型、密钥与推理调优参数',
    keywords: ['llm', 'ai', 'model', 'deepseek', 'openai', '模型', '配置'],
  },
  {
    key: 'admin',
    routeName: 'admin-ops',
    path: '/admin',
    label: '系统运维',
    description: '平台用户管理、数据库热备份、产物清理与全局审计',
    requiresSuperadmin: true,
    keywords: ['admin', 'ops', 'backup', 'users', '运维', '备份', '用户'],
  },
];

export function flattenProjectNavItems(): ProjectNavItem[] {
  return PROJECT_NAV_GROUPS.flatMap((group) => group.items);
}

export function getVisibleGlobalNavItems(canAccessAdmin: boolean): GlobalNavItem[] {
  return GLOBAL_NAV_ITEMS.filter((item) => !item.requiresSuperadmin || canAccessAdmin);
}
