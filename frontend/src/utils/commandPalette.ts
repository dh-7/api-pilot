import type { EnvironmentRead, ProjectRead } from '@/api/types';
import { translate } from '@/locales';
import { flattenProjectNavItems, getVisibleGlobalNavItems } from '@/utils/navigation';

export type CommandGroupKey = 'workspace' | 'global' | 'environments' | 'projects' | 'actions';

export type CommandActionPayload =
  | { kind: 'route'; path: string }
  | { kind: 'switch-project'; projectId: number }
  | { kind: 'switch-env'; projectId: number; envId: number }
  | { kind: 'toggle-theme' }
  | { kind: 'open-ai-jobs' }
  | { kind: 'refresh-health' }
  | { kind: 'toggle-sidebar' };

export interface CommandItem {
  id: string;
  group: CommandGroupKey;
  label: string;
  description?: string;
  badge?: string;
  active?: boolean;
  keywords: string[];
  action: CommandActionPayload;
}

export interface CommandBuildContext {
  activeProjectId: number | null;
  activeNavKey?: string;
  activeEnvId: number | null;
  isProjectWorkspace: boolean;
  isDark: boolean;
  sidebarCollapsed: boolean;
  canAccessAdmin: boolean;
  mustChangePassword?: boolean;
  projects: ProjectRead[];
  environments: EnvironmentRead[];
}

export function getCommandGroupLabels(): Record<CommandGroupKey, string> {
  return {
    workspace: translate('palette.groups.workspace'),
    environments: translate('palette.groups.environments'),
    actions: translate('palette.groups.actions'),
    projects: translate('palette.groups.projects'),
    global: translate('palette.groups.global'),
  };
}

export const COMMAND_GROUP_LABELS: Record<CommandGroupKey, string> = getCommandGroupLabels();

const COMMAND_GROUP_ORDER: CommandGroupKey[] = [
  'workspace',
  'environments',
  'actions',
  'projects',
  'global',
];

export function buildCommandItems(ctx: CommandBuildContext): CommandItem[] {
  const items: CommandItem[] = [];

  // 强制改密态下屏蔽所有受保护路由、项目/环境切换与 AI 动作，防止跳转触发全站 403
  if (ctx.mustChangePassword) {
    items.push({
      id: 'act-theme',
      group: 'actions',
      label: ctx.isDark ? translate('common.switchToLight') : translate('common.switchToDark'),
      description: translate('palette.actions.themeDesc'),
      keywords: ['theme', 'dark', 'light', '主题', '浅色', '深色', '暗黑'],
      action: { kind: 'toggle-theme' },
    });
    return items;
  }

  if (ctx.activeProjectId) {
    for (const nav of flattenProjectNavItems()) {
      items.push({
        id: `nav-${nav.key}`,
        group: 'workspace',
        label: nav.label,
        description: nav.description,
        active: ctx.isProjectWorkspace && ctx.activeNavKey === nav.key,
        keywords: [nav.label, nav.key, ...nav.keywords],
        action: { kind: 'route', path: `/projects/${ctx.activeProjectId}/${nav.key}` },
      });
    }

    for (const env of ctx.environments) {
      items.push({
        id: `env-${env.id}`,
        group: 'environments',
        label: env.name,
        description: env.base_url,
        badge:
          ctx.activeEnvId === env.id
            ? translate('common.current')
            : translate('common.environment'),
        active: ctx.activeEnvId === env.id,
        keywords: ['env', '环境', env.name, env.base_url],
        action: { kind: 'switch-env', projectId: ctx.activeProjectId, envId: env.id },
      });
    }
  }

  if (ctx.isProjectWorkspace && ctx.activeProjectId) {
    items.push({
      id: 'act-ai-jobs',
      group: 'actions',
      label: translate('palette.actions.openAiJobs'),
      description: translate('palette.actions.openAiJobsDesc'),
      keywords: ['ai', 'jobs', 'drawer', '任务', '生成'],
      action: { kind: 'open-ai-jobs' },
    });
    items.push({
      id: 'act-sidebar',
      group: 'actions',
      label: ctx.sidebarCollapsed
        ? translate('palette.actions.expandSidebar')
        : translate('palette.actions.collapseSidebar'),
      description: translate('palette.actions.sidebarDesc'),
      keywords: ['sidebar', 'menu', 'collapse', '侧边栏', '导航', '折叠'],
      action: { kind: 'toggle-sidebar' },
    });
  }

  items.push({
    id: 'act-theme',
    group: 'actions',
    label: ctx.isDark ? translate('common.switchToLight') : translate('common.switchToDark'),
    description: translate('palette.actions.themeDesc'),
    keywords: ['theme', 'dark', 'light', '主题', '浅色', '深色', '暗黑'],
    action: { kind: 'toggle-theme' },
  });

  items.push({
    id: 'act-health',
    group: 'actions',
    label: translate('palette.actions.refreshHealth'),
    description: translate('palette.actions.refreshHealthDesc'),
    keywords: ['health', 'refresh', 'status', '健康', '状态', '刷新'],
    action: { kind: 'refresh-health' },
  });

  for (const proj of ctx.projects) {
    items.push({
      id: `proj-${proj.id}`,
      group: 'projects',
      label: proj.name,
      description: proj.description || translate('common.projectNum', { id: proj.id }),
      badge: ctx.activeProjectId === proj.id ? translate('common.current') : `#${proj.id}`,
      active: ctx.activeProjectId === proj.id,
      keywords: ['project', '项目', proj.name, `#${proj.id}`, proj.description || ''],
      action: { kind: 'switch-project', projectId: proj.id },
    });
  }

  for (const g of getVisibleGlobalNavItems(ctx.canAccessAdmin)) {
    items.push({
      id: `global-${g.key}`,
      group: 'global',
      label: g.label,
      description: g.description,
      keywords: [g.label, g.key, ...g.keywords],
      action: { kind: 'route', path: g.path },
    });
  }

  return items;
}

export function filterCommandItems(items: CommandItem[], rawQuery: string): CommandItem[] {
  const trimmed = rawQuery.trim().toLowerCase();
  if (!trimmed) {
    return items;
  }
  const tokens = trimmed.split(/\s+/).filter(Boolean);
  return items.filter((item) => {
    const haystack = [item.label, item.description ?? '', ...item.keywords]
      .join(' ')
      .toLowerCase();
    return tokens.every((tok) => haystack.includes(tok));
  });
}

export interface GroupedCommands {
  group: CommandGroupKey;
  label: string;
  items: CommandItem[];
}

export function groupCommandItems(items: CommandItem[]): GroupedCommands[] {
  const labels = getCommandGroupLabels();
  const byGroup = new Map<CommandGroupKey, CommandItem[]>();
  for (const item of items) {
    const arr = byGroup.get(item.group) ?? [];
    arr.push(item);
    byGroup.set(item.group, arr);
  }
  const groups: GroupedCommands[] = [];
  for (const key of COMMAND_GROUP_ORDER) {
    const list = byGroup.get(key);
    if (list && list.length > 0) {
      groups.push({ group: key, label: labels[key], items: list });
    }
  }
  return groups;
}
