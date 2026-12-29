<script setup lang="ts">
import { computed, h, type Component } from 'vue';
import { useI18n } from 'vue-i18n';
import {
  NDivider,
  NDrawer,
  NDrawerContent,
  NIcon,
  NLayoutSider,
  NMenu,
  NSelect,
  NTooltip,
  type MenuOption,
  type SelectOption,
} from 'naive-ui';
import {
  Activity,
  Bot,
  Boxes,
  Clock,
  FileCode2,
  FolderKanban,
  Globe,
  LayoutDashboard,
  ListChecks,
  Shield,
  Table2,
  Terminal,
  Wrench,
} from 'lucide-vue-next';
import {
  getProjectNavGroups,
  type GlobalNavIconName,
  type GlobalNavItem,
  type ProjectNavIconName,
} from '@/utils/navigation';
import { useAppStore } from '@/stores/app';

const props = defineProps<{
  currentPid: number | null;
  isProjectWorkspace: boolean;
  isMobile: boolean;
  collapsed: boolean;
  mobileOpen: boolean;
  activeNavKey: string;
  projectName: string;
  projectOptions: SelectOption[];
  projectLoading: boolean;
  envOptions: SelectOption[];
  activeEnvId: number | null;
  envLoading: boolean;
  visibleGlobalNavItems: GlobalNavItem[];
}>();

const emit = defineEmits<{
  (e: 'update:collapsed', value: boolean): void;
  (e: 'update:mobileOpen', value: boolean): void;
  (e: 'select-menu', key: string): void;
  (e: 'switch-project', pid: number): void;
  (e: 'switch-env', envId: number | null): void;
  (e: 'go-global', path: string): void;
}>();

const { t } = useI18n();
const appStore = useAppStore();

const PROJECT_ICON_MAP: Record<ProjectNavIconName, Component> = {
  overview: LayoutDashboard,
  endpoints: Boxes,
  cases: FileCode2,
  debug: Terminal,
  'data-files': Table2,
  suites: ListChecks,
  runs: Activity,
  environments: Globe,
  'quality-ops': Clock,
  access: Shield,
};

const GLOBAL_ICON_MAP: Record<GlobalNavIconName, Component> = {
  projects: FolderKanban,
  'llm-settings': Bot,
  admin: Wrench,
};

function renderIcon(icon: Component) {
  return () => h(NIcon, null, { default: () => h(icon) });
}

const groupedMenuOptions = computed<MenuOption[]>(() => {
  void appStore.locale;
  if (!props.currentPid) {
    return [];
  }
  return getProjectNavGroups().map((group) => ({
    type: 'group',
    label: group.label,
    key: group.key,
    children: group.items.map((item) => ({
      label: item.label,
      key: item.key,
      icon: renderIcon(PROJECT_ICON_MAP[item.key]),
    })),
  }));
});

const collapsedMenuOptions = computed<MenuOption[]>(() => {
  void appStore.locale;
  if (!props.currentPid) {
    return [];
  }
  return getProjectNavGroups().flatMap((group) =>
    group.items.map((item) => ({
      label: item.label,
      key: item.key,
      icon: renderIcon(PROJECT_ICON_MAP[item.key]),
    })),
  );
});

const siderMenuOptions = computed<MenuOption[]>(() =>
  props.collapsed ? collapsedMenuOptions.value : groupedMenuOptions.value,
);
</script>

<template>
  <NLayoutSider
    v-if="props.isProjectWorkspace && !props.isMobile"
    bordered
    collapse-mode="width"
    :collapsed-width="64"
    :width="236"
    show-trigger
    :collapsed="props.collapsed"
    class="ap-sider"
    @update:collapsed="(val: boolean) => emit('update:collapsed', val)"
  >
    <div class="ap-sider-inner">
      <div v-if="!props.collapsed" class="ap-sider-project">
        <div class="ap-sider-project-meta">
          <span>{{ t('shell.currentProject') }}</span>
          <span class="mono-text">#{{ props.currentPid }}</span>
        </div>
        <div class="ap-sider-project-name" :title="props.projectName">
          {{ props.projectName }}
        </div>
      </div>

      <div class="ap-sider-menu-scroll">
        <NMenu
          :collapsed="props.collapsed"
          :collapsed-width="64"
          :collapsed-icon-size="17"
          :indent="18"
          :value="props.activeNavKey"
          :options="siderMenuOptions"
          @update:value="(key: string) => emit('select-menu', key)"
        />
      </div>

      <div class="ap-sider-footer" :class="{ 'is-collapsed': props.collapsed }">
        <template v-for="item in props.visibleGlobalNavItems" :key="item.key">
          <NTooltip v-if="props.collapsed" placement="right">
            <template #trigger>
              <button
                type="button"
                class="ap-sider-util-btn is-icon-only"
                :aria-label="item.label"
                @click="emit('go-global', item.path)"
              >
                <component :is="GLOBAL_ICON_MAP[item.key]" :size="16" />
              </button>
            </template>
            {{ item.label }}
          </NTooltip>
          <button
            v-else
            type="button"
            class="ap-sider-util-btn"
            @click="emit('go-global', item.path)"
          >
            <component :is="GLOBAL_ICON_MAP[item.key]" :size="15" />
            <span>{{ item.label }}</span>
          </button>
        </template>
      </div>
    </div>
  </NLayoutSider>

  <NDrawer
    :show="props.mobileOpen"
    placement="left"
    width="272"
    @update:show="(val: boolean) => emit('update:mobileOpen', val)"
  >
    <NDrawerContent :title="props.projectName">
      <div class="ap-mobile-drawer-body">
        <div v-if="props.isProjectWorkspace && props.currentPid" class="ap-mobile-env-box">
          <div class="ap-mobile-env-label">{{ t('shell.switchProject') }}</div>
          <NSelect
            :value="props.currentPid"
            :options="props.projectOptions"
            :loading="props.projectLoading"
            :placeholder="t('shell.selectProject')"
            filterable
            size="small"
            style="margin-bottom: 10px"
            @update:value="(val: number | null) => val && emit('switch-project', val)"
          />
          <div class="ap-mobile-env-label">{{ t('shell.currentDebugEnv') }}</div>
          <NSelect
            :value="props.activeEnvId"
            :options="props.envOptions"
            :loading="props.envLoading"
            :placeholder="t('shell.selectDebugEnv')"
            size="small"
            @update:value="(val: number | null) => emit('switch-env', val)"
          />
        </div>
        <NMenu
          :value="props.activeNavKey"
          :options="groupedMenuOptions"
          @update:value="(key: string) => emit('select-menu', key)"
        />
        <NDivider style="margin: 12px 0 8px" />
        <div class="ap-mobile-global-links">
          <button
            v-for="item in props.visibleGlobalNavItems"
            :key="item.key"
            type="button"
            class="ap-sider-util-btn"
            @click="emit('go-global', item.path)"
          >
            <component :is="GLOBAL_ICON_MAP[item.key]" :size="15" />
            <span>{{ item.label }}</span>
          </button>
        </div>
      </div>
    </NDrawerContent>
  </NDrawer>
</template>

<style scoped>
.ap-sider :deep(.n-layout-sider-scroll-container) {
  display: flex;
  flex-direction: column;
}

.ap-sider-inner {
  display: flex;
  flex-direction: column;
  min-height: calc(100vh - 52px);
}

.ap-sider-project {
  padding: 14px 16px 12px;
  border-bottom: 1px solid var(--ap-border);
}

.ap-sider-project-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 11px;
  color: var(--ap-text-3);
  margin-bottom: 4px;
}

.ap-sider-project-name {
  font-size: 13.5px;
  font-weight: 600;
  color: var(--ap-text-1);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ap-sider-menu-scroll {
  flex: 1 1 auto;
  padding: 6px 0 10px;
}

.ap-sider-menu-scroll :deep(.n-menu-item-group-title) {
  font-size: 11px;
  font-weight: 600;
  padding-top: 8px;
  padding-bottom: 2px;
  height: auto;
}

.ap-sider-footer {
  margin-top: auto;
  padding: 8px 10px 12px;
  border-top: 1px solid var(--ap-border);
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.ap-sider-footer.is-collapsed {
  align-items: center;
  padding: 8px 6px 12px;
}

.ap-sider-util-btn {
  width: 100%;
  border: none;
  background: transparent;
  color: var(--ap-text-2);
  display: flex;
  align-items: center;
  gap: 9px;
  padding: 7px 10px;
  border-radius: var(--ap-radius-md);
  cursor: pointer;
  font-family: var(--ap-font-sans);
  font-size: 12.5px;
  font-weight: 500;
  text-align: left;
  transition:
    background-color var(--ap-duration-fast) var(--ap-ease),
    color var(--ap-duration-fast) var(--ap-ease);
}

.ap-sider-util-btn:hover {
  background: var(--ap-bg-hover);
  color: var(--ap-text-1);
}

.ap-sider-util-btn.is-icon-only {
  width: 36px;
  height: 34px;
  padding: 0;
  justify-content: center;
}

.ap-mobile-drawer-body {
  display: flex;
  flex-direction: column;
}

.ap-mobile-env-box {
  margin-bottom: 12px;
}

.ap-mobile-env-label {
  font-size: 12px;
  color: var(--ap-text-3);
  margin-bottom: 6px;
}

.ap-mobile-global-links {
  display: flex;
  flex-direction: column;
  gap: 2px;
}
</style>
