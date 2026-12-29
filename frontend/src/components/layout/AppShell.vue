<script setup lang="ts">
import { computed, onMounted, ref, watch, type Component } from 'vue';
import { useI18n } from 'vue-i18n';
import { useRoute, useRouter } from 'vue-router';
import {
  NAlert,
  NBadge,
  NButton,
  NLayout,
  NLayoutContent,
  NLayoutHeader,
  NSelect,
  NSpace,
  NTooltip,
  type SelectOption,
} from 'naive-ui';
import {
  Bot,
  Compass,
  FolderKanban,
  Menu,
  Moon,
  Search,
  Sparkles,
  Sun,
  Wrench,
} from 'lucide-vue-next';
import AiGenerationJobsDrawer from '@/components/ai/AiGenerationJobsDrawer.vue';
import AppEnvSwitcher from '@/components/layout/AppEnvSwitcher.vue';
import AppSidebar from '@/components/layout/AppSidebar.vue';
import AppUserMenu from '@/components/layout/AppUserMenu.vue';
import CommandPalette from '@/components/layout/CommandPalette.vue';
import { useWindowWidth } from '@/composables/useWindowWidth';
import { useAiJobsStore } from '@/stores/aiJobs';
import { useAppStore } from '@/stores/app';
import { useAuthStore } from '@/stores/auth';
import { useProjectStore } from '@/stores/project';
import { getVisibleGlobalNavItems, type GlobalNavIconName } from '@/utils/navigation';

const route = useRoute();
const router = useRouter();
const { t } = useI18n();
const appStore = useAppStore();
const projectStore = useProjectStore();
const authStore = useAuthStore();
const aiJobsStore = useAiJobsStore();

const userMenuRef = ref<InstanceType<typeof AppUserMenu> | null>(null);
const paletteOpen = ref(false);
const mobileMenuOpen = ref(false);

const windowWidth = useWindowWidth();

watch(windowWidth, (w) => {
  if (w >= 768) mobileMenuOpen.value = false;
});

const isMobile = computed(() => windowWidth.value < 768);
const isCompactHeader = computed(() => windowWidth.value < 680);
const isCompactPalette = computed(() => windowWidth.value < 1080);

// 进入 768~1023px 平板视口时自动收起侧边栏，但仍允许用户手动点击折叠箭头展开
watch(
  () => windowWidth.value < 1024,
  (narrow, prevNarrow) => {
    if (narrow && prevNarrow !== true) {
      appStore.setSidebarCollapsed(true);
    }
  },
  { immediate: true },
);

const GLOBAL_ICON_MAP: Record<GlobalNavIconName, Component> = {
  projects: FolderKanban,
  'llm-settings': Bot,
  admin: Wrench,
};

const isProjectWorkspace = computed(() => Boolean(route.meta.requiresProject));

const currentPid = computed<number | null>(() => {
  const raw = Number(route.params.pid);
  if (Number.isInteger(raw) && raw > 0) {
    return raw;
  }
  return projectStore.activeProjectId;
});

const canAccessAdmin = computed(
  () =>
    authStore.initialized &&
    !authStore.bootstrapError &&
    (authStore.isSuperadmin || !authStore.authEnabled),
);

const canFetchWorkspaceData = computed(
  () =>
    authStore.initialized &&
    !authStore.bootstrapError &&
    (!authStore.authEnabled || authStore.authenticated) &&
    !authStore.user?.must_change_password,
);

const visibleGlobalNavItems = computed(() => {
  void appStore.locale;
  return getVisibleGlobalNavItems(canAccessAdmin.value);
});

const projectOptions = computed<SelectOption[]>(() =>
  projectStore.projects.map((proj) => ({
    label: `${proj.name} (#${proj.id})`,
    value: proj.id,
  })),
);

const envOptions = computed<SelectOption[]>(() =>
  projectStore.projectEnvironments.map((env) => ({
    label: env.name,
    value: env.id,
  })),
);

const activeNavKey = computed<string>(() =>
  typeof route.meta.navKey === 'string' ? route.meta.navKey : 'overview',
);

const activeProjectName = computed(
  () => projectStore.activeProject?.name ?? t('common.projectNum', { id: currentPid.value }),
);

const healthDotClass = computed(() => {
  if (!appStore.health) {
    return appStore.healthError ? 'is-error' : 'is-warn is-pulse';
  }
  return appStore.health.status === 'ok' ? 'is-ok' : 'is-warn';
});

const healthShortLabel = computed<string>(() => {
  if (appStore.healthLoading && !appStore.health) {
    return t('shell.healthProbing');
  }
  if (!appStore.health) {
    return t('shell.healthOffline');
  }
  return appStore.health.llm_mode === 'mock' ? 'Mock' : t('shell.healthOnline');
});

function handleEnvSwitch(envId: number | null): void {
  if (!currentPid.value) {
    return;
  }
  projectStore.setActiveEnvId(currentPid.value, envId);
}

function handleMenuSelect(key: string): void {
  const pid = currentPid.value;
  mobileMenuOpen.value = false;
  if (!pid) {
    return;
  }
  void router.push(`/projects/${pid}/${key}`);
}

function handleProjectSwitch(pid: number): void {
  projectStore.setActiveProjectId(pid);
  if (isProjectWorkspace.value && typeof route.meta.navKey === 'string') {
    void router.push(`/projects/${pid}/${route.meta.navKey}`);
    return;
  }
  void router.push(`/projects/${pid}/overview`);
}

function goGlobalPath(path: string): void {
  mobileMenuOpen.value = false;
  void router.push(path);
}

watch(
  [currentPid, isProjectWorkspace, canFetchWorkspaceData],
  ([pid, inWorkspace, canFetch]) => {
    if (canFetch && inWorkspace && pid) {
      aiJobsStore.bindProject(pid);
      void projectStore.loadProjectEnvironments(pid);
    } else {
      aiJobsStore.bindProject(null);
    }
  },
  { immediate: true },
);

onMounted(async () => {
  void appStore.refreshHealth();
  await authStore.bootstrap();
  if (canFetchWorkspaceData.value) {
    void projectStore.loadProjects();
  }
});
</script>

<template>
  <NLayout class="ap-shell">
    <NLayoutHeader bordered class="ap-header">
      <div class="ap-header-left">
        <NButton
          v-if="isMobile && isProjectWorkspace"
          size="small"
          quaternary
          circle
          :aria-label="t('shell.openMenuAria')"
          @click="mobileMenuOpen = true"
        >
          <template #icon><Menu :size="17" /></template>
        </NButton>

        <button
          type="button"
          class="ap-brand"
          :aria-label="t('shell.backToProjectsAria')"
          @click="goGlobalPath('/projects')"
        >
          <span class="ap-brand-mark">
            <Compass :size="15" />
          </span>
          <span class="ap-brand-name">ApiPilot</span>
        </button>

        <template v-if="isProjectWorkspace && currentPid">
          <template v-if="!isMobile">
            <span class="ap-header-slash" aria-hidden="true">/</span>
            <NSelect
              class="ap-project-switcher"
              :value="currentPid"
              :options="projectOptions"
              :loading="projectStore.loading"
              :placeholder="t('shell.selectProject')"
              filterable
              size="small"
              @update:value="(val: number | null) => val && handleProjectSwitch(val)"
            />
          </template>

          <AppEnvSwitcher v-if="!isMobile && !isCompactHeader" :project-id="currentPid" />
        </template>

        <nav v-else class="ap-global-nav" :aria-label="t('shell.globalNavAria')">
          <button
            v-for="item in visibleGlobalNavItems"
            :key="item.key"
            type="button"
            class="ap-global-nav-pill"
            :class="{ 'is-active': route.name === item.routeName }"
            :aria-label="item.label"
            :title="item.label"
            @click="goGlobalPath(item.path)"
          >
            <component :is="GLOBAL_ICON_MAP[item.key]" :size="14" />
            <span v-if="!isCompactHeader">{{ item.label }}</span>
          </button>
        </nav>
      </div>

      <div class="ap-header-right">
        <button
          type="button"
          class="ap-palette-trigger"
          :class="{ 'is-compact': isCompactPalette }"
          :aria-label="t('shell.openPaletteAria')"
          :title="t('shell.openPaletteTitle')"
          @click="paletteOpen = true"
        >
          <Search :size="14" />
          <span v-if="!isCompactPalette" class="ap-palette-placeholder">{{ t('shell.palettePlaceholder') }}</span>
          <kbd v-if="!isCompactPalette" class="ap-kbd">Ctrl K</kbd>
        </button>

        <NTooltip trigger="hover">
          <template #trigger>
            <button
              type="button"
              class="ap-health-pill"
              :aria-label="t('shell.refreshHealthAria')"
              @click="appStore.refreshHealth()"
            >
              <span class="ap-status-dot" :class="healthDotClass" />
              <span v-if="!isCompactHeader" class="mono-text">{{ healthShortLabel }}</span>
            </button>
          </template>
          <span v-if="appStore.health">
            {{
              t('shell.healthTooltip', {
                app: appStore.health.app,
                env: appStore.health.env,
                mode: appStore.health.llm_mode,
              })
            }}
          </span>
          <span v-else>{{ appStore.healthError ?? t('shell.healthOfflineTooltip') }}</span>
        </NTooltip>

        <NBadge
          v-if="isProjectWorkspace && currentPid"
          :value="aiJobsStore.badgeCount"
          :show="aiJobsStore.badgeCount > 0"
          :type="aiJobsStore.activeCount > 0 ? 'info' : 'success'"
        >
          <NButton
            size="small"
            quaternary
            circle
            :type="aiJobsStore.activeCount > 0 ? 'primary' : 'default'"
            :aria-label="t('shell.aiJobsTitle')"
            :title="t('shell.aiJobsTitle')"
            @click="aiJobsStore.openDrawer()"
          >
            <template #icon>
              <Sparkles :size="16" :class="{ spin: aiJobsStore.activeCount > 0 }" />
            </template>
          </NButton>
        </NBadge>

        <NButton
          size="small"
          quaternary
          class="ap-locale-btn mono-text"
          data-testid="locale-toggle"
          :aria-label="t('common.switchLocaleAria')"
          :title="t('common.switchLocaleTitle')"
          @click="appStore.toggleLocale()"
        >
          {{ appStore.locale === 'zh-CN' ? 'EN' : '中文' }}
        </NButton>

        <NButton
          size="small"
          quaternary
          circle
          :aria-label="t('common.toggleThemeAria')"
          :title="appStore.isDark ? t('common.switchToLight') : t('common.switchToDark')"
          @click="appStore.toggleTheme()"
        >
          <template #icon>
            <Sun v-if="appStore.isDark" :size="16" />
            <Moon v-else :size="16" />
          </template>
        </NButton>

        <AppUserMenu
          ref="userMenuRef"
          :compact="isCompactHeader"
          :can-fetch-workspace-data="canFetchWorkspaceData"
          :is-project-workspace="isProjectWorkspace"
          :current-pid="currentPid"
        />
      </div>
    </NLayoutHeader>

    <NLayout :has-sider="isProjectWorkspace && !isMobile" class="ap-body-layout">
      <AppSidebar
        :current-pid="currentPid"
        :is-project-workspace="isProjectWorkspace"
        :is-mobile="isMobile"
        :collapsed="appStore.sidebarCollapsed"
        :mobile-open="mobileMenuOpen"
        :active-nav-key="activeNavKey"
        :project-name="activeProjectName"
        :project-options="projectOptions"
        :project-loading="projectStore.loading"
        :env-options="envOptions"
        :active-env-id="projectStore.activeEnvId"
        :env-loading="projectStore.envLoading"
        :visible-global-nav-items="visibleGlobalNavItems"
        @update:collapsed="appStore.setSidebarCollapsed"
        @update:mobile-open="(val: boolean) => (mobileMenuOpen = val)"
        @select-menu="handleMenuSelect"
        @switch-project="handleProjectSwitch"
        @switch-env="handleEnvSwitch"
        @go-global="goGlobalPath"
      />

      <NLayoutContent class="ap-content">
        <NAlert
          v-if="authStore.user?.must_change_password"
          type="warning"
          :bordered="true"
          style="margin-bottom: 16px"
        >
          <NSpace align="center" justify="space-between" style="width: 100%">
            <span>{{ t('shell.mustChangePasswordNotice') }}</span>
            <NButton
              size="tiny"
              type="warning"
              @click="userMenuRef?.openChangePasswordModal()"
            >
              {{ t('shell.changePasswordNow') }}
            </NButton>
          </NSpace>
        </NAlert>

        <slot />
      </NLayoutContent>
    </NLayout>

    <CommandPalette
      v-model:show="paletteOpen"
      :current-pid="currentPid"
      :is-project-workspace="isProjectWorkspace"
    />
    <AiGenerationJobsDrawer />
  </NLayout>
</template>

<style scoped>
.ap-shell {
  min-height: 100vh;
}

.ap-header {
  height: 52px;
  padding: 0 18px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  position: sticky;
  top: 0;
  z-index: 40;
}

.ap-header-left {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: 1 1 auto;
  min-width: 0;
}

.ap-header-right {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-shrink: 0;
}

.ap-brand {
  border: none;
  background: transparent;
  padding: 4px 6px 4px 2px;
  border-radius: var(--ap-radius-md);
  display: inline-flex;
  align-items: center;
  gap: 8px;
  cursor: pointer;
  color: var(--ap-text-1);
  flex-shrink: 0;
  transition: background-color var(--ap-duration-fast) var(--ap-ease);
}

.ap-brand:hover {
  background: var(--ap-bg-hover);
}

.ap-brand-mark {
  width: 26px;
  height: 26px;
  border-radius: var(--ap-radius-md);
  background: var(--ap-accent);
  color: #ffffff;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.ap-brand-name {
  font-size: 15px;
  font-weight: 700;
  letter-spacing: -0.025em;
}

.ap-header-slash {
  color: var(--ap-border-strong);
  font-weight: 300;
  font-size: 15px;
  user-select: none;
  flex-shrink: 0;
}

.ap-project-switcher {
  width: clamp(130px, 16vw, 210px);
  min-width: 120px;
  flex-shrink: 1;
}

.ap-global-nav {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  margin-left: 10px;
  padding-left: 12px;
  border-left: 1px solid var(--ap-border);
}

.ap-global-nav-pill {
  border: none;
  background: transparent;
  color: var(--ap-text-2);
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 5px 10px;
  border-radius: var(--ap-radius-md);
  font-family: var(--ap-font-sans);
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  transition:
    background-color var(--ap-duration-fast) var(--ap-ease),
    color var(--ap-duration-fast) var(--ap-ease);
}

.ap-global-nav-pill:hover {
  background: var(--ap-bg-hover);
  color: var(--ap-text-1);
}

.ap-global-nav-pill.is-active {
  background: var(--ap-accent-soft);
  color: var(--ap-accent);
  font-weight: 600;
}

.ap-palette-trigger {
  height: 30px;
  padding: 0 8px 0 10px;
  border-radius: var(--ap-radius-md);
  border: 1px solid var(--ap-border);
  background: var(--ap-bg-subtle);
  color: var(--ap-text-2);
  display: inline-flex;
  align-items: center;
  gap: 8px;
  cursor: pointer;
  font-family: var(--ap-font-sans);
  font-size: 12.5px;
  transition:
    border-color var(--ap-duration-fast) var(--ap-ease),
    color var(--ap-duration-fast) var(--ap-ease),
    background-color var(--ap-duration-fast) var(--ap-ease);
}

.ap-palette-trigger:hover {
  border-color: var(--ap-border-strong);
  color: var(--ap-text-1);
}

.ap-palette-trigger.is-compact {
  width: 30px;
  padding: 0;
  justify-content: center;
}

.ap-palette-placeholder {
  white-space: nowrap;
}

.ap-health-pill {
  height: 28px;
  padding: 0 9px;
  border-radius: 999px;
  border: 1px solid var(--ap-border);
  background: var(--ap-bg-surface);
  color: var(--ap-text-2);
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 11.5px;
  cursor: pointer;
  transition: border-color var(--ap-duration-fast) var(--ap-ease);
}

.ap-health-pill:hover {
  border-color: var(--ap-border-strong);
  color: var(--ap-text-1);
}

.ap-body-layout {
  min-height: calc(100vh - 52px);
}

.ap-content {
  min-width: 0;
  flex: 1 1 0%;
}

.ap-content :deep(.n-layout-scroll-container) {
  padding: 20px 26px 28px;
  min-width: 0;
  max-width: 100%;
  box-sizing: border-box;
}

@media (max-width: 767px) {
  .ap-header {
    padding: 0 12px;
  }

  .ap-content :deep(.n-layout-scroll-container) {
    padding: 14px 14px 24px;
  }
}

.spin {
  animation: ap-spin 1s linear infinite;
}

@keyframes ap-spin {
  from {
    transform: rotate(0deg);
  }
  to {
    transform: rotate(360deg);
  }
}
</style>
