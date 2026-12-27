<script setup lang="ts">
import {
  computed,
  h,
  onMounted,
  reactive,
  ref,
  watch,
  type Component,
} from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  NAlert,
  NBadge,
  NButton,
  NDivider,
  NDrawer,
  NDrawerContent,
  NDropdown,
  NForm,
  NFormItem,
  NIcon,
  NInput,
  NLayout,
  NLayoutContent,
  NLayoutHeader,
  NLayoutSider,
  NMenu,
  NModal,
  NPopover,
  NSelect,
  NSpace,
  NTag,
  NTooltip,
  useMessage,
  type DropdownOption,
  type MenuOption,
  type SelectOption,
} from 'naive-ui';
import {
  Activity,
  Bot,
  Boxes,
  Clock,
  Compass,
  Copy,
  Eye,
  FileCode2,
  FolderKanban,
  Globe,
  LayoutDashboard,
  ListChecks,
  Menu,
  Moon,
  Search,
  Shield,
  Sparkles,
  Sun,
  Table2,
  Terminal,
  Wrench,
} from 'lucide-vue-next';
import { changeOwnPassword } from '@/api/auth';
import { extractApiErrorMessage } from '@/api/client';
import AiGenerationJobsDrawer from '@/components/ai/AiGenerationJobsDrawer.vue';
import CommandPalette from '@/components/layout/CommandPalette.vue';
import { useWindowWidth } from '@/composables/useWindowWidth';
import { useAiJobsStore } from '@/stores/aiJobs';
import { useAppStore } from '@/stores/app';
import { useAuthStore } from '@/stores/auth';
import { useProjectStore } from '@/stores/project';
import {
  PROJECT_NAV_GROUPS,
  getVisibleGlobalNavItems,
  type GlobalNavIconName,
  type ProjectNavIconName,
} from '@/utils/navigation';
import { clearAllQuickDebugStorage } from '@/utils/quickDebugStorage';

const route = useRoute();
const router = useRouter();
const appStore = useAppStore();
const projectStore = useProjectStore();
const authStore = useAuthStore();
const aiJobsStore = useAiJobsStore();
const message = useMessage();

const pwdModalOpen = ref(false);
const pwdSaving = ref(false);
const pwdForm = reactive({ current: '', next: '' });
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
const effectiveSiderCollapsed = computed(() => appStore.sidebarCollapsed);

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
const visibleGlobalNavItems = computed(() => getVisibleGlobalNavItems(canAccessAdmin.value));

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

function handleEnvSwitch(envId: number | null): void {
  if (!currentPid.value) {
    return;
  }
  projectStore.setActiveEnvId(currentPid.value, envId);
}

async function copyEnvSnippet(snippet: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(snippet);
    message.success(`已复制 ${snippet}`);
  } catch {
    message.error('复制失败，请检查浏览器剪贴板权限');
  }
}

const groupedMenuOptions = computed<MenuOption[]>(() => {
  if (!currentPid.value) {
    return [];
  }
  return PROJECT_NAV_GROUPS.map((group) => ({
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
  if (!currentPid.value) {
    return [];
  }
  return PROJECT_NAV_GROUPS.flatMap((group) =>
    group.items.map((item) => ({
      label: item.label,
      key: item.key,
      icon: renderIcon(PROJECT_ICON_MAP[item.key]),
    })),
  );
});

const siderMenuOptions = computed<MenuOption[]>(() =>
  effectiveSiderCollapsed.value ? collapsedMenuOptions.value : groupedMenuOptions.value,
);

const activeNavKey = computed<string>(() => {
  return typeof route.meta.navKey === 'string' ? route.meta.navKey : 'overview';
});

const healthDotClass = computed(() => {
  if (!appStore.health) {
    return appStore.healthError ? 'is-error' : 'is-warn is-pulse';
  }
  return appStore.health.status === 'ok' ? 'is-ok' : 'is-warn';
});

const healthShortLabel = computed<string>(() => {
  if (appStore.healthLoading && !appStore.health) {
    return '探测中';
  }
  if (!appStore.health) {
    return '离线';
  }
  return appStore.health.llm_mode === 'mock' ? 'Mock' : '在线';
});

const userInitial = computed(() => {
  const name = authStore.user?.username?.trim() ?? '';
  return name ? name.slice(0, 1).toUpperCase() : 'U';
});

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

const userMenuOptions = computed<DropdownOption[]>(() => {
  const opts: DropdownOption[] = [{ label: '修改密码', key: 'change-password' }];
  if (authStore.authEnabled) {
    opts.push({ label: '退出登录', key: 'logout' });
  }
  return opts;
});

function handleUserMenuSelect(key: string): void {
  if (key === 'change-password') {
    pwdForm.current = '';
    pwdForm.next = '';
    pwdModalOpen.value = true;
    return;
  }
  if (key === 'logout') {
    aiJobsStore.clear();
    projectStore.resetAll();
    clearAllQuickDebugStorage();
    void authStore.logout().finally(() => {
      void router.replace('/login');
    });
  }
}

async function handleChangePassword(): Promise<void> {
  const hasLetter = /[A-Za-z]/.test(pwdForm.next);
  const hasDigit = /\d/.test(pwdForm.next);
  if (!pwdForm.current || pwdForm.next.length < 8 || !hasLetter || !hasDigit) {
    message.warning('请输入原密码及至少 8 位且同时包含字母与数字的新密码');
    return;
  }
  pwdSaving.value = true;
  try {
    const res = await changeOwnPassword(pwdForm.current, pwdForm.next);
    if (res.access_token) {
      authStore.setToken(res.access_token);
    }
    if (authStore.user) {
      authStore.user.must_change_password = false;
    }
    message.success('密码修改成功，旧设备登录凭据已自动失效');
    pwdModalOpen.value = false;
    // 解除强制改密态后补拉项目与环境上下文
    if (canFetchWorkspaceData.value) {
      void projectStore.loadProjects();
      if (isProjectWorkspace.value && currentPid.value) {
        aiJobsStore.bindProject(currentPid.value);
        void projectStore.loadProjectEnvironments(currentPid.value);
      }
    }
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    pwdSaving.value = false;
  }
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
          aria-label="打开导航菜单"
          @click="mobileMenuOpen = true"
        >
          <template #icon><Menu :size="17" /></template>
        </NButton>

        <button
          type="button"
          class="ap-brand"
          aria-label="返回项目广场"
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
              placeholder="选择项目"
              filterable
              size="small"
              @update:value="(val: number | null) => val && handleProjectSwitch(val)"
            />
          </template>

          <div v-if="!isMobile && !isCompactHeader" class="ap-env-context">
            <span class="ap-header-slash" aria-hidden="true">/</span>
            <NSelect
              class="ap-env-switcher"
              :value="projectStore.activeEnvId"
              :options="envOptions"
              :loading="projectStore.envLoading"
              placeholder="选择环境"
              filterable
              size="small"
              @update:value="handleEnvSwitch"
            />
            <NPopover trigger="click" placement="bottom-start" :width="340">
              <template #trigger>
                <NButton
                  size="small"
                  quaternary
                  circle
                  :disabled="!projectStore.activeEnvironment"
                  aria-label="查看当前环境变量与服务别名"
                  title="查看当前环境变量与服务别名"
                >
                  <template #icon><Eye :size="15" /></template>
                </NButton>
              </template>
              <div v-if="projectStore.activeEnvironment" class="ap-env-peek">
                <div class="ap-env-peek-head">
                  <span>{{ projectStore.activeEnvironment.name }}</span>
                  <NButton
                    text
                    size="tiny"
                    type="primary"
                    @click="router.push(`/projects/${currentPid}/environments`)"
                  >
                    管理环境
                  </NButton>
                </div>
                <div class="ap-env-peek-url mono-text">
                  {{ projectStore.activeEnvironment.base_url }}
                </div>
                <NDivider style="margin: 8px 0" />
                <div>
                  <div class="ap-env-peek-label">点击复制变量占位符</div>
                  <div class="ap-env-peek-tags">
                    <NTag
                      v-for="(_val, key) in projectStore.activeEnvironment.global_vars || {}"
                      :key="`g-${key}`"
                      size="tiny"
                      class="ap-clickable mono-text"
                      @click="copyEnvSnippet(`{{${String(key)}}}`)"
                    >
                      <template #icon><Copy :size="10" /></template>
                      {{ String(key) }}
                    </NTag>
                    <NTag
                      v-for="sk in projectStore.activeEnvironment.secret_keys || []"
                      :key="`s-${sk}`"
                      size="tiny"
                      type="warning"
                      class="ap-clickable mono-text"
                      @click="copyEnvSnippet(`{{${sk}}}`)"
                    >
                      <template #icon><Copy :size="10" /></template>
                      {{ sk }} (***)
                    </NTag>
                    <NTag
                      v-for="(_url, alias) in projectStore.activeEnvironment.service_urls || {}"
                      :key="`svc-${alias}`"
                      size="tiny"
                      type="info"
                      class="ap-clickable mono-text"
                      @click="copyEnvSnippet(`@${String(alias)}/`)"
                    >
                      <template #icon><Copy :size="10" /></template>
                      @{{ String(alias) }}/
                    </NTag>
                    <NTag
                      v-if="projectStore.activeEnvironment.auth_config?.export_var"
                      size="tiny"
                      type="success"
                      class="ap-clickable mono-text"
                      @click="
                        copyEnvSnippet(
                          `{{${String(projectStore.activeEnvironment.auth_config.export_var)}}}`,
                        )
                      "
                    >
                      <template #icon><Copy :size="10" /></template>
                      {{ String(projectStore.activeEnvironment.auth_config.export_var) }} (自动登录)
                    </NTag>
                  </div>
                  <div
                    v-if="
                      Object.keys(projectStore.activeEnvironment.global_vars || {}).length === 0 &&
                      (projectStore.activeEnvironment.secret_keys || []).length === 0 &&
                      Object.keys(projectStore.activeEnvironment.service_urls || {}).length === 0 &&
                      !projectStore.activeEnvironment.auth_config?.export_var
                    "
                    class="ap-env-peek-empty"
                  >
                    暂无环境变量，可前往环境配置页添加
                  </div>
                </div>
              </div>
            </NPopover>
          </div>
        </template>

        <nav v-else class="ap-global-nav" aria-label="平台全局导航">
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
          aria-label="打开全局命令面板"
          title="打开全局命令面板 (Ctrl+K)"
          @click="paletteOpen = true"
        >
          <Search :size="14" />
          <span v-if="!isCompactPalette" class="ap-palette-placeholder">快速跳转或命令...</span>
          <kbd v-if="!isCompactPalette" class="ap-kbd">Ctrl K</kbd>
        </button>

        <NTooltip trigger="hover">
          <template #trigger>
            <button
              type="button"
              class="ap-health-pill"
              aria-label="刷新后端服务健康状态"
              @click="appStore.refreshHealth()"
            >
              <span class="ap-status-dot" :class="healthDotClass" />
              <span v-if="!isCompactHeader" class="mono-text">{{ healthShortLabel }}</span>
            </button>
          </template>
          <span v-if="appStore.health">
            服务: {{ appStore.health.app }} ({{ appStore.health.env }}) · 模式:
            {{ appStore.health.llm_mode }}，点击刷新
          </span>
          <span v-else>{{ appStore.healthError ?? '后端未连接，点击重试 /health' }}</span>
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
            aria-label="AI 任务中心"
            title="AI 任务中心"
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
          circle
          aria-label="切换浅色或深色主题"
          :title="appStore.isDark ? '切换为浅色主题' : '切换为深色主题'"
          @click="appStore.toggleTheme()"
        >
          <template #icon>
            <Sun v-if="appStore.isDark" :size="16" />
            <Moon v-else :size="16" />
          </template>
        </NButton>

        <NDropdown
          v-if="authStore.user"
          :options="userMenuOptions"
          trigger="click"
          @select="handleUserMenuSelect"
        >
          <button
            type="button"
            class="ap-user-pill"
            aria-label="当前用户菜单"
            :title="authStore.user.username"
          >
            <span class="ap-user-avatar mono-text">{{ userInitial }}</span>
            <span v-if="!isCompactHeader" class="ap-user-name">{{ authStore.user.username }}</span>
          </button>
        </NDropdown>
      </div>
    </NLayoutHeader>

    <NLayout :has-sider="isProjectWorkspace && !isMobile" class="ap-body-layout">
      <NLayoutSider
        v-if="isProjectWorkspace && !isMobile"
        bordered
        collapse-mode="width"
        :collapsed-width="64"
        :width="236"
        show-trigger
        :collapsed="effectiveSiderCollapsed"
        class="ap-sider"
        @update:collapsed="appStore.setSidebarCollapsed"
      >
        <div class="ap-sider-inner">
          <div v-if="!effectiveSiderCollapsed" class="ap-sider-project">
            <div class="ap-sider-project-meta">
              <span>当前项目</span>
              <span class="mono-text">#{{ currentPid }}</span>
            </div>
            <div class="ap-sider-project-name" :title="projectStore.activeProject?.name ?? ''">
              {{ projectStore.activeProject?.name ?? `项目 #${currentPid}` }}
            </div>
          </div>

          <div class="ap-sider-menu-scroll">
            <NMenu
              :collapsed="effectiveSiderCollapsed"
              :collapsed-width="64"
              :collapsed-icon-size="17"
              :indent="18"
              :value="activeNavKey"
              :options="siderMenuOptions"
              @update:value="handleMenuSelect"
            />
          </div>

          <div class="ap-sider-footer" :class="{ 'is-collapsed': effectiveSiderCollapsed }">
            <template v-for="item in visibleGlobalNavItems" :key="item.key">
              <NTooltip v-if="effectiveSiderCollapsed" placement="right">
                <template #trigger>
                  <button
                    type="button"
                    class="ap-sider-util-btn is-icon-only"
                    :aria-label="item.label"
                    @click="goGlobalPath(item.path)"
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
                @click="goGlobalPath(item.path)"
              >
                <component :is="GLOBAL_ICON_MAP[item.key]" :size="15" />
                <span>{{ item.label }}</span>
              </button>
            </template>
          </div>
        </div>
      </NLayoutSider>

      <NLayoutContent class="ap-content">
        <NAlert
          v-if="authStore.user?.must_change_password"
          type="warning"
          :bordered="true"
          style="margin-bottom: 16px"
        >
          <NSpace align="center" justify="space-between" style="width: 100%">
            <span>检测到当前账号仍在使用初始默认密码，请立即修改密码以确保生产安全。</span>
            <NButton size="tiny" type="warning" @click="handleUserMenuSelect('change-password')">
              立即修改密码
            </NButton>
          </NSpace>
        </NAlert>

        <slot />
      </NLayoutContent>
    </NLayout>

    <NDrawer v-model:show="mobileMenuOpen" placement="left" width="272">
      <NDrawerContent :title="projectStore.activeProject?.name ?? `项目 #${currentPid}`">
        <div class="ap-mobile-drawer-body">
          <div v-if="isProjectWorkspace && currentPid" class="ap-mobile-env-box">
            <div class="ap-mobile-env-label">切换项目</div>
            <NSelect
              :value="currentPid"
              :options="projectOptions"
              :loading="projectStore.loading"
              placeholder="选择项目"
              filterable
              size="small"
              style="margin-bottom: 10px"
              @update:value="(val: number | null) => val && handleProjectSwitch(val)"
            />
            <div class="ap-mobile-env-label">当前调试环境</div>
            <NSelect
              :value="projectStore.activeEnvId"
              :options="envOptions"
              :loading="projectStore.envLoading"
              placeholder="选择调试环境"
              size="small"
              @update:value="handleEnvSwitch"
            />
          </div>
          <NMenu
            :value="activeNavKey"
            :options="groupedMenuOptions"
            @update:value="handleMenuSelect"
          />
          <NDivider style="margin: 12px 0 8px" />
          <div class="ap-mobile-global-links">
            <button
              v-for="item in visibleGlobalNavItems"
              :key="item.key"
              type="button"
              class="ap-sider-util-btn"
              @click="goGlobalPath(item.path)"
            >
              <component :is="GLOBAL_ICON_MAP[item.key]" :size="15" />
              <span>{{ item.label }}</span>
            </button>
          </div>
        </div>
      </NDrawerContent>
    </NDrawer>

    <NModal v-model:show="pwdModalOpen" preset="card" title="修改登录密码" style="width: 400px; max-width: 94vw">
      <NForm label-placement="top">
        <NFormItem label="当前密码">
          <NInput v-model:value="pwdForm.current" type="password" show-password-on="click" />
        </NFormItem>
        <NFormItem label="新密码（至少 8 位，须含字母与数字）">
          <NInput v-model:value="pwdForm.next" type="password" show-password-on="click" />
        </NFormItem>
        <NSpace justify="end">
          <NButton @click="pwdModalOpen = false">取消</NButton>
          <NButton type="primary" :loading="pwdSaving" @click="handleChangePassword">保存</NButton>
        </NSpace>
      </NForm>
    </NModal>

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

.ap-env-context {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  flex-shrink: 1;
}

.ap-env-switcher {
  width: clamp(115px, 13vw, 175px);
  min-width: 110px;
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

.ap-user-pill {
  height: 30px;
  padding: 0 8px 0 4px;
  border-radius: 999px;
  border: 1px solid var(--ap-border);
  background: var(--ap-bg-surface);
  color: var(--ap-text-1);
  display: inline-flex;
  align-items: center;
  gap: 6px;
  cursor: pointer;
  font-family: var(--ap-font-sans);
  font-size: 12.5px;
  font-weight: 500;
  transition: border-color var(--ap-duration-fast) var(--ap-ease);
}

.ap-user-pill:hover {
  border-color: var(--ap-border-strong);
}

.ap-user-avatar {
  width: 22px;
  height: 22px;
  border-radius: 999px;
  background: var(--ap-accent-soft-strong);
  color: var(--ap-accent);
  font-size: 11px;
  font-weight: 700;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.ap-user-name {
  max-width: 96px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ap-body-layout {
  min-height: calc(100vh - 52px);
}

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

.ap-env-peek-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-weight: 600;
  margin-bottom: 4px;
}

.ap-env-peek-url {
  font-size: 12px;
  color: var(--ap-text-2);
  word-break: break-all;
}

.ap-env-peek-label {
  font-size: 12px;
  color: var(--ap-text-3);
  margin-bottom: 6px;
}

.ap-env-peek-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.ap-env-peek-empty {
  font-size: 12px;
  color: var(--ap-text-3);
}

.ap-clickable {
  cursor: pointer;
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

@media (max-width: 767px) {
  .ap-header {
    padding: 0 12px;
  }

  .ap-content :deep(.n-layout-scroll-container) {
    padding: 14px 14px 24px;
  }

  .ap-user-pill {
    padding: 0 4px;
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
