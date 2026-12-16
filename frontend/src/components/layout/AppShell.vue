<script setup lang="ts">
import {
  computed,
  h,
  onBeforeUnmount,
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
  NBreadcrumb,
  NBreadcrumbItem,
  NButton,
  NDrawer,
  NDrawerContent,
  NDropdown,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NIcon,
  NLayout,
  NLayoutContent,
  NLayoutHeader,
  NLayoutSider,
  NMenu,
  NSelect,
  NSpace,
  NTag,
  NTooltip,
  type MenuOption,
  useMessage,
  type DropdownOption,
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
  Menu,
  Moon,
  RefreshCw,
  Rocket,
  Shield,
  Sparkles,
  Sun,
  Table2,
  UserCircle,
  Wrench,
} from 'lucide-vue-next';
import AiGenerationJobsDrawer from '@/components/ai/AiGenerationJobsDrawer.vue';
import { useAppStore } from '@/stores/app';
import { changeOwnPassword } from '@/api/auth';
import { extractApiErrorMessage } from '@/api/client';
import { useAiJobsStore } from '@/stores/aiJobs';
import { useAuthStore } from '@/stores/auth';
import { useProjectStore } from '@/stores/project';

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

const windowWidth = ref(typeof window !== 'undefined' ? window.innerWidth : 1280);
const mobileMenuOpen = ref(false);

function onResize(): void {
  windowWidth.value = window.innerWidth;
  if (windowWidth.value >= 768) {
    mobileMenuOpen.value = false;
  }
}

const isMobile = computed(() => windowWidth.value < 768);
const isCompactHeader = computed(() => windowWidth.value < 640);
const effectiveSiderCollapsed = computed(() =>
  windowWidth.value < 1024 ? true : appStore.sidebarCollapsed,
);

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

const projectOptions = computed<SelectOption[]>(() =>
  projectStore.projects.map((proj) => ({
    label: `${proj.name} (#${proj.id})`,
    value: proj.id,
  })),
);

const menuOptions = computed<MenuOption[]>(() => {
  const pid = currentPid.value;
  if (!pid) {
    return [];
  }
  return [
    {
      label: '项目概览',
      key: 'overview',
      icon: renderIcon(LayoutDashboard),
    },
    {
      label: '接口资产 & AI',
      key: 'endpoints',
      icon: renderIcon(Boxes),
    },
    {
      label: '测试用例库',
      key: 'cases',
      icon: renderIcon(FileCode2),
    },
    {
      label: 'DDT 数据文件',
      key: 'data-files',
      icon: renderIcon(Table2),
    },
    {
      label: '测试集编排',
      key: 'suites',
      icon: renderIcon(ListChecks),
    },
    {
      label: '运行历史与诊断',
      key: 'runs',
      icon: renderIcon(Activity),
    },
    {
      label: '环境配置',
      key: 'environments',
      icon: renderIcon(Globe),
    },
    {
      label: '质量运营 & 定时',
      key: 'quality-ops',
      icon: renderIcon(Clock),
    },
    {
      label: '协作 & 安全审计',
      key: 'access',
      icon: renderIcon(Shield),
    },
  ];
});

const activeNavKey = computed<string>(() => {
  return typeof route.meta.navKey === 'string' ? route.meta.navKey : 'overview';
});

const healthTagType = computed<'success' | 'error' | 'warning'>(() => {
  if (!appStore.health) {
    return appStore.healthError ? 'error' : 'warning';
  }
  return appStore.health.status === 'ok' ? 'success' : 'warning';
});

const healthLabel = computed<string>(() => {
  if (appStore.healthLoading && !appStore.health) {
    return isCompactHeader.value ? '连接中' : '连接检查中...';
  }
  if (!appStore.health) {
    return isCompactHeader.value ? '离线' : '后端未连接';
  }
  return isCompactHeader.value ? appStore.health.llm_mode : `在线 · ${appStore.health.llm_mode}`;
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

const userMenuOptions = computed<DropdownOption[]>(() => {
  const opts: DropdownOption[] = [
    { label: '修改密码', key: 'change-password' },
  ];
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
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    pwdSaving.value = false;
  }
}

watch(
  currentPid,
  (pid) => {
    aiJobsStore.bindProject(pid ?? null);
  },
  { immediate: true },
);

onMounted(() => {
  window.addEventListener('resize', onResize);
  void appStore.refreshHealth();
  void authStore.bootstrap();
  void projectStore.loadProjects();
});

onBeforeUnmount(() => {
  window.removeEventListener('resize', onResize);
});
</script>

<template>
  <NLayout style="min-height: 100vh">
    <NLayoutHeader bordered class="app-header">
      <div class="header-left">
        <NButton
          v-if="isMobile && isProjectWorkspace"
          size="small"
          quaternary
          circle
          aria-label="打开导航菜单"
          @click="mobileMenuOpen = true"
        >
          <template #icon><Menu :size="18" /></template>
        </NButton>

        <div class="brand" role="button" tabindex="0" @click="router.push('/projects')">
          <Rocket :size="20" class="brand-icon" />
          <span class="brand-name">ApiPilot</span>
          <NTag v-if="!isCompactHeader" size="tiny" :bordered="false" type="success">v0.2.0</NTag>
        </div>

        <NSelect
          class="project-switcher"
          :value="currentPid"
          :options="projectOptions"
          :loading="projectStore.loading"
          placeholder="切换或选择项目"
          clearable
          filterable
          size="small"
          @update:value="(val: number | null) => val && handleProjectSwitch(val)"
        />
      </div>

      <NSpace align="center" :size="isCompactHeader ? 4 : 10" :wrap="false">
        <NTooltip trigger="hover">
          <template #trigger>
            <NTag
              :type="healthTagType"
              size="small"
              round
              class="clickable-tag"
              @click="appStore.refreshHealth()"
            >
              <template #icon>
                <RefreshCw :size="12" :class="{ spin: appStore.healthLoading }" />
              </template>
              {{ healthLabel }}
            </NTag>
          </template>
          <span v-if="appStore.health">
            服务: {{ appStore.health.app }} ({{ appStore.health.env }}) | 模式: {{ appStore.health.llm_mode }}，点击刷新
          </span>
          <span v-else>{{ appStore.healthError ?? '点击重试 /health 检查' }}</span>
        </NTooltip>

        <NButton
          size="small"
          quaternary
          :circle="isCompactHeader"
          :type="route.name === 'projects' ? 'primary' : 'default'"
          aria-label="项目广场"
          @click="router.push('/projects')"
        >
          <template #icon>
            <FolderKanban :size="16" />
          </template>
          <span v-if="!isCompactHeader">项目广场</span>
        </NButton>

        <NButton
          size="small"
          quaternary
          :circle="isCompactHeader"
          :type="route.name === 'llm-settings' ? 'primary' : 'default'"
          aria-label="LLM 配置"
          @click="router.push('/settings/llm')"
        >
          <template #icon>
            <Bot :size="16" />
          </template>
          <span v-if="!isCompactHeader">LLM 配置</span>
        </NButton>

        <NButton
          v-if="authStore.isSuperadmin || !authStore.authEnabled"
          size="small"
          quaternary
          :circle="isCompactHeader"
          :type="route.name === 'admin-ops' ? 'primary' : 'default'"
          aria-label="系统运维"
          @click="router.push('/admin')"
        >
          <template #icon>
            <Wrench :size="16" />
          </template>
          <span v-if="!isCompactHeader">系统运维</span>
        </NButton>

        <NDropdown
          v-if="authStore.user"
          :options="userMenuOptions"
          trigger="click"
          @select="handleUserMenuSelect"
        >
          <NButton size="small" quaternary :circle="isCompactHeader" aria-label="当前用户">
            <template #icon>
              <UserCircle :size="16" />
            </template>
            <span v-if="!isCompactHeader">{{ authStore.user.username }}</span>
          </NButton>
        </NDropdown>

        <NBadge
          v-if="currentPid"
          :value="aiJobsStore.badgeCount"
          :show="aiJobsStore.badgeCount > 0"
          :type="aiJobsStore.activeCount > 0 ? 'info' : 'success'"
        >
          <NButton
            size="small"
            quaternary
            :circle="isCompactHeader"
            :type="aiJobsStore.activeCount > 0 ? 'primary' : 'default'"
            aria-label="AI 任务中心"
            @click="aiJobsStore.openDrawer()"
          >
            <template #icon>
              <Sparkles :size="16" :class="{ spin: aiJobsStore.activeCount > 0 }" />
            </template>
            <span v-if="!isCompactHeader">AI 任务</span>
          </NButton>
        </NBadge>

        <NButton size="small" quaternary circle aria-label="切换主题" @click="appStore.toggleTheme()">
          <template #icon>
            <Sun v-if="appStore.isDark" :size="16" />
            <Moon v-else :size="16" />
          </template>
        </NButton>
      </NSpace>
    </NLayoutHeader>

    <NLayout :has-sider="isProjectWorkspace && !isMobile" style="min-height: calc(100vh - 56px)">
      <NLayoutSider
        v-if="isProjectWorkspace && !isMobile"
        bordered
        collapse-mode="width"
        :collapsed-width="64"
        :width="228"
        show-trigger
        :collapsed="effectiveSiderCollapsed"
        @update:collapsed="appStore.setSidebarCollapsed"
      >
        <div class="sider-project-banner" v-if="!effectiveSiderCollapsed">
          <div class="sider-project-label">当前工作区</div>
          <div class="sider-project-title">
            {{ projectStore.activeProject?.name ?? `项目 #${currentPid}` }}
          </div>
        </div>
        <NMenu
          :collapsed="effectiveSiderCollapsed"
          :collapsed-width="64"
          :collapsed-icon-size="18"
          :value="activeNavKey"
          :options="menuOptions"
          @update:value="handleMenuSelect"
        />
      </NLayoutSider>

      <NLayoutContent class="app-content">
        <NAlert
          v-if="authStore.user?.must_change_password"
          type="warning"
          :bordered="true"
          style="margin-bottom: 14px"
        >
          <NSpace align="center" justify="space-between" style="width: 100%">
            <span>检测到当前账号仍在使用初始默认密码，请立即修改密码以确保生产安全。</span>
            <NButton size="tiny" type="warning" @click="handleUserMenuSelect('change-password')">
              立即修改密码
            </NButton>
          </NSpace>
        </NAlert>

        <div class="breadcrumb-bar">
          <NBreadcrumb>
            <NBreadcrumbItem @click="router.push('/projects')">ApiPilot</NBreadcrumbItem>
            <NBreadcrumbItem
              v-if="isProjectWorkspace && currentPid"
              @click="router.push(`/projects/${currentPid}/overview`)"
            >
              {{ projectStore.activeProject?.name ?? `项目 #${currentPid}` }}
            </NBreadcrumbItem>
            <NBreadcrumbItem>{{ route.meta.title ?? '工作台' }}</NBreadcrumbItem>
          </NBreadcrumb>
        </div>

        <slot />
      </NLayoutContent>
    </NLayout>

    <NDrawer v-model:show="mobileMenuOpen" placement="left" width="260">
      <NDrawerContent :title="projectStore.activeProject?.name ?? `项目 #${currentPid}`">
        <NMenu
          :value="activeNavKey"
          :options="menuOptions"
          @update:value="handleMenuSelect"
        />
      </NDrawerContent>
    </NDrawer>
    <NModal v-model:show="pwdModalOpen" preset="card" title="修改登录密码" style="width: 400px">
      <NForm>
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
    <AiGenerationJobsDrawer />
  </NLayout>
</template>

<style scoped>
.app-header {
  height: 56px;
  padding: 0 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.header-left {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}

.brand {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  cursor: pointer;
  user-select: none;
  flex-shrink: 0;
}

.brand-icon {
  color: #10b981;
}

.brand-name {
  font-size: 16px;
  font-weight: 700;
  letter-spacing: -0.02em;
}

.project-switcher {
  width: 240px;
}

.clickable-tag {
  cursor: pointer;
}

.sider-project-banner {
  padding: 14px 18px 10px;
  border-bottom: 1px solid var(--ap-border-subtle);
  margin-bottom: 6px;
}

.sider-project-label {
  font-size: 11px;
  opacity: 0.65;
  margin-bottom: 2px;
}

.sider-project-title {
  font-size: 14px;
  font-weight: 600;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.app-content :deep(.n-layout-scroll-container) {
  padding: 20px 24px;
}

.breadcrumb-bar {
  margin-bottom: 16px;
}

.spin {
  animation: spin 1s linear infinite;
}

@keyframes spin {
  from {
    transform: rotate(0deg);
  }
  to {
    transform: rotate(360deg);
  }
}

@media (max-width: 767px) {
  .app-header {
    padding: 0 12px;
  }

  .project-switcher {
    width: 135px;
  }

  .app-content :deep(.n-layout-scroll-container) {
    padding: 14px 12px;
  }
}
</style>
