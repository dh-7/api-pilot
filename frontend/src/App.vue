<script setup lang="ts">
import { computed, onBeforeUnmount, onErrorCaptured, onMounted, watchEffect } from 'vue';
import { useI18n } from 'vue-i18n';
import { useRoute, useRouter } from 'vue-router';
import {
  NButton,
  NCard,
  NConfigProvider,
  NDialogProvider,
  NMessageProvider,
  NResult,
  NSpace,
  darkTheme,
  dateEnUS,
  dateZhCN,
  enUS,
  zhCN,
} from 'naive-ui';
import { AUTH_TOKEN_STORAGE_KEY } from '@/api/client';
import AppShell from '@/components/layout/AppShell.vue';
import { useGlobalErrorBoundary } from '@/composables/useGlobalErrorBoundary';
import { applyDocumentLang } from '@/locales';
import { useAiJobsStore } from '@/stores/aiJobs';
import { useAppStore } from '@/stores/app';
import { useAuthStore } from '@/stores/auth';
import { useProjectStore } from '@/stores/project';
import { clearAllQuickDebugStorage } from '@/utils/quickDebugStorage';
import { darkThemeOverrides, lightThemeOverrides } from '@/styles/theme';

const route = useRoute();
const router = useRouter();
const { t } = useI18n();
const appStore = useAppStore();
const authStore = useAuthStore();
const aiJobsStore = useAiJobsStore();
const projectStore = useProjectStore();
const { fatalError, captureGlobalError, clearGlobalError } = useGlobalErrorBoundary();
const theme = computed(() => (appStore.isDark ? darkTheme : null));
const themeOverrides = computed(() =>
  appStore.isDark ? darkThemeOverrides : lightThemeOverrides,
);
const naiveLocale = computed(() => (appStore.locale === 'en-US' ? enUS : zhCN));
const naiveDateLocale = computed(() => (appStore.locale === 'en-US' ? dateEnUS : dateZhCN));
const isRouteReady = computed(() => route.matched.length > 0);
const isStandalonePage = computed(() => Boolean(route.meta.public));

function handleUnauthorized(): void {
  aiJobsStore.clear();
  projectStore.resetAll();
  clearAllQuickDebugStorage();
  authStore.clearLocalSession();
  // 路由尚未就绪（START_LOCATION）或已在登录页时不覆盖当前路径，防抹除 OIDC 回调 oidc_code 与深链
  if (route.matched.length > 0 && route.name !== 'login') {
    void router.replace({ name: 'login', query: { redirect: route.fullPath } });
  }
}

function handleStorageEvent(event: StorageEvent): void {
  // 仅当开启鉴权且其他标签页移除了登录令牌或清空 storage 时同步登出
  if (
    authStore.authEnabled &&
    ((event.key === AUTH_TOKEN_STORAGE_KEY && !event.newValue) || event.key === null)
  ) {
    handleUnauthorized();
  }
}

function handleRetryRecovery(): void {
  clearGlobalError();
}

function handleGoProjects(): void {
  clearGlobalError();
  void router.replace('/projects');
}

onErrorCaptured((err, _instance, info) => {
  if (captureGlobalError(err, info || 'render')) {
    return false;
  }
  return true;
});

watchEffect(() => {
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.dataset.theme = appStore.isDark ? 'dark' : 'light';
  }
  applyDocumentLang(appStore.locale);
  if (typeof document !== 'undefined' && route.matched.length > 0) {
    const titleKey = typeof route.meta.titleKey === 'string' ? route.meta.titleKey : '';
    const resolvedTitle = titleKey ? t(titleKey) : route.meta.title;
    document.title = resolvedTitle ? `${resolvedTitle} · ApiPilot` : 'ApiPilot';
  }
});

onMounted(() => {
  window.addEventListener('apipilot:unauthorized', handleUnauthorized);
  window.addEventListener('storage', handleStorageEvent);
});

onBeforeUnmount(() => {
  window.removeEventListener('apipilot:unauthorized', handleUnauthorized);
  window.removeEventListener('storage', handleStorageEvent);
});
</script>

<template>
  <NConfigProvider
    :theme="theme"
    :theme-overrides="themeOverrides"
    :locale="naiveLocale"
    :date-locale="naiveDateLocale"
  >
    <NMessageProvider>
      <NDialogProvider>
        <div
          v-if="fatalError"
          class="ap-fatal-screen"
        >
          <NCard class="ap-fatal-card">
            <NResult
              status="error"
              :title="t('fatal.title')"
              :description="fatalError.message"
            >
              <template #footer>
                <NSpace justify="center">
                  <NButton type="primary" @click="handleRetryRecovery">{{ t('fatal.retry') }}</NButton>
                  <NButton @click="handleGoProjects">{{ t('fatal.goProjects') }}</NButton>
                </NSpace>
              </template>
            </NResult>
          </NCard>
        </div>
        <template v-else-if="isRouteReady">
          <RouterView v-if="isStandalonePage" />
          <AppShell v-else>
            <RouterView />
          </AppShell>
        </template>
      </NDialogProvider>
    </NMessageProvider>
  </NConfigProvider>
</template>

<style scoped>
.ap-fatal-screen {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
  background: var(--ap-bg-canvas);
}

.ap-fatal-card {
  max-width: 520px;
  width: 100%;
}
</style>
