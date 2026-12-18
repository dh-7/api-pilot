<script setup lang="ts">
import { computed, onBeforeUnmount, onErrorCaptured, onMounted, watchEffect } from 'vue';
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
  dateZhCN,
  zhCN,
} from 'naive-ui';
import AppShell from '@/components/layout/AppShell.vue';
import { useGlobalErrorBoundary } from '@/composables/useGlobalErrorBoundary';
import { useAiJobsStore } from '@/stores/aiJobs';
import { useAppStore } from '@/stores/app';
import { useAuthStore } from '@/stores/auth';
import { useProjectStore } from '@/stores/project';
import { darkThemeOverrides, lightThemeOverrides } from '@/styles/theme';

const route = useRoute();
const router = useRouter();
const appStore = useAppStore();
const authStore = useAuthStore();
const aiJobsStore = useAiJobsStore();
const projectStore = useProjectStore();
const { fatalError, captureGlobalError, clearGlobalError } = useGlobalErrorBoundary();
const theme = computed(() => (appStore.isDark ? darkTheme : null));
const themeOverrides = computed(() =>
  appStore.isDark ? darkThemeOverrides : lightThemeOverrides,
);
const isStandalonePage = computed(() => Boolean(route.meta.public));

function handleUnauthorized(): void {
  aiJobsStore.clear();
  projectStore.clearProjectEnvironments();
  authStore.clearLocalSession();
  if (route.name !== 'login') {
    void router.replace({ name: 'login', query: { redirect: route.fullPath } });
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
  if (typeof document !== 'undefined') {
    document.documentElement.dataset.theme = appStore.isDark ? 'dark' : 'light';
  }
});

onMounted(() => {
  window.addEventListener('apipilot:unauthorized', handleUnauthorized);
});

onBeforeUnmount(() => {
  window.removeEventListener('apipilot:unauthorized', handleUnauthorized);
});
</script>

<template>
  <NConfigProvider
    :theme="theme"
    :theme-overrides="themeOverrides"
    :locale="zhCN"
    :date-locale="dateZhCN"
  >
    <NMessageProvider>
      <NDialogProvider>
        <div
          v-if="fatalError"
          style="min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 24px"
        >
          <NCard style="max-width: 560px; width: 100%">
            <NResult
              status="error"
              title="页面发生意外错误"
              :description="fatalError.message"
            >
              <template #footer>
                <NSpace justify="center">
                  <NButton type="primary" @click="handleRetryRecovery">重试恢复</NButton>
                  <NButton @click="handleGoProjects">返回项目广场</NButton>
                </NSpace>
              </template>
            </NResult>
          </NCard>
        </div>
        <template v-else>
          <RouterView v-if="isStandalonePage" />
          <AppShell v-else>
            <RouterView />
          </AppShell>
        </template>
      </NDialogProvider>
    </NMessageProvider>
  </NConfigProvider>
</template>