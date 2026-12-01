<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, watchEffect } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  NConfigProvider,
  NMessageProvider,
  NDialogProvider,
  darkTheme,
  zhCN,
  dateZhCN,
} from 'naive-ui';
import AppShell from '@/components/layout/AppShell.vue';
import { useAppStore } from '@/stores/app';
import { useAuthStore } from '@/stores/auth';
import { darkThemeOverrides, lightThemeOverrides } from '@/styles/theme';

const route = useRoute();
const router = useRouter();
const appStore = useAppStore();
const authStore = useAuthStore();
const theme = computed(() => (appStore.isDark ? darkTheme : null));
const themeOverrides = computed(() =>
  appStore.isDark ? darkThemeOverrides : lightThemeOverrides,
);
const isStandalonePage = computed(() => Boolean(route.meta.public));

function handleUnauthorized(): void {
  authStore.logout();
  if (route.name !== 'login') {
    void router.replace({ name: 'login', query: { redirect: route.fullPath } });
  }
}

watchEffect(() => {
  document.documentElement.dataset.theme = appStore.isDark ? 'dark' : 'light';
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
        <RouterView v-if="isStandalonePage" />
        <AppShell v-else>
          <RouterView />
        </AppShell>
      </NDialogProvider>
    </NMessageProvider>
  </NConfigProvider>
</template>