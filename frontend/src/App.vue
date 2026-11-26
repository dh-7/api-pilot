<script setup lang="ts">
import { computed, watchEffect } from 'vue';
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
import { darkThemeOverrides, lightThemeOverrides } from '@/styles/theme';

const appStore = useAppStore();
const theme = computed(() => (appStore.isDark ? darkTheme : null));
const themeOverrides = computed(() =>
  appStore.isDark ? darkThemeOverrides : lightThemeOverrides,
);

watchEffect(() => {
  document.documentElement.dataset.theme = appStore.isDark ? 'dark' : 'light';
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
        <AppShell>
          <RouterView />
        </AppShell>
      </NDialogProvider>
    </NMessageProvider>
  </NConfigProvider>
</template>
