import { defineStore } from 'pinia';
import { ref } from 'vue';
import { fetchHealth } from '@/api/health';
import type { HealthResponse } from '@/api/types';

const THEME_STORAGE_KEY = 'apipilot_theme_dark';
const SIDEBAR_STORAGE_KEY = 'apipilot_sidebar_collapsed';

export const useAppStore = defineStore('app', () => {
  const health = ref<HealthResponse | null>(null);
  const healthLoading = ref(false);
  const healthError = ref<string | null>(null);

  const isDark = ref<boolean>(localStorage.getItem(THEME_STORAGE_KEY) === 'true');
  const sidebarCollapsed = ref<boolean>(localStorage.getItem(SIDEBAR_STORAGE_KEY) === 'true');

  async function refreshHealth(): Promise<void> {
    healthLoading.value = true;
    healthError.value = null;
    try {
      health.value = await fetchHealth();
    } catch (error) {
      health.value = null;
      healthError.value = error instanceof Error ? error.message : '后端健康检查失败';
    } finally {
      healthLoading.value = false;
    }
  }

  function toggleTheme(): void {
    isDark.value = !isDark.value;
    localStorage.setItem(THEME_STORAGE_KEY, String(isDark.value));
  }

  function setSidebarCollapsed(collapsed: boolean): void {
    sidebarCollapsed.value = collapsed;
    localStorage.setItem(SIDEBAR_STORAGE_KEY, String(collapsed));
  }

  return {
    health,
    healthLoading,
    healthError,
    isDark,
    sidebarCollapsed,
    refreshHealth,
    toggleTheme,
    setSidebarCollapsed,
  };
});
