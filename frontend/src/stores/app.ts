import { defineStore } from 'pinia';
import { ref } from 'vue';
import { fetchHealth } from '@/api/health';
import type { HealthResponse } from '@/api/types';
import {
  LOCALE_STORAGE_KEY,
  normalizeAppLocale,
  setI18nLocale,
  type AppLocale,
} from '@/locales';

const THEME_STORAGE_KEY = 'apipilot_theme_dark';
const SIDEBAR_STORAGE_KEY = 'apipilot_sidebar_collapsed';

function safeGetStorageItem(key: string): string | null {
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      return window.localStorage.getItem(key);
    }
    if (typeof globalThis.localStorage !== 'undefined') {
      return globalThis.localStorage.getItem(key);
    }
  } catch {
    return null;
  }
  return null;
}

function safeSetStorageItem(key: string, value: string): void {
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      window.localStorage.setItem(key, value);
      return;
    }
    if (typeof globalThis.localStorage !== 'undefined') {
      globalThis.localStorage.setItem(key, value);
    }
  } catch {
    // 隐私模式或受限存储忽略持久化失败
  }
}

export const useAppStore = defineStore('app', () => {
  const health = ref<HealthResponse | null>(null);
  const healthLoading = ref(false);
  const healthError = ref<string | null>(null);

  const isDark = ref<boolean>(safeGetStorageItem(THEME_STORAGE_KEY) === 'true');
  const sidebarCollapsed = ref<boolean>(safeGetStorageItem(SIDEBAR_STORAGE_KEY) === 'true');
  const locale = ref<AppLocale>(normalizeAppLocale(safeGetStorageItem(LOCALE_STORAGE_KEY)));
  setI18nLocale(locale.value);

  async function refreshHealth(): Promise<void> {
    healthLoading.value = true;
    healthError.value = null;
    try {
      health.value = await fetchHealth();
    } catch (error) {
      health.value = null;
      healthError.value = error instanceof Error ? error.message : null;
    } finally {
      healthLoading.value = false;
    }
  }

  function toggleTheme(): void {
    isDark.value = !isDark.value;
    safeSetStorageItem(THEME_STORAGE_KEY, String(isDark.value));
  }

  function setSidebarCollapsed(collapsed: boolean): void {
    sidebarCollapsed.value = collapsed;
    safeSetStorageItem(SIDEBAR_STORAGE_KEY, String(collapsed));
  }

  function setLocale(next: AppLocale): void {
    const normalized = normalizeAppLocale(next);
    locale.value = normalized;
    setI18nLocale(normalized);
    safeSetStorageItem(LOCALE_STORAGE_KEY, normalized);
  }

  function toggleLocale(): void {
    setLocale(locale.value === 'zh-CN' ? 'en-US' : 'zh-CN');
  }

  return {
    health,
    healthLoading,
    healthError,
    isDark,
    sidebarCollapsed,
    locale,
    refreshHealth,
    toggleTheme,
    setSidebarCollapsed,
    setLocale,
    toggleLocale,
  };
});
