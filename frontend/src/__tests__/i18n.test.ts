import { createPinia, setActivePinia } from 'pinia';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  LOCALE_STORAGE_KEY,
  applyDocumentLang,
  normalizeAppLocale,
  setI18nLocale,
  translate,
} from '@/locales';
import { useAppStore } from '@/stores/app';
import { buildCommandItems, getCommandGroupLabels } from '@/utils/commandPalette';
import { getProjectNavGroups, getVisibleGlobalNavItems } from '@/utils/navigation';

function createMemoryStorage() {
  const map = new Map<string, string>();
  return {
    getItem: (key: string) => map.get(key) ?? null,
    setItem: (key: string, value: string) => {
      map.set(key, String(value));
    },
    removeItem: (key: string) => {
      map.delete(key);
    },
    clear: () => {
      map.clear();
    },
  };
}

describe('i18n 双语架构与无 DOM/Node 环境安全性', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    vi.stubGlobal('localStorage', createMemoryStorage());
    setI18nLocale('zh-CN');
  });

  afterEach(() => {
    setI18nLocale('zh-CN');
    vi.unstubAllGlobals();
  });

  it('normalizeAppLocale 规范化语言码并默认回退 zh-CN', () => {
    expect(normalizeAppLocale(undefined)).toBe('zh-CN');
    expect(normalizeAppLocale(null)).toBe('zh-CN');
    expect(normalizeAppLocale('')).toBe('zh-CN');
    expect(normalizeAppLocale('zh')).toBe('zh-CN');
    expect(normalizeAppLocale('zh-CN')).toBe('zh-CN');
    expect(normalizeAppLocale('en')).toBe('en-US');
    expect(normalizeAppLocale('en-US')).toBe('en-US');
    expect(normalizeAppLocale('en-GB')).toBe('en-US');
  });

  it('applyDocumentLang 在 Node 无 document 或仅含 title 的伪 document 下安全无报错', () => {
    expect(() => applyDocumentLang('en-US')).not.toThrow();

    vi.stubGlobal('document', { title: '' });
    expect(() => applyDocumentLang('en-US')).not.toThrow();

    const docWithRoot = { title: '', documentElement: { lang: '' } };
    vi.stubGlobal('document', docWithRoot);
    applyDocumentLang('en-US');
    expect(docWithRoot.documentElement.lang).toBe('en-US');
    applyDocumentLang('zh-CN');
    expect(docWithRoot.documentElement.lang).toBe('zh-CN');
  });

  it('useAppStore.toggleLocale 持久化 apipilot_locale 并联动导航与命令面板文案', () => {
    const appStore = useAppStore();
    expect(appStore.locale).toBe('zh-CN');
    expect(translate('login.submitBtn')).toBe('登录工作台');

    appStore.toggleLocale();
    expect(appStore.locale).toBe('en-US');
    expect(globalThis.localStorage.getItem(LOCALE_STORAGE_KEY)).toBe('en-US');
    expect(translate('login.submitBtn')).toBe('Sign In');

    const enGroups = getProjectNavGroups();
    expect(enGroups[0]?.label).toBe('Workbench');
    const enGlobal = getVisibleGlobalNavItems(true);
    expect(enGlobal.some((item) => item.label === 'LLM Settings')).toBe(true);

    const enLabels = getCommandGroupLabels();
    expect(enLabels.workspace).toBe('Project Modules');
    const enCommands = buildCommandItems({
      activeProjectId: 1,
      activeNavKey: 'overview',
      activeEnvId: null,
      isProjectWorkspace: true,
      isDark: true,
      sidebarCollapsed: false,
      canAccessAdmin: true,
      projects: [],
      environments: [],
    });
    expect(enCommands.some((item) => item.label === 'Switch to light theme')).toBe(true);

    appStore.toggleLocale();
    expect(appStore.locale).toBe('zh-CN');
    expect(globalThis.localStorage.getItem(LOCALE_STORAGE_KEY)).toBe('zh-CN');
    expect(translate('login.submitBtn')).toBe('登录工作台');
  });
});
