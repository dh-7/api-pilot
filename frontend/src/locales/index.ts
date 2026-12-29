import { createI18n } from 'vue-i18n';
import enUS from '@/locales/en-US';
import zhCN from '@/locales/zh-CN';

export type AppLocale = 'zh-CN' | 'en-US';

export const LOCALE_STORAGE_KEY = 'apipilot_locale';

export function normalizeAppLocale(raw: string | null | undefined): AppLocale {
  if (!raw) return 'zh-CN';
  const lowered = raw.trim().toLowerCase();
  if (lowered === 'en' || lowered === 'en-us' || lowered.startsWith('en-')) {
    return 'en-US';
  }
  return 'zh-CN';
}

function readStoredLocale(): AppLocale {
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      return normalizeAppLocale(window.localStorage.getItem(LOCALE_STORAGE_KEY));
    }
    if (typeof globalThis.localStorage !== 'undefined') {
      return normalizeAppLocale(globalThis.localStorage.getItem(LOCALE_STORAGE_KEY));
    }
  } catch {
    // 隐私模式或 Node 测试环境回退默认语言
  }
  return 'zh-CN';
}

export function applyDocumentLang(locale: AppLocale): void {
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.lang = locale;
  }
}

const initialLocale = readStoredLocale();

export const i18n = createI18n({
  legacy: false,
  locale: initialLocale,
  fallbackLocale: 'zh-CN',
  messages: {
    'zh-CN': zhCN,
    'en-US': enUS,
  },
});

export function setI18nLocale(locale: AppLocale): void {
  const normalized = normalizeAppLocale(locale);
  i18n.global.locale.value = normalized;
  applyDocumentLang(normalized);
}

export function translate(key: string, params?: Record<string, unknown>): string {
  return params ? i18n.global.t(key, params) : i18n.global.t(key);
}
