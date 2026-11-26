import type { GlobalThemeOverrides } from 'naive-ui';

const SHARED_COMMON: NonNullable<GlobalThemeOverrides['common']> = {
  primaryColor: '#10b981',
  primaryColorHover: '#059669',
  primaryColorPressed: '#047857',
  primaryColorSuppl: '#34d399',
  borderRadius: '8px',
  borderRadiusSmall: '6px',
  fontFamily:
    "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'PingFang SC', 'Microsoft YaHei', sans-serif",
  fontFamilyMono:
    "'JetBrains Mono', 'Fira Code', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
};

export const lightThemeOverrides: GlobalThemeOverrides = {
  common: {
    ...SHARED_COMMON,
    bodyColor: '#f8fafc',
    cardColor: '#ffffff',
    modalColor: '#ffffff',
    popoverColor: '#ffffff',
    tableHeaderColor: '#f1f5f9',
  },
  Card: {
    borderRadius: '10px',
    borderColor: 'rgba(15, 23, 42, 0.08)',
  },
  Layout: {
    headerColor: '#ffffff',
    siderColor: '#ffffff',
  },
};

export const darkThemeOverrides: GlobalThemeOverrides = {
  common: {
    ...SHARED_COMMON,
    bodyColor: '#0b1120',
    cardColor: '#111827',
    modalColor: '#111827',
    popoverColor: '#1f2937',
    tableHeaderColor: '#1f2937',
  },
  Card: {
    borderRadius: '10px',
    borderColor: 'rgba(148, 163, 184, 0.14)',
  },
  Layout: {
    headerColor: '#111827',
    siderColor: '#111827',
  },
};
