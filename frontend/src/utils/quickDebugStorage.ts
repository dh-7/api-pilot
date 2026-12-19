import type { DataCheckRule, HttpMethod } from '@/api/types';

export const MAX_QUICK_DEBUG_TABS = 10;
export const MAX_QUICK_DEBUG_HISTORY = 30;

const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'x-api-key',
  'cookie',
  'set-cookie',
]);
const SENSITIVE_KEY_RE = /(password|passwd|secret|token|api[_-]?key|private[_-]?key)/i;
const PLACEHOLDER_RE = /^\{\{[^{}]+\}\}$/;

export interface QuickDebugTabDraft {
  id: string;
  title: string;
  method: HttpMethod;
  path: string;
  headers: Record<string, string>;
  query: Record<string, unknown>;
  cookies: Record<string, unknown>;
  bodyMode: 'none' | 'json' | 'raw';
  jsonBodyRaw: string;
  rawBodyRaw: string;
  authProfile: string | null;
  dataChecks?: DataCheckRule[];
  runDataChecks?: boolean;
}

export interface QuickDebugHistoryEntry {
  id: string;
  timestamp: string;
  method: HttpMethod;
  path: string;
  status: string;
  statusCode: number | null;
  durationMs: number;
  authProfile: string | null;
  draft: QuickDebugTabDraft;
}

function isPlaceholder(val: unknown): boolean {
  return typeof val === 'string' && PLACEHOLDER_RE.test(val.trim());
}

/** 递归剥离敏感键的非占位符明文值，确保写入 sessionStorage 零明文凭证泄露。 */
export function sanitizeValueForSession(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeValueForSession(item));
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_RE.test(k) && v !== null && v !== undefined && v !== '' && !isPlaceholder(v)) {
        out[k] = '';
      } else {
        out[k] = sanitizeValueForSession(v);
      }
    }
    return out;
  }
  return value;
}

export function sanitizeDraftForSession(draft: QuickDebugTabDraft): QuickDebugTabDraft {
  const safeHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(draft.headers || {})) {
    const lk = k.trim().toLowerCase();
    if (SENSITIVE_HEADER_NAMES.has(lk) || SENSITIVE_KEY_RE.test(k)) {
      if (isPlaceholder(v)) {
        safeHeaders[k] = v;
      }
      continue;
    }
    safeHeaders[k] = v;
  }

  let safeJsonRaw = draft.jsonBodyRaw || '';
  if (safeJsonRaw.trim()) {
    try {
      const parsed = JSON.parse(safeJsonRaw) as unknown;
      safeJsonRaw = JSON.stringify(sanitizeValueForSession(parsed), null, 2);
    } catch {
      // 非合法 JSON 文本且疑似包含敏感字面值时清空，宁可重填不落盘明文
      if (SENSITIVE_KEY_RE.test(safeJsonRaw) && !/\{\{/.test(safeJsonRaw)) {
        safeJsonRaw = '';
      }
    }
  }

  const safeRawBody =
    draft.rawBodyRaw && SENSITIVE_KEY_RE.test(draft.rawBodyRaw) && !/\{\{/.test(draft.rawBodyRaw)
      ? ''
      : draft.rawBodyRaw || '';

  const safeDataChecks: DataCheckRule[] = Array.isArray(draft.dataChecks)
    ? draft.dataChecks.map((rule) => ({
        ...rule,
        params:
          rule.params && typeof rule.params === 'object'
            ? ((sanitizeValueForSession(rule.params) as Record<string, unknown>) ?? {})
            : {},
        redis_args: Array.isArray(rule.redis_args) ? [...rule.redis_args] : undefined,
      }))
    : [];

  return {
    id: draft.id,
    title: draft.title,
    method: draft.method,
    path: draft.path,
    headers: safeHeaders,
    query: (sanitizeValueForSession(draft.query || {}) as Record<string, unknown>) ?? {},
    cookies: (sanitizeValueForSession(draft.cookies || {}) as Record<string, unknown>) ?? {},
    bodyMode: draft.bodyMode,
    jsonBodyRaw: safeJsonRaw,
    rawBodyRaw: safeRawBody,
    authProfile: draft.authProfile,
    dataChecks: safeDataChecks,
    runDataChecks: Boolean(draft.runDataChecks),
  };
}

function tabsStorageKey(pid: number): string {
  return `apipilot_quick_debug_tabs_${pid}`;
}

function historyStorageKey(pid: number): string {
  return `apipilot_quick_debug_history_${pid}`;
}

export function loadQuickDebugTabs(pid: number): QuickDebugTabDraft[] {
  if (typeof sessionStorage === 'undefined') return [];
  try {
    const raw = sessionStorage.getItem(tabsStorageKey(pid));
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? (parsed.slice(0, MAX_QUICK_DEBUG_TABS) as QuickDebugTabDraft[]) : [];
  } catch {
    return [];
  }
}

export function saveQuickDebugTabs(pid: number, tabs: QuickDebugTabDraft[]): void {
  if (typeof sessionStorage === 'undefined') return;
  const sanitized = tabs.slice(0, MAX_QUICK_DEBUG_TABS).map(sanitizeDraftForSession);
  try {
    sessionStorage.setItem(tabsStorageKey(pid), JSON.stringify(sanitized));
  } catch {
    // 忽略配额异常
  }
}

export function loadQuickDebugHistory(pid: number): QuickDebugHistoryEntry[] {
  if (typeof sessionStorage === 'undefined') return [];
  try {
    const raw = sessionStorage.getItem(historyStorageKey(pid));
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed)
      ? (parsed.slice(0, MAX_QUICK_DEBUG_HISTORY) as QuickDebugHistoryEntry[])
      : [];
  } catch {
    return [];
  }
}

export function appendQuickDebugHistory(
  pid: number,
  entry: QuickDebugHistoryEntry,
  existing: QuickDebugHistoryEntry[],
): QuickDebugHistoryEntry[] {
  const safeEntry: QuickDebugHistoryEntry = {
    ...entry,
    draft: sanitizeDraftForSession(entry.draft),
  };
  const next = [safeEntry, ...existing].slice(0, MAX_QUICK_DEBUG_HISTORY);
  if (typeof sessionStorage !== 'undefined') {
    try {
      sessionStorage.setItem(historyStorageKey(pid), JSON.stringify(next));
    } catch {
      // 忽略配额异常
    }
  }
  return next;
}
