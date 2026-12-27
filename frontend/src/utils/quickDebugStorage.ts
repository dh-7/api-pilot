import type { DataCheckRule, HttpMethod, PreVarStep, WebSocketSpec } from '@/api/types';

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
const SENSITIVE_COOKIE_KEY_RE = /(session|sid|jsessionid|phpsessid|csrf|xsrf|auth|token|jwt|secret|password|key)/i;
const PLACEHOLDER_RE = /^\{\{[^{}]+\}\}$/;
// 负向前瞻跳过以 {{ 开头的变量占位符，确保 token={{t}}&password=realpwd 仅脱敏明文
const INLINE_SENSITIVE_KV_RE =
  /((?:"|')?(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?token|refresh[_-]?token)(?:"|')?\s*[:=]\s*)(?:"((?!\{\{)[^"]+)"|'((?!\{\{)[^']+)'|((?!\{\{)[^\s&'",;}{]+))/gi;
const INLINE_BEARER_RE = /(Bearer\s+)(?!\{\{)[A-Za-z0-9._\-+/=]{8,}/gi;
const INLINE_SK_RE = /(?<!\{\{)\bsk-[A-Za-z0-9_-]{8,}\b/gi;
const RAW_TOKEN_PATTERN_RE = /(Bearer\s+[A-Za-z0-9._\-+/=]{8,}|\bsk-[A-Za-z0-9_-]{8,}\b)/i;
const QUICK_DEBUG_KEY_PREFIX = 'apipilot_quick_debug_';

export interface QuickDebugTabDraft {
  id: string;
  title: string;
  method: HttpMethod;
  path: string;
  headers: Record<string, string>;
  query: Record<string, unknown>;
  cookies: Record<string, unknown>;
  bodyMode: 'none' | 'json' | 'raw' | 'graphql';
  jsonBodyRaw: string;
  rawBodyRaw: string;
  graphqlQuery?: string;
  graphqlVariablesRaw?: string;
  graphqlOperationName?: string;
  sseEnabled?: boolean;
  sseMaxEvents?: number | null;
  sseStreamTimeoutMs?: number | null;
  sseStopOnData?: string;
  websocketEnabled?: boolean;
  websocket?: WebSocketSpec | null;
  authProfile: string | null;
  preVars?: PreVarStep[];
  postVars?: PreVarStep[];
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

function sanitizeRawTextForSession(raw: string): string {
  if (!raw) return '';
  const hasTemplate = /\{\{/.test(raw);
  const looksSensitive = SENSITIVE_KEY_RE.test(raw) || RAW_TOKEN_PATTERN_RE.test(raw);
  if (!looksSensitive) return raw;
  // 无占位符时保持清空契约（兼容 phase18QaPower 单测）
  if (!hasTemplate) return '';
  return raw
    .replace(INLINE_SENSITIVE_KV_RE, (_m, prefix: string, dq?: string, sq?: string) => {
      if (dq !== undefined) return `${prefix}"***"`;
      if (sq !== undefined) return `${prefix}'***'`;
      return `${prefix}***`;
    })
    .replace(INLINE_BEARER_RE, '$1***')
    .replace(INLINE_SK_RE, '***');
}

function sanitizeCookiesForSession(cookies: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(cookies || {})) {
    if (SENSITIVE_COOKIE_KEY_RE.test(k) && v !== null && v !== undefined && v !== '' && !isPlaceholder(v)) {
      out[k] = '';
    } else {
      out[k] = sanitizeValueForSession(v);
    }
  }
  return out;
}

function sanitizeWebSocketValueForSession(value: unknown): unknown {
  if (typeof value === 'string') {
    return sanitizeRawTextForSession(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeWebSocketValueForSession(item));
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_RE.test(k) && v !== null && v !== undefined && v !== '' && !isPlaceholder(v)) {
        out[k] = '';
      } else {
        out[k] = sanitizeWebSocketValueForSession(v);
      }
    }
    return out;
  }
  return value;
}

/** 对 WebSocket steps 的出站 data 同时执行敏感键与内联密文（Bearer/sk-/key=value）脱敏。 */
function sanitizeWebSocketSpecForSession(
  spec: WebSocketSpec | null | undefined,
): WebSocketSpec | null | undefined {
  if (spec === null) return null;
  if (!spec || typeof spec !== 'object') return spec;
  const steps = Array.isArray(spec.steps)
    ? spec.steps.map((step) => {
        if (!step || typeof step !== 'object') return step;
        const next: WebSocketSpec['steps'][number] = { ...step };
        if (next.action === 'send_text' && typeof next.data === 'string') {
          next.data = sanitizeRawTextForSession(next.data);
        } else if (next.data !== undefined && next.data !== null) {
          next.data = sanitizeWebSocketValueForSession(next.data);
        }
        return next;
      })
    : [];
  return {
    ...spec,
    steps,
  };
}

function sanitizeRedisArgsForSession(args: unknown[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i += 1) {
    const val = String(args[i] ?? '');
    const prev = i > 0 ? String(args[i - 1] ?? '').trim().toUpperCase() : '';
    const isAuthArg = prev === 'AUTH';
    const isLongOpaque = !isPlaceholder(val) && val.length >= 24 && /^[A-Za-z0-9._\-+/=:]+$/.test(val);
    if (
      !isPlaceholder(val) &&
      (isAuthArg || SENSITIVE_KEY_RE.test(val) || RAW_TOKEN_PATTERN_RE.test(val) || isLongOpaque)
    ) {
      out.push('');
    } else {
      out.push(val);
    }
  }
  return out;
}

function sanitizePreVarsForSession(steps: PreVarStep[] | undefined): PreVarStep[] {
  if (!Array.isArray(steps)) return [];
  return steps.map((step) => {
    const kind = step.kind ?? ('preset' in step ? 'preset' : 'helper' in step ? 'helper' : 'expr');
    if (kind === 'preset' && 'preset' in step) {
      return {
        kind: 'preset',
        preset: step.preset,
        ...(step.when ? { when: step.when } : {}),
      };
    }
    if (kind === 'helper' && 'helper' in step) {
      return {
        ...step,
        kind: 'helper',
        query:
          step.query && typeof step.query === 'object'
            ? ((sanitizeValueForSession(step.query) as Record<string, unknown>) ?? {})
            : {},
        json_body:
          step.json_body !== undefined && step.json_body !== null
            ? sanitizeValueForSession(step.json_body)
            : step.json_body,
      };
    }
    const exprStep = step as Extract<PreVarStep, { expr: string }>;
    const rawExpr = exprStep.expr ?? '';
    const isSensitiveStep = Boolean(exprStep.sensitive) || SENSITIVE_KEY_RE.test(exprStep.name || '');
    // 敏感步骤仅保留含 {{...}} 模板引用的表达式，剥离纯明文硬编码并清洗内联密文
    const safeExpr = isSensitiveStep
      ? /\{\{/.test(rawExpr)
        ? sanitizeRawTextForSession(rawExpr)
        : ''
      : sanitizeRawTextForSession(rawExpr);
    return {
      kind: 'expr',
      name: exprStep.name,
      expr: safeExpr,
      ...(exprStep.sensitive ? { sensitive: true } : {}),
      ...(step.when ? { when: step.when } : {}),
    };
  });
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
      safeJsonRaw = sanitizeRawTextForSession(safeJsonRaw);
    }
  }

  const safeRawBody = draft.rawBodyRaw ? sanitizeRawTextForSession(draft.rawBodyRaw) : '';
  let safeGqlVarsRaw = draft.graphqlVariablesRaw || '';
  if (safeGqlVarsRaw.trim()) {
    try {
      const parsedGqlVars = JSON.parse(safeGqlVarsRaw) as unknown;
      safeGqlVarsRaw = JSON.stringify(sanitizeValueForSession(parsedGqlVars), null, 2);
    } catch {
      safeGqlVarsRaw = sanitizeRawTextForSession(safeGqlVarsRaw);
    }
  }
  const safeGqlQuery = draft.graphqlQuery ? sanitizeRawTextForSession(draft.graphqlQuery) : '';

  const safeDataChecks: DataCheckRule[] = Array.isArray(draft.dataChecks)
    ? draft.dataChecks.map((rule) => ({
        ...rule,
        params:
          rule.params && typeof rule.params === 'object'
            ? ((sanitizeValueForSession(rule.params) as Record<string, unknown>) ?? {})
            : {},
        redis_args: Array.isArray(rule.redis_args)
          ? sanitizeRedisArgsForSession(rule.redis_args)
          : undefined,
      }))
    : [];

  return {
    id: draft.id,
    title: draft.title,
    method: draft.method,
    path: draft.path,
    headers: safeHeaders,
    query: (sanitizeValueForSession(draft.query || {}) as Record<string, unknown>) ?? {},
    cookies: sanitizeCookiesForSession(draft.cookies || {}),
    bodyMode: draft.bodyMode,
    jsonBodyRaw: safeJsonRaw,
    rawBodyRaw: safeRawBody,
    ...(draft.graphqlQuery !== undefined ? { graphqlQuery: safeGqlQuery } : {}),
    ...(draft.graphqlVariablesRaw !== undefined ? { graphqlVariablesRaw: safeGqlVarsRaw } : {}),
    ...(draft.graphqlOperationName !== undefined
      ? { graphqlOperationName: draft.graphqlOperationName }
      : {}),
    ...(draft.sseEnabled !== undefined ? { sseEnabled: Boolean(draft.sseEnabled) } : {}),
    ...(draft.sseMaxEvents !== undefined ? { sseMaxEvents: draft.sseMaxEvents } : {}),
    ...(draft.sseStreamTimeoutMs !== undefined
      ? { sseStreamTimeoutMs: draft.sseStreamTimeoutMs }
      : {}),
    ...(draft.sseStopOnData !== undefined ? { sseStopOnData: draft.sseStopOnData } : {}),
    ...(draft.websocketEnabled !== undefined
      ? { websocketEnabled: Boolean(draft.websocketEnabled) }
      : {}),
    ...(draft.websocket !== undefined
      ? { websocket: sanitizeWebSocketSpecForSession(draft.websocket) }
      : {}),
    authProfile: draft.authProfile,
    preVars: sanitizePreVarsForSession(draft.preVars),
    postVars: sanitizePreVarsForSession(draft.postVars),
    dataChecks: safeDataChecks,
    runDataChecks: Boolean(draft.runDataChecks),
  };
}

export function clearAllQuickDebugStorage(): void {
  if (typeof sessionStorage === 'undefined') return;
  try {
    // 先收集全部匹配前缀的键再统一删除，防止边遍历索引边删除导致漏删
    const keysToRemove: string[] = [];
    for (let i = 0; i < sessionStorage.length; i += 1) {
      const key = sessionStorage.key(i);
      if (key && key.startsWith(QUICK_DEBUG_KEY_PREFIX)) {
        keysToRemove.push(key);
      }
    }
    for (const key of keysToRemove) {
      sessionStorage.removeItem(key);
    }
  } catch {
    // 忽略存储受限异常
  }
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
    return Array.isArray(parsed)
      ? (parsed.slice(0, MAX_QUICK_DEBUG_TABS) as QuickDebugTabDraft[]).map((draft) =>
          sanitizeDraftForSession(draft),
        )
      : [];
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
      ? (parsed.slice(0, MAX_QUICK_DEBUG_HISTORY) as QuickDebugHistoryEntry[]).map((entry) => ({
          ...entry,
          draft: entry.draft ? sanitizeDraftForSession(entry.draft) : entry.draft,
        }))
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
