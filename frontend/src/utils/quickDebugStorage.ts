import type {
  DataCheckRule,
  HelperExtractRule,
  HttpMethod,
  PreVarStep,
  SkipCondition,
  WebSocketSpec,
} from '@/api/types';

export const MAX_QUICK_DEBUG_TABS = 10;
export const MAX_QUICK_DEBUG_HISTORY = 30;

const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'x-api-key',
  'cookie',
  'set-cookie',
  'x-auth-token',
  'x-access-token',
  'x-csrf-token',
  'x-webhook-token',
  'x-secret-key',
  'x-api-secret',
  'x-pass',
  'x-pwd',
  'x-token',
  'x-apipilot-mock-token',
  'api-key',
]);
const NON_SENSITIVE_EXACT_KEYS = new Set([
  'passed',
  'total_tokens',
  'prompt_tokens',
  'completion_tokens',
  'max_tokens',
  'token_version',
  'token_count',
  'x-token-type',
  'x_token_type',
  'token_type',
]);
const SHORT_SENSITIVE_TOKENS = new Set(['pass', 'pwd', 'auth', 'jwt', 'sid']);
const LONG_SENSITIVE_ROOTS = [
  'password',
  'passwd',
  'secret',
  'apikey',
  'privatekey',
  'token',
  'cookie',
  'cookies',
  'credential',
  'credentials',
  'authorization',
  'session',
];
const SENSITIVE_TOKEN_PAIRS = new Set([
  'api:key',
  'private:key',
  'access:key',
  'secret:key',
  'signing:key',
  'session:id',
  'auth:key',
  'master:key',
  'encryption:key',
]);
const NAKED_CONTAINER_KEYS = new Set(['auth', 'authentication', 'credential', 'credentials']);

const SENSITIVE_KEY_RE =
  /(password|passwd|secret|token|api[_-]?key|private[_-]?key|authorization|cookie|credential|session|jwt|(?<![A-Za-z0-9])pass(?![A-Za-z0-9])|(?<![A-Za-z0-9])pwd(?![A-Za-z0-9])|(?<![A-Za-z0-9])sid(?![A-Za-z0-9]))/i;
const SENSITIVE_COOKIE_KEY_RE = /(session|sid|jsessionid|phpsessid|csrf|xsrf|auth|token|jwt|secret|password|key)/i;
const PLACEHOLDER_RE = /^\{\{[^{}]+\}\}$/;
const AUTH_PLACEHOLDER_RE = /^(?:Bearer|Basic|Token|ApiKey)\s+\{\{[^{}]+\}\}$/i;

const PEM_PRIVATE_KEY_BLOCK_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
const PEM_PRIVATE_KEY_HINT_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i;
const URL_USERINFO_RE = /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/\s:@]*):([^/\s@]+)@/g;
const URL_USERINFO_HINT_RE = /[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/\s:@]*:[^/\s@]+@/;
const INLINE_AUTH_SCHEME_RE = /\b(Bearer|Basic)\s+((?:\{\{[^{}]*\}\}|[^\s'",;()[\]{}])+)/gi;
// 占位符后紧跟空格混写明文时，常规 scheme/KV 规则会在空格处截断而放行尾部密文
const INLINE_AUTH_SPACE_MIXED_WHOLE_RE =
  /^\s*(Bearer|Basic)\s+\{\{[^{}]+\}\}[ \t]+[^\s'",;()[\]{}]+\s*$/i;
const INLINE_AUTH_SPACE_MIXED_QUOTED_RE =
  /(["'])(Bearer|Basic)\s+\{\{[^{}]+\}\}[ \t]+[^"'\r\n]+(\1)/gi;
const INLINE_AUTH_SPACE_MIXED_HEADER_RE =
  /\b(Authorization\s*[:=]\s*["']?)(Bearer|Basic)\s+\{\{[^{}]+\}\}[ \t]+[^\s'",;()[\]{}]+/gi;
const INLINE_KV_SPACE_MIXED_RE =
  /((?<![A-Za-z0-9])([A-Za-z_][A-Za-z0-9_-]*)\s*[:=]\s*\{\{[^{}]+\}\}[ \t]+)([^\s&=,:;}"'\]]+)(?=$|[\r\n&;,\]}])/g;
const INLINE_SK_RE = /(?<!\{\{)\bsk-[A-Za-z0-9_-]{8,}\b/g;
const SENSITIVE_INLINE_KEY_SOURCE =
  'authorization|private[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?id|password|passwd|credentials?|apikey|api[_-]?key|secret|cookie|token|session|pass|pwd|jwt|sid';
const INLINE_SENSITIVE_KV_RE = new RegExp(
  `((?:"|')?(?<![A-Za-z0-9])(?:${SENSITIVE_INLINE_KEY_SOURCE})(?:"|')?\\s*[:=]\\s*)(?:"([^"]+)"|'([^']+)'|([^\\s&'",;]+))`,
  'gi',
);
const ALREADY_MASKED_RE = /^(?:\*{3}|(?:Bearer|Basic|Token|ApiKey)\s+\*{3})$/i;
const RAW_TOKEN_PATTERN_RE = /(Bearer\s+[A-Za-z0-9._\-+/=]{8,}|\bBasic\s+[A-Za-z0-9._\-+/=]{8,}|\bsk-[A-Za-z0-9_-]{8,}\b)/i;
const AUTH_SCHEME_HINT_RE = /\b(?:Bearer|Basic)\s+/i;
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

export function splitKeyTokens(key: string): string[] {
  return key
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .split(/[^A-Za-z0-9]+/)
    .map((token) => token.toLowerCase())
    .filter(Boolean);
}

export function isSensitiveKeyName(key: string): boolean {
  const normalized = key.trim().toLowerCase();
  if (!normalized) return false;
  if (NON_SENSITIVE_EXACT_KEYS.has(normalized)) return false;
  if (SENSITIVE_HEADER_NAMES.has(normalized)) return true;
  const tokens = splitKeyTokens(key);
  if (tokens.some((token) => SHORT_SENSITIVE_TOKENS.has(token))) return true;
  if (tokens.some((token) => LONG_SENSITIVE_ROOTS.some((root) => token.includes(root)))) {
    return true;
  }
  for (let i = 0; i < tokens.length - 1; i += 1) {
    if (SENSITIVE_TOKEN_PAIRS.has(`${tokens[i]}:${tokens[i + 1]}`)) return true;
  }
  return false;
}

export function isPlaceholderAuthOrToken(val: unknown): boolean {
  if (typeof val !== 'string') return false;
  const trimmed = val.trim();
  return PLACEHOLDER_RE.test(trimmed) || AUTH_PLACEHOLDER_RE.test(trimmed);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function looksSensitiveRawText(raw: string): boolean {
  return (
    SENSITIVE_KEY_RE.test(raw) ||
    RAW_TOKEN_PATTERN_RE.test(raw) ||
    AUTH_SCHEME_HINT_RE.test(raw) ||
    PEM_PRIVATE_KEY_HINT_RE.test(raw) ||
    URL_USERINFO_HINT_RE.test(raw)
  );
}

/** 统一脱敏任意文本中的内联凭据：PEM、Bearer/Basic、sk-、URL userinfo 与敏感 KV。 */
export function maskInlineCredentials(text: string): string {
  if (!text) return text;
  if (isPlaceholderAuthOrToken(text)) return text;

  let masked = text
    .replace(INLINE_AUTH_SPACE_MIXED_WHOLE_RE, '$1 ***')
    .replace(INLINE_AUTH_SPACE_MIXED_QUOTED_RE, '$1$2 ***$1')
    .replace(INLINE_AUTH_SPACE_MIXED_HEADER_RE, '$1$2 ***')
    .replace(INLINE_KV_SPACE_MIXED_RE, (match, prefix: string, key: string) =>
      isSensitiveKeyName(key) ? `${prefix}***` : match,
    )
    .replace(PEM_PRIVATE_KEY_BLOCK_RE, '***')
    .replace(URL_USERINFO_RE, (_match, scheme: string, user: string, pass: string) => {
      return `${scheme}${user}:${isPlaceholderAuthOrToken(pass) ? pass : '***'}@`;
    })
    .replace(INLINE_AUTH_SCHEME_RE, (match, scheme: string, token: string) => {
      if (isPlaceholderAuthOrToken(`${scheme} ${token}`) || isPlaceholderAuthOrToken(token)) {
        return match;
      }
      return `${scheme} ***`;
    })
    .replace(INLINE_SK_RE, '***');

  masked = masked.replace(
    INLINE_SENSITIVE_KV_RE,
    (
      match,
      prefix: string,
      doubleQuoted?: string,
      singleQuoted?: string,
      bare?: string,
    ) => {
      const value = doubleQuoted ?? singleQuoted ?? bare ?? '';
      if (!value) return match;
      if (isPlaceholderAuthOrToken(value)) return match;
      if (ALREADY_MASKED_RE.test(value)) return match;
      // Authorization: Bearer xxx 已由上方 scheme 规则处理，避免二次改写 scheme
      if (doubleQuoted === undefined && singleQuoted === undefined && /^(?:Bearer|Basic)$/i.test(value)) {
        return match;
      }
      if (doubleQuoted !== undefined) return `${prefix}"***"`;
      if (singleQuoted !== undefined) return `${prefix}'***'`;
      return `${prefix}***`;
    },
  );
  return masked;
}

/** 递归剥离敏感键的非占位符明文值，确保写入 sessionStorage 零明文凭证泄露。 */
export function sanitizeValueForSession(value: unknown): unknown {
  if (typeof value === 'string') {
    return maskInlineCredentials(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeValueForSession(item));
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const normalizedKey = k.trim().toLowerCase();
      const isNakedContainer = NAKED_CONTAINER_KEYS.has(normalizedKey);
      const sensitive = isSensitiveKeyName(k) || isNakedContainer;
      if (sensitive) {
        if (isNakedContainer && isPlainObject(v)) {
          out[k] = sanitizeValueForSession(v);
        } else if (v !== null && v !== undefined && v !== '' && !isPlaceholderAuthOrToken(v)) {
          out[k] = '';
        } else {
          out[k] = sanitizeValueForSession(v);
        }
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
  if (!looksSensitiveRawText(raw)) return raw;
  // 无占位符时保持清空契约（兼容 phase18QaPower 单测）
  if (!hasTemplate) return '';
  return maskInlineCredentials(raw);
}

function sanitizeCookiesForSession(cookies: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(cookies || {})) {
    const normalizedKey = k.trim().toLowerCase();
    const sensitiveCookieKey =
      !NON_SENSITIVE_EXACT_KEYS.has(normalizedKey) &&
      (isSensitiveKeyName(k) || SENSITIVE_COOKIE_KEY_RE.test(k));
    if (
      sensitiveCookieKey &&
      v !== null &&
      v !== undefined &&
      v !== '' &&
      !isPlaceholderAuthOrToken(v)
    ) {
      out[k] = '';
    } else {
      out[k] = sanitizeValueForSession(v);
    }
  }
  return out;
}

function sanitizeWebSocketValueForSession(value: unknown): unknown {
  return sanitizeValueForSession(value);
}

/** 对 WebSocket steps 的出站 data 与 recv 断言清洗敏感键与内联密文（Bearer/sk-/key=value）。 */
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
        if (typeof next.expect_contains === 'string') {
          next.expect_contains = maskInlineCredentials(next.expect_contains);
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
    const isLongOpaque = !isPlaceholderAuthOrToken(val) && val.length >= 24 && /^[A-Za-z0-9._\-+/=:]+$/.test(val);
    if (
      !isPlaceholderAuthOrToken(val) &&
      (isAuthArg || looksSensitiveRawText(val) || isLongOpaque)
    ) {
      out.push('');
    } else {
      out.push(val);
    }
  }
  return out;
}

function sanitizeWhenForSession(when: SkipCondition): SkipCondition {
  const next: SkipCondition = { ...when };
  if (typeof next.left === 'string') {
    next.left = maskInlineCredentials(next.left);
  }
  if (typeof next.right === 'string') {
    next.right = maskInlineCredentials(next.right);
  } else if (Array.isArray(next.right)) {
    next.right = next.right.map((item) =>
      typeof item === 'string' ? maskInlineCredentials(item) : sanitizeValueForSession(item),
    );
  } else if (isPlainObject(next.right)) {
    next.right = sanitizeValueForSession(next.right);
  }
  return next;
}

function sanitizeHelperExtractForSession(rules: HelperExtractRule[] | undefined): HelperExtractRule[] {
  if (!Array.isArray(rules)) return [];
  return rules.map((rule) => {
    if (!rule || typeof rule !== 'object') return rule;
    const next: HelperExtractRule = { ...rule };
    if (typeof next.default === 'string' && isPlaceholderAuthOrToken(next.default)) {
      return next;
    }
    if (next.default !== undefined && next.default !== null) {
      if (Boolean(next.sensitive) || isSensitiveKeyName(next.var_name || '')) {
        next.default = '';
      } else if (typeof next.default === 'string') {
        next.default = maskInlineCredentials(next.default);
      } else if (Array.isArray(next.default) || isPlainObject(next.default)) {
        next.default = sanitizeValueForSession(next.default);
      }
    }
    return next;
  });
}

function sanitizePreVarsForSession(steps: PreVarStep[] | undefined): PreVarStep[] {
  if (!Array.isArray(steps)) return [];
  return steps.map((step) => {
    const kind = step.kind ?? ('preset' in step ? 'preset' : 'helper' in step ? 'helper' : 'expr');
    if (kind === 'preset' && 'preset' in step) {
      return {
        kind: 'preset',
        preset: step.preset,
        ...(step.when ? { when: sanitizeWhenForSession(step.when) } : {}),
      };
    }
    if (kind === 'helper' && 'helper' in step) {
      return {
        ...step,
        kind: 'helper',
        ...(typeof step.path === 'string' ? { path: maskInlineCredentials(step.path) } : {}),
        query:
          step.query && typeof step.query === 'object'
            ? ((sanitizeValueForSession(step.query) as Record<string, unknown>) ?? {})
            : {},
        json_body:
          step.json_body !== undefined && step.json_body !== null
            ? sanitizeValueForSession(step.json_body)
            : step.json_body,
        extract: sanitizeHelperExtractForSession(step.extract),
        ...(step.when ? { when: sanitizeWhenForSession(step.when) } : {}),
      };
    }
    const exprStep = step as Extract<PreVarStep, { expr: string }>;
    const rawExpr = exprStep.expr ?? '';
    const isSensitiveStep = Boolean(exprStep.sensitive) || isSensitiveKeyName(exprStep.name || '');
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
      ...(step.when ? { when: sanitizeWhenForSession(step.when) } : {}),
    };
  });
}

export function sanitizeDraftForSession(draft: QuickDebugTabDraft): QuickDebugTabDraft {
  const safeHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(draft.headers || {})) {
    const lk = k.trim().toLowerCase();
    if (SENSITIVE_HEADER_NAMES.has(lk) || isSensitiveKeyName(k)) {
      if (isPlaceholderAuthOrToken(v)) {
        safeHeaders[k] = v;
      }
      continue;
    }
    safeHeaders[k] = maskInlineCredentials(v);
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
        ...(typeof rule.sql === 'string' ? { sql: maskInlineCredentials(rule.sql) } : {}),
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
    title: draft.title ? maskInlineCredentials(draft.title) : draft.title,
    method: draft.method,
    path: draft.path ? maskInlineCredentials(draft.path) : draft.path,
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
    ...(draft.sseStopOnData !== undefined
      ? { sseStopOnData: maskInlineCredentials(draft.sseStopOnData) }
      : {}),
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

function sanitizeHistoryEntryForSession(entry: QuickDebugHistoryEntry): QuickDebugHistoryEntry {
  return {
    ...entry,
    path: typeof entry.path === 'string' ? maskInlineCredentials(entry.path) : entry.path,
    draft: entry.draft ? sanitizeDraftForSession(entry.draft) : entry.draft,
  };
}

export function loadQuickDebugHistory(pid: number): QuickDebugHistoryEntry[] {
  if (typeof sessionStorage === 'undefined') return [];
  try {
    const raw = sessionStorage.getItem(historyStorageKey(pid));
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed)
      ? (parsed.slice(0, MAX_QUICK_DEBUG_HISTORY) as QuickDebugHistoryEntry[]).map((entry) =>
          sanitizeHistoryEntryForSession(entry),
        )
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
  const safeEntry = sanitizeHistoryEntryForSession(entry);
  const next = [safeEntry, ...existing.map(sanitizeHistoryEntryForSession)].slice(
    0,
    MAX_QUICK_DEBUG_HISTORY,
  );
  if (typeof sessionStorage !== 'undefined') {
    try {
      sessionStorage.setItem(historyStorageKey(pid), JSON.stringify(next));
    } catch {
      // 忽略配额异常
    }
  }
  return next;
}
