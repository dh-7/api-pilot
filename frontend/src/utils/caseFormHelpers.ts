import type {
  AssertionType,
  ExtractMatchMode,
  ExtractRule,
  ExtractSource,
  PollConfig,
  RequestSpec,
  RetryPolicy,
  WebSocketSpec,
  WebSocketStepAction,
  WebSocketStepSpec,
} from '@/api/types';

const NUMERIC_ASSERTION_TYPES: ReadonlySet<AssertionType> = new Set([
  'status_code',
  'response_time_lt',
  'jsonpath_gt',
  'jsonpath_gte',
  'jsonpath_lt',
  'jsonpath_lte',
  'jsonpath_len_eq',
  'jsonpath_len_gte',
  'jsonpath_len_lte',
  'binary_size_gte',
  'p95_latency_lt',
  'p99_latency_lt',
  'error_rate_lt',
  'rps_gt',
  'success_count_lte',
  'ttfb_lt',
  'sse_event_count_gte',
  'ws_message_count_gte',
  'ws_close_code_eq',
]);

// 以下断言期望值必须严格保留原始字符串（防纯数字 SHA-256 / 正则表达式 / 关键字被误转为 Number）
const STRING_LITERAL_ASSERTION_TYPES: ReadonlySet<AssertionType> = new Set([
  'header_eq',
  'header_contains',
  'body_contains',
  'jsonpath_regex',
  'jsonpath_type',
  'binary_sha256_eq',
  'sse_any_data_contains',
  'sse_concat_contains',
  'ws_any_message_contains',
]);

// 混合类型断言：需要保留 string vs number/bool/null/object 差异的断言类型
const TYPED_VALUE_ASSERTION_TYPES: ReadonlySet<AssertionType> = new Set([
  'jsonpath_eq',
  'jsonpath_ne',
  'jsonpath_contains',
  'jsonpath_all_eq',
  'jsonpath_any_eq',
  'jsonpath_in',
  'sse_last_jsonpath_eq',
  'ws_last_jsonpath_eq',
  'var_eq',
  'var_contains',
  'var_jsonpath_eq',
]);

// JSON 数字字面量：不接纳前导零（如 007 保持为字符串，兼容历史变量断言输入）
const NUMERIC_LITERAL_RE = /^-?(?:0|[1-9]\d*)(?:\.\d+)?$/;

function looksLikeNonStringLiteral(raw: string): boolean {
  const trimmed = raw.trim();
  if (
    trimmed === 'true' ||
    trimmed === 'false' ||
    trimmed === 'null' ||
    /^-?\d+(\.\d+)?$/.test(trimmed)
  ) {
    return true;
  }
  if (
    (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
    (trimmed.startsWith('[') && trimmed.endsWith(']')) ||
    (trimmed.startsWith('"') && trimmed.endsWith('"'))
  ) {
    return true;
  }
  return false;
}

export function formatExpectedForInput(val: unknown, type?: AssertionType): string {
  if (val === null) {
    // 混合类型断言用 JSON null 字面量保留原生 null，避免与空字符串 '' 混淆
    return type && TYPED_VALUE_ASSERTION_TYPES.has(type) ? 'null' : '';
  }
  if (val === undefined) return '';
  if (typeof val === 'string') {
    if (type && TYPED_VALUE_ASSERTION_TYPES.has(type) && looksLikeNonStringLiteral(val)) {
      return JSON.stringify(val);
    }
    return val;
  }
  return JSON.stringify(val);
}

export function parseExpectedValue(raw: string, type: AssertionType): unknown {
  const trimmed = raw.trim();
  if (type === 'json_schema' && trimmed === '') {
    return null;
  }
  if (type === 'body_not_contains') {
    if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
      try {
        const parsed = JSON.parse(trimmed) as unknown;
        if (Array.isArray(parsed)) {
          return parsed;
        }
      } catch {
        return raw;
      }
    }
    return raw;
  }
  if (STRING_LITERAL_ASSERTION_TYPES.has(type)) {
    return raw;
  }
  if (NUMERIC_ASSERTION_TYPES.has(type)) {
    const num = Number(trimmed);
    if (!Number.isNaN(num) && trimmed !== '') return num;
  }
  if (type === 'jsonpath_exists' || type === 'header_exists') {
    if (trimmed === 'false') return false;
    if (trimmed === 'true' || trimmed === '') return true;
  }
  if (type === 'repeat_consistent_jsonpath' && trimmed === '') {
    return null;
  }
  // 混合类型断言中显式用双引号包裹的字符串字面量（如 "20260001" / "true"）还原为 string
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      if (typeof parsed === 'string') {
        return parsed;
      }
    } catch {
      // 保留原始文本
    }
  }
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  if (trimmed === 'null') return null;
  if (NUMERIC_LITERAL_RE.test(trimmed)) return Number(trimmed);
  if (
    (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
    (trimmed.startsWith('[') && trimmed.endsWith(']'))
  ) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return raw;
    }
  }
  return raw;
}

export interface ExpectedResultAssertionInput {
  type: AssertionType;
  target?: string;
  expected?: unknown;
}

const MAX_DERIVED_EXPECTED_RESULT_CHARS = 4000;
export const FALLBACK_EXPECTED_RESULT = '请求返回符合预期';

function formatExpectedRepr(value: unknown): string {
  if (typeof value === 'string') return `'${value}'`;
  if (value === undefined) return 'null';
  try {
    return JSON.stringify(value) ?? String(value);
  } catch {
    return String(value);
  }
}

function wantsExists(expected: unknown): boolean {
  if (expected === false || expected === 0) return false;
  if (typeof expected === 'string') {
    return !['false', '0', 'no'].includes(expected.trim().toLowerCase());
  }
  return true;
}

function describeAssertionForExpectedResult(
  assertion: ExpectedResultAssertionInput,
): string | null {
  const target = (assertion.target ?? '').trim();
  const expected = assertion.expected;
  const expectedText = expected === undefined || expected === null ? '' : String(expected);
  switch (assertion.type) {
    case 'status_code':
      return `HTTP 状态码为 ${expectedText}`;
    case 'jsonpath_eq':
      return `${target} 等于 ${formatExpectedRepr(expected)}`;
    case 'jsonpath_contains':
      return `${target} 包含 ${formatExpectedRepr(expected)}`;
    case 'jsonpath_exists':
      return `${target} ${wantsExists(expected) ? '存在' : '不存在'}`;
    case 'response_time_lt':
      return `响应耗时小于 ${expectedText}ms`;
    case 'json_schema':
      return `${target || '响应体'} 符合 JSON Schema 契约`;
    case 'header_eq':
      return `响应头 ${target} 等于 ${formatExpectedRepr(expected)}`;
    case 'header_exists':
      return `响应头 ${target} ${wantsExists(expected) ? '存在' : '不存在'}`;
    case 'header_contains':
      return `响应头 ${target} 包含 ${formatExpectedRepr(expected)}`;
    case 'body_contains':
      return `响应体包含 ${formatExpectedRepr(expected)}`;
    case 'body_not_contains':
      return `响应体不包含敏感或堆栈特征 ${formatExpectedRepr(expected)}`;
    case 'jsonpath_ne':
      return `${target} 不等于 ${formatExpectedRepr(expected)}`;
    case 'jsonpath_all_eq':
      return `${target} 全部元素等于 ${formatExpectedRepr(expected)}`;
    case 'jsonpath_any_eq':
      return `${target} 存在元素等于 ${formatExpectedRepr(expected)}`;
    case 'jsonpath_in':
      return `${target} 取值属于 ${formatExpectedRepr(expected)}`;
    case 'jsonpath_len_eq':
      return `${target} 长度等于 ${expectedText}`;
    case 'jsonpath_len_gte':
      return `${target} 长度大于等于 ${expectedText}`;
    case 'jsonpath_len_lte':
      return `${target} 长度小于等于 ${expectedText}`;
    case 'jsonpath_regex':
      return `${target} 匹配正则 ${formatExpectedRepr(expected)}`;
    case 'jsonpath_type':
      return `${target} 类型为 ${formatExpectedRepr(expected)}`;
    case 'binary_sha256_eq':
      return `响应二进制 SHA-256 等于 ${formatExpectedRepr(expected)}`;
    case 'binary_size_gte':
      return `响应字节大小不小于 ${expectedText}`;
    case 'jsonpath_gt':
      return `${target} 大于 ${formatExpectedRepr(expected)}`;
    case 'jsonpath_gte':
      return `${target} 大于等于 ${formatExpectedRepr(expected)}`;
    case 'jsonpath_lt':
      return `${target} 小于 ${formatExpectedRepr(expected)}`;
    case 'jsonpath_lte':
      return `${target} 小于等于 ${formatExpectedRepr(expected)}`;
    case 'p95_latency_lt':
      return `并发 P95 响应耗时小于 ${expectedText}ms`;
    case 'p99_latency_lt':
      return `并发 P99 响应耗时小于 ${expectedText}ms`;
    case 'error_rate_lt':
      return `并发错误率小于 ${expectedText}`;
    case 'rps_gt':
      return `吞吐量 RPS 大于 ${expectedText}`;
    case 'success_count_lte':
      return `并发成功请求数不超过 ${expectedText}`;
    case 'repeat_statuses_eq':
      return `重放状态码序列匹配 ${formatExpectedRepr(expected)}`;
    case 'repeat_consistent_jsonpath':
      return `重放响应 ${target} 保持幂等一致`;
    case 'ttfb_lt':
      return `流式首字节耗时 TTFB 小于 ${expectedText}ms`;
    case 'sse_event_count_gte':
      return `SSE 有效事件数不少于 ${expectedText}`;
    case 'sse_any_data_contains':
      return `SSE ${target ? `事件 ${target} ` : '任一事件 '}data 包含 ${formatExpectedRepr(expected)}`;
    case 'sse_concat_contains':
      return `SSE 聚合文本包含 ${formatExpectedRepr(expected)}`;
    case 'sse_last_jsonpath_eq':
      return `SSE 末帧 JSONPath ${target} 等于 ${formatExpectedRepr(expected)}`;
    case 'ws_message_count_gte':
      return `WebSocket 消息数不少于 ${expectedText}`;
    case 'ws_any_message_contains':
      return `WebSocket 任一条消息包含 ${formatExpectedRepr(expected)}`;
    case 'ws_last_jsonpath_eq':
      return `WebSocket 末帧 JSONPath ${target} 等于 ${formatExpectedRepr(expected)}`;
    case 'ws_close_code_eq':
      return `WebSocket 关闭码为 ${expectedText}`;
    case 'var_eq':
      return `变量 ${target} 等于 ${formatExpectedRepr(expected)}`;
    case 'var_contains':
      return `变量 ${target} 包含 ${formatExpectedRepr(expected)}`;
    case 'var_jsonpath_eq':
      return `变量 ${target} JSONPath 等于 ${formatExpectedRepr(expected)}`;
    default:
      return null;
  }
}

/**
 * 与后端 TestCaseSpec 的 expected_result 自动推导口径保持一致：
 * 用户清空预期结果时按当前断言重新生成中文摘要，无断言则回退默认文案。
 */
export function deriveExpectedResultFromAssertions(
  assertions: ReadonlyArray<ExpectedResultAssertionInput> | null | undefined,
): string {
  const parts: string[] = [];
  for (const assertion of assertions ?? []) {
    const description = describeAssertionForExpectedResult(assertion);
    if (description) parts.push(description);
  }
  if (parts.length === 0) return FALLBACK_EXPECTED_RESULT;
  return parts.join('；').slice(0, MAX_DERIVED_EXPECTED_RESULT_CHARS);
}

export const BINARY_EXTRACT_MODES: ReadonlyArray<'sha256' | 'byte_length' | 'filename'> = [
  'sha256',
  'byte_length',
  'filename',
];
const BINARY_EXTRACT_MODE_SET: ReadonlySet<string> = new Set(BINARY_EXTRACT_MODES);

/**
 * 提取来源切换归一化：切入 binary 时非法表达式回落 sha256，
 * 从 binary 切回 json 时若仍为 binary 枚举值则恢复 JSONPath 默认表达式 '$.'。
 */
export function normalizeExtractSourceSwitch(
  rule: Pick<ExtractRule, 'source' | 'expression'>,
  nextSource: ExtractSource,
): Partial<ExtractRule> {
  const rawExpr = (rule.expression ?? '').trim();
  if (nextSource === 'binary') {
    return {
      source: nextSource,
      expression: BINARY_EXTRACT_MODE_SET.has(rawExpr) ? rawExpr : 'sha256',
    };
  }
  if (nextSource === 'json' && (rule.source ?? 'json') === 'binary') {
    if (BINARY_EXTRACT_MODE_SET.has(rawExpr)) {
      return { source: nextSource, expression: '$.', jsonpath: '$.' };
    }
  }
  return { source: nextSource };
}

export function sanitizeExtractRules(rules: ExtractRule[]): ExtractRule[] {
  const cleaned: ExtractRule[] = [];
  for (const item of rules) {
    const varName = (item.var_name ?? '').trim();
    if (!varName) continue;
    const source: ExtractSource = item.source ?? 'json';
    const rawExpr = (item.expression ?? '').trim();
    const rawJsonpath = (item.jsonpath ?? '').trim();
    const expr = rawExpr || rawJsonpath;

    // text 允许留空；binary 仅接受 sha256/byte_length/filename，其余一律归一为 sha256
    if (source !== 'text' && source !== 'binary' && !expr) {
      continue;
    }
    const effectiveExpr =
      source === 'binary'
        ? BINARY_EXTRACT_MODE_SET.has(expr)
          ? expr
          : 'sha256'
        : expr;

    const matchMode: ExtractMatchMode = item.match_mode ?? 'first';
    const normalized: ExtractRule = {
      var_name: varName,
      source,
      match_mode: matchMode,
      ...(source === 'json' ? { jsonpath: effectiveExpr } : {}),
      ...(rawExpr || source !== 'json' ? { expression: effectiveExpr } : {}),
      ...(item.required ? { required: true } : {}),
      ...(item.default !== undefined && item.default !== null ? { default: item.default } : {}),
      ...(item.sensitive ? { sensitive: true } : {}),
    };
    cleaned.push(normalized);
  }
  return cleaned;
}

export interface PreservedCaseExtras {
  cookies: Record<string, unknown> | null;
  repeatRerender: boolean;
  delayBeforeMs: number | null;
  retry: RetryPolicy | null;
  pollUntil: PollConfig | null;
  dependsOn: string[];
  coveragePoints: string[];
}

export function clonePlainJson<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

export const WS_STEP_ACTIONS: ReadonlyArray<{ label: string; value: WebSocketStepAction }> = [
  { label: '发送文本 (send_text)', value: 'send_text' },
  { label: '发送 JSON (send_json)', value: 'send_json' },
  { label: '接收消息 (recv)', value: 'recv' },
  { label: '等待毫秒 (wait_ms)', value: 'wait_ms' },
];

/** 4 类 WebSocket 断言在表单中的推荐示例（用于占位提示与单测契约）。 */
export const WS_ASSERTION_EXAMPLES: Record<
  'ws_message_count_gte' | 'ws_any_message_contains' | 'ws_last_jsonpath_eq' | 'ws_close_code_eq',
  { target: string; expectedRaw: string; hint: string }
> = {
  ws_message_count_gte: {
    target: '',
    expectedRaw: '1',
    hint: '会话至少接收 1 条消息',
  },
  ws_any_message_contains: {
    target: '',
    expectedRaw: 'pong',
    hint: '任意一条消息包含 pong',
  },
  ws_last_jsonpath_eq: {
    target: '$.type',
    expectedRaw: '"pong"',
    hint: '末帧 JSONPath 取值等于字符串 pong',
  },
  ws_close_code_eq: {
    target: '',
    expectedRaw: '1000',
    hint: '正常关闭码为 1000',
  },
};

const WS_SUBPROTOCOL_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const WS_STEP_ALLOWED_KEYS = new Set(['action', 'data', 'timeout_ms', 'expect_contains']);

export function createDefaultWebSocketSpec(): WebSocketSpec {
  return {
    steps: [{ action: 'recv', timeout_ms: 5000 }],
    subprotocols: [],
    connect_timeout_ms: 5000,
    max_messages: 100,
    max_message_bytes: 262144,
  };
}

function readWsBoundedInt(
  value: unknown,
  fallback: number,
  min: number,
  max: number,
  label: string,
): number {
  if (value === undefined || value === null) return fallback;
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw new Error(`${label} 必须为 ${min}~${max} 的整数`);
  }
  return value;
}

export function normalizeWebSocketStep(raw: unknown): WebSocketStepSpec {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('WebSocket 步骤必须是 JSON 对象');
  }
  const obj = raw as Record<string, unknown>;
  const unknownKeys = Object.keys(obj).filter((key) => !WS_STEP_ALLOWED_KEYS.has(key));
  if (unknownKeys.length > 0) {
    throw new Error(`WebSocket 步骤包含不支持的字段: ${unknownKeys.join(', ')}`);
  }
  const action = obj.action;
  if (action !== 'send_text' && action !== 'send_json' && action !== 'recv' && action !== 'wait_ms') {
    throw new Error('WebSocket 步骤 action 必须为 send_text/send_json/recv/wait_ms');
  }
  const step: WebSocketStepSpec = { action };
  if (action === 'send_text') {
    if (typeof obj.data !== 'string') {
      throw new Error('send_text 步骤必须提供字符串 data');
    }
    if (obj.data.length > 262144) {
      throw new Error('send_text 步骤 data 最长 262144 字符');
    }
    step.data = obj.data;
  } else if (action === 'send_json') {
    if (!('data' in obj) || obj.data === undefined) {
      throw new Error('send_json 步骤必须提供 data');
    }
    try {
      const serialized = JSON.stringify(obj.data);
      if (serialized === undefined) {
        throw new Error('undefined');
      }
      step.data = JSON.parse(serialized) as unknown;
    } catch {
      throw new Error('send_json 步骤 data 必须可序列化为合法 JSON');
    }
  } else if (action === 'wait_ms') {
    if (
      typeof obj.data !== 'number' ||
      !Number.isInteger(obj.data) ||
      obj.data < 1 ||
      obj.data > 60000
    ) {
      throw new Error('wait_ms 步骤 data 必须为 1~60000 的整数');
    }
    step.data = obj.data;
  } else if (obj.data !== undefined && obj.data !== null) {
    throw new Error('recv 步骤不接受 data');
  }

  if (obj.timeout_ms !== undefined && obj.timeout_ms !== null) {
    if (
      typeof obj.timeout_ms !== 'number' ||
      !Number.isInteger(obj.timeout_ms) ||
      obj.timeout_ms < 100 ||
      obj.timeout_ms > 60000
    ) {
      throw new Error('WebSocket 步骤 timeout_ms 必须为 100~60000 的整数');
    }
    step.timeout_ms = obj.timeout_ms;
  }
  if (obj.expect_contains !== undefined && obj.expect_contains !== null) {
    if (typeof obj.expect_contains !== 'string') {
      throw new Error('expect_contains 必须为字符串');
    }
    if (obj.expect_contains.length > 500) {
      throw new Error('expect_contains 最长 500 字符');
    }
    if (obj.expect_contains !== '') {
      step.expect_contains = obj.expect_contains;
    }
  }
  return step;
}

export function normalizeWebSocketSteps(input: unknown): WebSocketStepSpec[] {
  if (!Array.isArray(input)) {
    throw new Error('WebSocket steps 必须是 JSON 数组');
  }
  if (input.length < 1) {
    throw new Error('WebSocket 至少需要 1 个步骤');
  }
  if (input.length > 50) {
    throw new Error('WebSocket 步骤最多 50 个');
  }
  return input.map((item) => normalizeWebSocketStep(item));
}

export function parseWebSocketStepsJson(raw: string): WebSocketStepSpec[] {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('请输入 WebSocket steps JSON');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new Error('WebSocket steps 必须是合法 JSON 数组');
  }
  return normalizeWebSocketSteps(parsed);
}

export function normalizeWebSocketSpec(raw: Partial<WebSocketSpec> | null | undefined): WebSocketSpec {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('WebSocket 配置必须是对象');
  }
  const steps = normalizeWebSocketSteps(raw.steps);
  const rawSubprotocols = raw.subprotocols ?? [];
  if (!Array.isArray(rawSubprotocols)) {
    throw new Error('subprotocols 必须是字符串数组');
  }
  const subprotocols: string[] = [];
  for (const item of rawSubprotocols) {
    const token = String(item ?? '').trim();
    if (!token) {
      throw new Error('subprotocol 不能为空');
    }
    if (token.length > 100 || !WS_SUBPROTOCOL_TOKEN_RE.test(token)) {
      throw new Error(`非法 subprotocol 令牌: ${token}`);
    }
    if (!subprotocols.includes(token)) {
      subprotocols.push(token);
    }
  }
  if (subprotocols.length > 10) {
    throw new Error('subprotocols 最多 10 个');
  }
  return {
    steps,
    subprotocols,
    connect_timeout_ms: readWsBoundedInt(
      raw.connect_timeout_ms,
      5000,
      200,
      60000,
      'connect_timeout_ms',
    ),
    max_messages: readWsBoundedInt(raw.max_messages, 100, 1, 200, 'max_messages'),
    max_message_bytes: readWsBoundedInt(
      raw.max_message_bytes,
      262144,
      1024,
      1048576,
      'max_message_bytes',
    ),
  };
}

export function extractPreservedCaseExtras(src?: {
  request?: Partial<RequestSpec> | null;
  depends_on?: string[] | null;
  coverage_points?: string[] | null;
} | null): PreservedCaseExtras {
  const req = src?.request;
  return {
    cookies:
      req?.cookies && typeof req.cookies === 'object' && Object.keys(req.cookies).length > 0
        ? clonePlainJson(req.cookies)
        : null,
    repeatRerender: Boolean(req?.repeat_rerender),
    delayBeforeMs: typeof req?.delay_before_ms === 'number' ? req.delay_before_ms : null,
    retry: req?.retry && typeof req.retry === 'object' ? clonePlainJson(req.retry) : null,
    pollUntil:
      req?.poll_until && typeof req.poll_until === 'object'
        ? clonePlainJson(req.poll_until)
        : null,
    dependsOn: Array.isArray(src?.depends_on) ? [...src.depends_on] : [],
    coveragePoints: Array.isArray(src?.coverage_points) ? [...src.coverage_points] : [],
  };
}

export function applyPreservedRequestExtras(extras: PreservedCaseExtras): Partial<RequestSpec> {
  return {
    ...(extras.cookies ? { cookies: clonePlainJson(extras.cookies) } : {}),
    ...(extras.repeatRerender ? { repeat_rerender: true } : {}),
    ...(extras.delayBeforeMs !== null ? { delay_before_ms: extras.delayBeforeMs } : {}),
    ...(extras.retry ? { retry: clonePlainJson(extras.retry) } : {}),
    ...(extras.pollUntil ? { poll_until: clonePlainJson(extras.pollUntil) } : {}),
  };
}

export interface CaseConflictCheckInput {
  hasLoadProfile: boolean;
  hasRetry: boolean;
  hasPollUntil: boolean;
  repeat: number;
  hasForEach: boolean;
  hasParameters: boolean;
  hasDataFile: boolean;
  hasSseStream?: boolean;
  isGraphql?: boolean;
  method?: string;
  hasWebsocket?: boolean;
  hasRequestBody?: boolean;
}

export function validateCaseFormConflicts(input: CaseConflictCheckInput): string[] {
  const conflicts: string[] = [];
  if (input.hasSseStream) {
    if (input.hasLoadProfile) conflicts.push('SSE 流式模式 (stream_mode="sse") 不能与并发压测 (load_profile) 同时启用');
    if (input.hasForEach) conflicts.push('SSE 流式模式 (stream_mode="sse") 不能与集合循环 (for_each) 同时启用');
    if (input.hasPollUntil) conflicts.push('SSE 流式模式 (stream_mode="sse") 不能与异步轮询 (poll_until) 同时启用');
    if (input.repeat > 1) conflicts.push('SSE 流式模式 (stream_mode="sse") 不能与重放次数 > 1 (repeat) 同时启用');
  }
  if (input.isGraphql && input.method && input.method.toUpperCase() !== 'POST') {
    conflicts.push('GraphQL 请求体模式必须使用 HTTP POST 方法');
  }
  if (input.hasWebsocket) {
    if (input.method && input.method.toUpperCase() !== 'GET') {
      conflicts.push('WebSocket 请求模式必须使用 HTTP GET 方法');
    }
    if (input.hasRequestBody) {
      conflicts.push('WebSocket 请求模式不能与请求体（JSON/Form/Raw/GraphQL 等）同时启用');
    }
    if (input.hasSseStream) {
      conflicts.push('WebSocket 请求模式不能与 SSE 流式模式 (stream_mode="sse") 同时启用');
    }
    if (input.hasPollUntil) {
      conflicts.push('WebSocket 请求模式不能与异步轮询 (poll_until) 同时启用');
    }
    if (input.repeat > 1) {
      conflicts.push('WebSocket 请求模式不能与重放次数 > 1 (repeat) 同时启用');
    }
    if (input.hasLoadProfile) {
      conflicts.push('WebSocket 请求模式不能与并发压测 (load_profile) 同时启用');
    }
    if (input.hasForEach) {
      conflicts.push('WebSocket 请求模式不能与集合循环 (for_each) 同时启用');
    }
  }
  if (input.hasLoadProfile) {
    if (input.hasRetry) conflicts.push('并发压测 (load_profile) 不能与自动重试 (retry) 同时启用');
    if (input.hasPollUntil) conflicts.push('并发压测 (load_profile) 不能与异步轮询 (poll_until) 同时启用');
    if (input.repeat > 1) conflicts.push('并发压测 (load_profile) 不能与重放次数 > 1 (repeat) 同时启用');
    if (input.hasForEach) conflicts.push('并发压测 (load_profile) 不能与集合循环 (for_each) 同时启用');
  }
  if (input.hasPollUntil && input.repeat > 1) {
    conflicts.push('异步轮询 (poll_until) 不能与重放次数 > 1 (repeat) 同时启用');
  }
  if (input.hasForEach && (input.hasParameters || input.hasDataFile)) {
    conflicts.push('集合循环 (for_each) 不能与 DDT 数据驱动参数表或数据文件同时启用');
  }
  return conflicts;
}

export interface PollAssertionDraft {
  type: AssertionType;
  target: string;
  expectedRaw: string;
}

export interface CaseAdvancedModel {
  cookies: Record<string, unknown>;
  delayBeforeMs: number | null;
  repeat: number;
  repeatRerender: boolean;
  skipIf: {
    left: string;
    operator?: 'eq' | 'ne' | 'empty' | 'not_empty' | 'contains' | 'not_contains';
    right?: unknown;
    reason?: string | null;
  } | null;
  forEach: {
    items_var: string;
    item_alias?: string;
    index_alias?: string;
    max_iterations?: number;
  } | null;
  retry: RetryPolicy | null;
  pollUntil: {
    interval_ms: number;
    timeout_ms: number;
    until_assertions: PollAssertionDraft[];
  } | null;
  loadProfile: {
    concurrency: number;
    total_requests: number;
    timeout_seconds?: number;
  } | null;
  sseStream?: {
    max_events: number | null;
    stream_timeout_ms: number | null;
    stop_on_data: string;
  } | null;
  dependsOn: string[];
  coveragePoints: string[];
}

export function toPollConfigPayload(
  draft: CaseAdvancedModel['pollUntil'],
): PollConfig | null {
  if (!draft) return null;
  const rules = draft.until_assertions
    .filter((r) => r.type)
    .map((r) => ({
      type: r.type,
      target: r.target.trim(),
      expected: parseExpectedValue(r.expectedRaw, r.type),
    }));
  if (rules.length === 0) return null;
  return {
    interval_ms: draft.interval_ms,
    timeout_ms: draft.timeout_ms,
    until_assertions: rules,
  };
}

export function fromPollConfigPayload(
  poll: PollConfig | null | undefined,
): CaseAdvancedModel['pollUntil'] {
  if (!poll) return null;
  return {
    interval_ms: poll.interval_ms ?? 500,
    timeout_ms: poll.timeout_ms ?? 15000,
    until_assertions: (poll.until_assertions ?? []).map((r) => ({
      type: r.type,
      target: r.target ?? '',
      expectedRaw: formatExpectedForInput(r.expected, r.type),
    })),
  };
}
