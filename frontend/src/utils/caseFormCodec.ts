import * as jsYaml from 'js-yaml';
import type { SelectGroupOption, SelectOption } from 'naive-ui';
import type {
  AssertionRule,
  AssertionType,
  CaseDebugDraft,
  CasePhase,
  CasePriority,
  CaseReviewStatus,
  CaseType,
  DataCheckRule,
  ExtractRule,
  ForEachSpec,
  HttpMethod,
  LoadProfile,
  PollConfig,
  PreVarStep,
  RetryPolicy,
  SkipCondition,
  TestCaseCreate,
  TestCaseRead,
  WebSocketSpec,
} from '@/api/types';
import { formatAssertionTypeLabel, formatCaseTypeLabel } from '@/utils/format';
import {
  clonePlainJson,
  createDefaultWebSocketSpec,
  formatExpectedForInput,
  fromPollConfigPayload,
  normalizeWebSocketSpec,
  parseExpectedValue,
  sanitizeExtractRules,
  toPollConfigPayload,
  type CaseAdvancedModel,
} from '@/utils/caseFormHelpers';

export interface AssertionDraft {
  uid: number;
  type: AssertionType;
  target: string;
  expectedRaw: string;
}

export interface CaseFormState {
  endpoint_id: number | null;
  case_code: string;
  module: string;
  name: string;
  case_type: CaseType;
  priority: CasePriority;
  phase: CasePhase;
  preconditions: string[];
  steps: string[];
  expected_result: string;
  testDataJson: string;
  method: HttpMethod;
  path: string;
  headers: Record<string, unknown>;
  query: Record<string, unknown>;
  bodyMode: 'none' | 'json' | 'form' | 'multipart' | 'raw' | 'graphql';
  jsonBodyRaw: string;
  formBody: Record<string, unknown>;
  multipartBody: Record<string, unknown>;
  rawBodyRaw: string;
  graphqlQuery: string;
  graphqlVariablesRaw: string;
  graphqlOperationName: string;
  websocketEnabled: boolean;
  websocket: WebSocketSpec;
  timeoutMs: number | null;
  advanced: CaseAdvancedModel;
  extract: ExtractRule[];
  assertions: AssertionDraft[];
  auth_profile: string | null;
  data_checks: DataCheckRule[];
  pre_vars: PreVarStep[];
  post_vars: PreVarStep[];
  data_file: string | null;
  parameters: Array<Record<string, unknown>>;
  is_ai_generated: boolean;
  review_status: CaseReviewStatus;
}

const toOptions = (values: string[], labelFn: (v: string) => string = (v) => v): SelectOption[] =>
  values.map((v) => ({ label: labelFn(v), value: v }));

export const CASE_TYPE_OPTIONS: SelectOption[] = toOptions(
  ['positive', 'boundary', 'negative', 'security', 'performance', 'idempotency'],
  formatCaseTypeLabel,
);

export const PRIORITY_OPTIONS: SelectOption[] = toOptions(['P0', 'P1', 'P2', 'P3']);

export const METHOD_OPTIONS: SelectOption[] = toOptions([
  'GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS',
]);

export const PHASE_OPTIONS: SelectOption[] = [
  { label: '主测试 (main)', value: 'main' },
  { label: '前置准备 (setup)', value: 'setup' },
  { label: '后置清理 (teardown)', value: 'teardown' },
];

export const REVIEW_STATUS_OPTIONS: SelectOption[] = [
  { label: '已通过 (approved)', value: 'approved' },
  { label: '待审草稿 (draft)', value: 'draft' },
  { label: '已驳回 (rejected)', value: 'rejected' },
];

export const EXTRACT_SOURCE_OPTIONS: SelectOption[] = [
  { label: 'JSONPath', value: 'json' },
  { label: 'Header', value: 'header' },
  { label: 'Cookie', value: 'cookie' },
  { label: 'Regex', value: 'regex' },
  { label: 'Text', value: 'text' },
  { label: 'Binary 元数据', value: 'binary' },
];

export const BINARY_EXTRACT_OPTIONS: SelectOption[] = [
  { label: 'SHA-256 (sha256)', value: 'sha256' },
  { label: '字节大小 (byte_length)', value: 'byte_length' },
  { label: '下载文件名 (filename)', value: 'filename' },
];

export const EXTRACT_MATCH_MODE_OPTIONS: SelectOption[] = [
  { label: 'first (首个)', value: 'first' },
  { label: 'all (全部列表)', value: 'all' },
  { label: 'count (计数)', value: 'count' },
  { label: 'last (末个)', value: 'last' },
];

const mkGroup = (key: string, label: string, types: AssertionType[]): SelectGroupOption => ({
  type: 'group',
  label: `${label} (${types.length})`,
  key,
  children: toOptions(types, formatAssertionTypeLabel),
});

/** 45 类断言按高频程度与语义分 7 组（含 3 类变量断言、5 类 SSE 与 4 类 WebSocket 断言），标签统一复用 format.ts 字典。 */
export const ASSERTION_TYPE_GROUPS: SelectGroupOption[] = [
  mkGroup('common', '常用', [
    'status_code', 'jsonpath_eq', 'jsonpath_ne', 'jsonpath_contains',
    'jsonpath_exists', 'response_time_lt',
  ]),
  mkGroup('structure_and_headers', '结构、列表与响应头', [
    'json_schema', 'jsonpath_all_eq', 'jsonpath_any_eq', 'jsonpath_in', 'jsonpath_len_eq',
    'jsonpath_len_gte', 'jsonpath_len_lte', 'jsonpath_type', 'header_eq',
    'header_exists', 'header_contains',
  ]),
  mkGroup('numeric_and_content', '数值、正则与内容', [
    'jsonpath_gt', 'jsonpath_gte', 'jsonpath_lt', 'jsonpath_lte',
    'jsonpath_regex', 'body_contains', 'body_not_contains', 'binary_sha256_eq',
    'binary_size_gte',
  ]),
  mkGroup('perf_and_replay', '安全、并发与重放', [
    'p95_latency_lt', 'p99_latency_lt', 'error_rate_lt', 'rps_gt',
    'success_count_lte', 'repeat_statuses_eq', 'repeat_consistent_jsonpath',
  ]),
  mkGroup('sse_stream', 'SSE 流式响应', [
    'ttfb_lt', 'sse_event_count_gte', 'sse_any_data_contains',
    'sse_concat_contains', 'sse_last_jsonpath_eq',
  ]),
  mkGroup('ws_session', 'WebSocket 会话', [
    'ws_message_count_gte', 'ws_any_message_contains',
    'ws_last_jsonpath_eq', 'ws_close_code_eq',
  ]),
  mkGroup('var_and_post_process', '变量与后置加工', [
    'var_eq', 'var_contains', 'var_jsonpath_eq',
  ]),
];

let nextAssertionUid = 1;

export function makeAssertionDraft(
  type: AssertionType,
  target: string,
  expectedRaw: string,
): AssertionDraft {
  return { uid: nextAssertionUid++, type, target, expectedRaw };
}

export function createEmptyCaseFormState(): CaseFormState {
  return {
    endpoint_id: null,
    case_code: '',
    module: '',
    name: '',
    case_type: 'positive',
    priority: 'P0',
    phase: 'main',
    preconditions: [],
    steps: [],
    expected_result: '',
    testDataJson: '{}',
    method: 'GET',
    path: '/health',
    headers: {},
    query: {},
    bodyMode: 'none',
    jsonBodyRaw: '',
    formBody: {},
    multipartBody: {},
    rawBodyRaw: '',
    graphqlQuery: '',
    graphqlVariablesRaw: '{}',
    graphqlOperationName: '',
    websocketEnabled: false,
    websocket: createDefaultWebSocketSpec(),
    timeoutMs: null,
    advanced: {
      cookies: {},
      delayBeforeMs: null,
      repeat: 1,
      repeatRerender: false,
      skipIf: null,
      forEach: null,
      retry: null,
      pollUntil: null,
      loadProfile: null,
      sseStream: null,
      dependsOn: [],
      coveragePoints: [],
    },
    extract: [],
    assertions: [makeAssertionDraft('status_code', '', '200')],
    auth_profile: null,
    data_checks: [],
    pre_vars: [],
    post_vars: [],
    data_file: null,
    parameters: [],
    is_ai_generated: false,
    review_status: 'approved',
  };
}

export function applySourceDataToFormState(
  form: CaseFormState,
  src: Partial<TestCaseCreate | TestCaseRead> | null,
): void {
  if (!src) {
    Object.assign(form, createEmptyCaseFormState());
    return;
  }
  form.endpoint_id = src.endpoint_id ?? null;
  form.case_code = src.case_code ?? '';
  form.module = src.module ?? '';
  form.name = src.name ?? '';
  form.case_type = src.case_type ?? 'positive';
  form.priority = src.priority ?? 'P1';
  form.phase = src.phase ?? 'main';
  form.preconditions = [...(src.preconditions ?? [])];
  form.steps = [...(src.steps ?? [])];
  form.expected_result = src.expected_result ?? '';
  form.testDataJson = JSON.stringify(src.test_data ?? {}, null, 2);

  const req = src.request;
  const hasWebsocket = Boolean(req?.websocket);
  form.method = hasWebsocket ? 'GET' : ((req?.method as HttpMethod) || 'GET');
  form.path = req?.path ?? '/';
  form.headers = { ...(req?.headers ?? {}) };
  form.query = { ...(req?.query ?? {}) };
  form.timeoutMs = req?.timeout_ms ?? null;
  form.websocketEnabled = hasWebsocket;
  form.websocket = hasWebsocket
    ? normalizeWebSocketSpec(req?.websocket)
    : createDefaultWebSocketSpec();

  form.advanced = {
    cookies: req?.cookies ? clonePlainJson(req.cookies) : {},
    delayBeforeMs: req?.delay_before_ms ?? null,
    repeat: hasWebsocket ? 1 : (req?.repeat ?? 1),
    repeatRerender: Boolean(req?.repeat_rerender),
    skipIf: src.skip_if ? clonePlainJson(src.skip_if) : null,
    forEach: hasWebsocket || !src.for_each ? null : clonePlainJson(src.for_each),
    retry: req?.retry ? clonePlainJson(req.retry) : null,
    pollUntil: hasWebsocket ? null : fromPollConfigPayload(req?.poll_until),
    loadProfile: hasWebsocket || !src.load_profile ? null : clonePlainJson(src.load_profile),
    sseStream:
      !hasWebsocket && req?.stream_mode === 'sse'
        ? {
            max_events: req.max_events ?? 100,
            stream_timeout_ms: req.stream_timeout_ms ?? null,
            stop_on_data: req.stop_on_data ?? '',
          }
        : null,
    dependsOn: Array.isArray(src.depends_on) ? [...src.depends_on] : [],
    coveragePoints: Array.isArray(src.coverage_points) ? [...src.coverage_points] : [],
  };

  if (hasWebsocket) {
    form.bodyMode = 'none';
    form.jsonBodyRaw = '';
    form.formBody = {};
    form.multipartBody = {};
    form.rawBodyRaw = '';
    form.graphqlQuery = '';
    form.graphqlVariablesRaw = '{}';
    form.graphqlOperationName = '';
  } else if (req?.graphql && typeof req.graphql === 'object') {
    form.bodyMode = 'graphql';
    form.graphqlQuery = String(req.graphql.query ?? '');
    form.graphqlVariablesRaw = JSON.stringify(req.graphql.variables ?? {}, null, 2);
    form.graphqlOperationName = String(req.graphql.operation_name ?? '');
    form.rawBodyRaw = '';
    form.jsonBodyRaw = '';
    form.formBody = {};
    form.multipartBody = {};
  } else if (req?.raw_body !== null && req?.raw_body !== undefined) {
    form.bodyMode = 'raw';
    form.rawBodyRaw = req.raw_body;
    form.jsonBodyRaw = '';
    form.formBody = {};
    form.multipartBody = {};
    form.graphqlQuery = '';
    form.graphqlVariablesRaw = '{}';
    form.graphqlOperationName = '';
  } else if (req?.multipart_body) {
    form.bodyMode = 'multipart';
    form.multipartBody = clonePlainJson(req.multipart_body);
    form.formBody = {};
    form.jsonBodyRaw = '';
    form.rawBodyRaw = '';
    form.graphqlQuery = '';
    form.graphqlVariablesRaw = '{}';
    form.graphqlOperationName = '';
  } else if (req?.form_body) {
    form.bodyMode = 'form';
    form.formBody = { ...req.form_body };
    form.multipartBody = {};
    form.jsonBodyRaw = '';
    form.rawBodyRaw = '';
    form.graphqlQuery = '';
    form.graphqlVariablesRaw = '{}';
    form.graphqlOperationName = '';
  } else if (req?.json_body !== null && req?.json_body !== undefined) {
    form.bodyMode = 'json';
    form.jsonBodyRaw = JSON.stringify(req.json_body, null, 2);
    form.formBody = {};
    form.multipartBody = {};
    form.rawBodyRaw = '';
    form.graphqlQuery = '';
    form.graphqlVariablesRaw = '{}';
    form.graphqlOperationName = '';
  } else {
    form.bodyMode = 'none';
    form.jsonBodyRaw = '';
    form.formBody = {};
    form.multipartBody = {};
    form.rawBodyRaw = '';
    form.graphqlQuery = '';
    form.graphqlVariablesRaw = '{}';
    form.graphqlOperationName = '';
  }

  form.extract = (src.extract ?? []).map((rule) => ({
    source: rule.source ?? 'json',
    expression: rule.expression ?? rule.jsonpath ?? '',
    jsonpath: rule.jsonpath ?? '',
    match_mode: rule.match_mode ?? 'first',
    var_name: rule.var_name,
    required: rule.required,
    default: rule.default,
    sensitive: rule.sensitive,
  }));
  form.assertions = (src.assertions ?? []).map((rule) =>
    makeAssertionDraft(rule.type, rule.target, formatExpectedForInput(rule.expected, rule.type)),
  );
  form.auth_profile = src.auth_profile ? String(src.auth_profile).trim() : null;
  form.data_checks = Array.isArray(src.data_checks) ? clonePlainJson(src.data_checks) : [];
  form.pre_vars = Array.isArray(src.pre_vars) ? clonePlainJson(src.pre_vars) : [];
  form.post_vars = Array.isArray(src.post_vars) ? clonePlainJson(src.post_vars) : [];
  form.data_file = src.data_file ?? null;
  form.parameters = (src.parameters ?? []).map((row) => ({ ...row }));
  form.is_ai_generated = Boolean(src.is_ai_generated);
  form.review_status = src.review_status ?? 'approved';
}

export function captureCaseFormSnapshot(form: CaseFormState): string {
  return JSON.stringify({
    ...form,
    assertions: form.assertions.map(({ type, target, expectedRaw }) => ({
      type,
      target,
      expectedRaw,
    })),
  });
}

export function countActiveStrategies(advanced: CaseAdvancedModel): number {
  let count = 0;
  if (Object.keys(advanced.cookies || {}).length > 0) count += 1;
  if (advanced.delayBeforeMs !== null && advanced.delayBeforeMs > 0) count += 1;
  if ((advanced.repeat || 1) > 1) count += 1;
  if (advanced.skipIf) count += 1;
  if (advanced.forEach) count += 1;
  if (advanced.retry) count += 1;
  if (advanced.pollUntil) count += 1;
  if (advanced.loadProfile) count += 1;
  if (advanced.sseStream) count += 1;
  if (advanced.dependsOn.length > 0) count += 1;
  return count;
}

export function buildRequestAndRulesFromForm(form: CaseFormState) {
  if (!form.path.trim()) {
    throw new Error('请输入请求路径 (path)');
  }
  const wsEnabled = form.websocketEnabled;
  let jsonBody: unknown = null;
  let formBody: Record<string, unknown> | null = null;
  let multipartBody: Record<string, unknown> | null = null;
  let rawBody: string | null = null;
  let graphql: { query: string; variables: Record<string, unknown>; operation_name?: string | null } | null = null;
  if (!wsEnabled) {
    if (form.bodyMode === 'graphql') {
      const cleanQuery = form.graphqlQuery.trim();
      if (!cleanQuery) {
        throw new Error('请输入 GraphQL Query / Mutation 语句');
      }
      let varsObj: Record<string, unknown> = {};
      if (form.graphqlVariablesRaw.trim()) {
        const parsedVars = JSON.parse(form.graphqlVariablesRaw) as unknown;
        if (typeof parsedVars !== 'object' || parsedVars === null || Array.isArray(parsedVars)) {
          throw new Error('GraphQL Variables 必须是合法 JSON 对象');
        }
        varsObj = parsedVars as Record<string, unknown>;
      }
      const opName = form.graphqlOperationName.trim();
      graphql = {
        query: cleanQuery,
        variables: varsObj,
        ...(opName ? { operation_name: opName } : {}),
      };
    } else if (form.bodyMode === 'raw') {
      rawBody = form.rawBodyRaw;
    } else if (form.bodyMode === 'json' && form.jsonBodyRaw.trim()) {
      jsonBody = JSON.parse(form.jsonBodyRaw);
    } else if (form.bodyMode === 'form') {
      formBody = { ...form.formBody };
    } else if (form.bodyMode === 'multipart') {
      multipartBody = clonePlainJson(form.multipartBody);
    }
  }

  const cleanExtract = sanitizeExtractRules(form.extract);
  const cleanAssertions: AssertionRule[] = form.assertions.map((item) => ({
    type: item.type,
    target: item.target.trim(),
    expected: parseExpectedValue(item.expectedRaw, item.type),
  }));
  const pollUntil = wsEnabled ? null : toPollConfigPayload(form.advanced.pollUntil);
  const hasCookies = Object.keys(form.advanced.cookies || {}).length > 0;
  const sse = wsEnabled ? null : form.advanced.sseStream;
  const sseTimeoutMs: number | null | undefined = sse ? sse.stream_timeout_ms : null;

  const request = wsEnabled
    ? {
        method: 'GET',
        path: form.path.trim(),
        headers: { ...form.headers },
        query: { ...form.query },
        json_body: null,
        ...(form.timeoutMs !== null ? { timeout_ms: form.timeoutMs } : {}),
        ...(hasCookies ? { cookies: clonePlainJson(form.advanced.cookies) } : {}),
        ...(form.advanced.repeatRerender ? { repeat_rerender: true } : {}),
        ...(form.advanced.delayBeforeMs !== null
          ? { delay_before_ms: form.advanced.delayBeforeMs }
          : {}),
        ...(form.advanced.retry ? { retry: clonePlainJson(form.advanced.retry) } : {}),
        websocket: normalizeWebSocketSpec(form.websocket),
      }
    : {
        method: form.method,
        path: form.path.trim(),
        headers: { ...form.headers },
        query: { ...form.query },
        json_body: jsonBody,
        ...(formBody !== null ? { form_body: formBody } : {}),
        ...(multipartBody !== null ? { multipart_body: multipartBody } : {}),
        ...(rawBody !== null ? { raw_body: rawBody } : {}),
        ...(graphql !== null ? { graphql } : {}),
        ...(form.timeoutMs !== null ? { timeout_ms: form.timeoutMs } : {}),
        ...(sse
          ? {
              stream_mode: 'sse' as const,
              ...(sse.max_events !== null ? { max_events: sse.max_events } : {}),
              ...(sseTimeoutMs !== null && sseTimeoutMs !== undefined
                ? { stream_timeout_ms: sseTimeoutMs }
                : {}),
              ...(sse.stop_on_data.trim() ? { stop_on_data: sse.stop_on_data.trim() } : {}),
            }
          : {}),
        ...(form.advanced.repeat > 1 ? { repeat: form.advanced.repeat } : {}),
        ...(hasCookies ? { cookies: clonePlainJson(form.advanced.cookies) } : {}),
        ...(form.advanced.repeatRerender ? { repeat_rerender: true } : {}),
        ...(form.advanced.delayBeforeMs !== null
          ? { delay_before_ms: form.advanced.delayBeforeMs }
          : {}),
        ...(form.advanced.retry ? { retry: clonePlainJson(form.advanced.retry) } : {}),
        ...(pollUntil ? { poll_until: pollUntil } : {}),
      };

  return {
    request,
    extract: cleanExtract,
    assertions: cleanAssertions,
  };
}

export function buildPayloadFromForm(
  form: CaseFormState,
  opts?: { requireName?: boolean },
): TestCaseCreate {
  const requireName = opts?.requireName ?? true;
  if (requireName && !form.name.trim()) {
    throw new Error('请输入用例标题 (name)');
  }
  let testData: Record<string, unknown> = {};
  if (form.testDataJson.trim()) {
    const parsed = JSON.parse(form.testDataJson) as unknown;
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw new Error('test_data 必须是合法 JSON 对象');
    }
    testData = parsed as Record<string, unknown>;
  }
  const { request, extract, assertions } = buildRequestAndRulesFromForm(form);

  return {
    endpoint_id: form.endpoint_id,
    case_code: form.case_code.trim(),
    module: form.module.trim(),
    name: form.name.trim(),
    case_type: form.case_type,
    priority: form.priority,
    phase: form.phase,
    preconditions: form.preconditions,
    steps: form.steps,
    test_data: testData,
    expected_result: form.expected_result.trim(),
    parameters: form.parameters,
    data_file: form.data_file || null,
    load_profile: form.websocketEnabled
      ? null
      : form.advanced.loadProfile
        ? clonePlainJson(form.advanced.loadProfile)
        : null,
    skip_if: form.advanced.skipIf ? clonePlainJson(form.advanced.skipIf) : null,
    for_each: form.websocketEnabled
      ? null
      : form.advanced.forEach
        ? clonePlainJson(form.advanced.forEach)
        : null,
    depends_on: [...form.advanced.dependsOn],
    coverage_points: [...form.advanced.coveragePoints],
    auth_profile: form.auth_profile?.trim() ? form.auth_profile.trim() : null,
    data_checks: clonePlainJson(form.data_checks ?? []),
    pre_vars: clonePlainJson(form.pre_vars ?? []),
    post_vars: clonePlainJson(form.post_vars ?? []),
    request,
    extract,
    assertions,
    is_ai_generated: form.is_ai_generated,
    review_status: form.review_status,
  };
}

export function parseYamlObject(
  rawYaml: string,
  opts: { requireName: boolean },
): Record<string, unknown> {
  const parsed = jsYaml.load(rawYaml) as unknown;
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('YAML 根节点必须是对象');
  }
  const obj = parsed as Record<string, unknown>;
  if (opts.requireName && (typeof obj.name !== 'string' || !obj.name.trim())) {
    throw new Error('YAML 缺少有效的 name 字段');
  }
  if (typeof obj.request !== 'object' || obj.request === null || Array.isArray(obj.request)) {
    throw new Error('YAML 缺少有效的 request 对象');
  }
  return obj;
}

export function extractRequestSpecFromYamlObj(req: Record<string, unknown>) {
  const rawWs = req.websocket;
  const wsSpec =
    typeof rawWs === 'object' && rawWs !== null && !Array.isArray(rawWs)
      ? normalizeWebSocketSpec(rawWs as Partial<WebSocketSpec>)
      : null;
  const timeoutMs = typeof req.timeout_ms === 'number' ? req.timeout_ms : undefined;
  const cookies =
    typeof req.cookies === 'object' && req.cookies !== null && !Array.isArray(req.cookies)
      ? clonePlainJson(req.cookies as Record<string, unknown>)
      : undefined;
  const repeatRerender =
    typeof req.repeat_rerender === 'boolean' ? req.repeat_rerender : undefined;
  const delayBeforeMs =
    typeof req.delay_before_ms === 'number' ? req.delay_before_ms : undefined;
  const retry =
    typeof req.retry === 'object' && req.retry !== null && !Array.isArray(req.retry)
      ? clonePlainJson(req.retry as RetryPolicy)
      : undefined;
  const base = {
    method: String(req.method || 'GET').toUpperCase(),
    path: String(req.path || '/'),
    headers: (typeof req.headers === 'object' && req.headers !== null ? req.headers : {}) as Record<
      string,
      unknown
    >,
    query: (typeof req.query === 'object' && req.query !== null ? req.query : {}) as Record<
      string,
      unknown
    >,
    json_body: req.json_body ?? null,
    ...(typeof req.form_body === 'object' && req.form_body !== null
      ? { form_body: req.form_body as Record<string, unknown> }
      : {}),
    ...(typeof req.multipart_body === 'object' && req.multipart_body !== null
      ? { multipart_body: req.multipart_body as Record<string, unknown> }
      : {}),
    ...(typeof req.raw_body === 'string' ? { raw_body: req.raw_body } : {}),
    ...(typeof req.graphql === 'object' && req.graphql !== null && !Array.isArray(req.graphql)
      ? {
          graphql: clonePlainJson(
            req.graphql as { query: string; variables?: Record<string, unknown>; operation_name?: string | null },
          ),
        }
      : {}),
    ...(timeoutMs !== undefined ? { timeout_ms: timeoutMs } : {}),
    ...(req.stream_mode === 'sse' ? { stream_mode: 'sse' as const } : {}),
    ...(typeof req.max_events === 'number' ? { max_events: req.max_events } : {}),
    ...(typeof req.stream_timeout_ms === 'number' ? { stream_timeout_ms: req.stream_timeout_ms } : {}),
    ...(typeof req.stop_on_data === 'string' && req.stop_on_data.trim()
      ? { stop_on_data: req.stop_on_data.trim() }
      : {}),
    ...(typeof req.repeat === 'number' ? { repeat: req.repeat } : {}),
    ...(cookies !== undefined ? { cookies } : {}),
    ...(repeatRerender !== undefined ? { repeat_rerender: repeatRerender } : {}),
    ...(delayBeforeMs !== undefined ? { delay_before_ms: delayBeforeMs } : {}),
    ...(retry !== undefined ? { retry } : {}),
    ...(typeof req.poll_until === 'object' &&
    req.poll_until !== null &&
    !Array.isArray(req.poll_until)
      ? { poll_until: clonePlainJson(req.poll_until as PollConfig) }
      : {}),
  };
  if (!wsSpec) {
    return base;
  }
  // WebSocket 模式与请求体、SSE、轮询、重放 > 1 互斥，协议往返时执行互斥清理并固定 GET。
  return {
    method: 'GET',
    path: base.path,
    headers: base.headers,
    query: base.query,
    json_body: null,
    ...(timeoutMs !== undefined ? { timeout_ms: timeoutMs } : {}),
    ...(cookies !== undefined ? { cookies } : {}),
    ...(repeatRerender !== undefined ? { repeat_rerender: repeatRerender } : {}),
    ...(delayBeforeMs !== undefined ? { delay_before_ms: delayBeforeMs } : {}),
    ...(retry !== undefined ? { retry } : {}),
    websocket: wsSpec,
  };
}

export function parseYamlToPayload(
  rawYaml: string,
  fallback: {
    endpoint_id: number | null;
    is_ai_generated: boolean;
    review_status?: CaseReviewStatus;
  },
  opts?: { requireName?: boolean },
): TestCaseCreate {
  const requireName = opts?.requireName ?? true;
  const obj = parseYamlObject(rawYaml, { requireName });
  const req = obj.request as Record<string, unknown>;
  const hasWebsocket =
    typeof req.websocket === 'object' && req.websocket !== null && !Array.isArray(req.websocket);
  return {
    endpoint_id:
      'endpoint_id' in obj
        ? typeof obj.endpoint_id === 'number'
          ? obj.endpoint_id
          : null
        : fallback.endpoint_id,
    case_code: typeof obj.case_code === 'string' ? obj.case_code : '',
    module: typeof obj.module === 'string' ? obj.module : '',
    name: typeof obj.name === 'string' ? obj.name.trim() : '',
    case_type: (obj.case_type as CaseType) || 'positive',
    priority: (obj.priority as CasePriority) || 'P1',
    phase: (obj.phase as CasePhase) || 'main',
    preconditions: Array.isArray(obj.preconditions) ? obj.preconditions.map(String) : [],
    steps: Array.isArray(obj.steps) ? obj.steps.map(String) : [],
    test_data: (typeof obj.test_data === 'object' && obj.test_data !== null
      ? obj.test_data
      : {}) as Record<string, unknown>,
    expected_result: typeof obj.expected_result === 'string' ? obj.expected_result : '',
    parameters: Array.isArray(obj.parameters)
      ? (obj.parameters as Array<Record<string, unknown>>)
      : [],
    data_file: typeof obj.data_file === 'string' ? obj.data_file : null,
    load_profile:
      !hasWebsocket && typeof obj.load_profile === 'object' && obj.load_profile !== null
        ? (obj.load_profile as LoadProfile)
        : null,
    skip_if:
      typeof obj.skip_if === 'object' && obj.skip_if !== null
        ? (obj.skip_if as SkipCondition)
        : null,
    for_each:
      !hasWebsocket && typeof obj.for_each === 'object' && obj.for_each !== null
        ? (obj.for_each as ForEachSpec)
        : null,
    depends_on: Array.isArray(obj.depends_on) ? obj.depends_on.map(String) : [],
    coverage_points: Array.isArray(obj.coverage_points) ? obj.coverage_points.map(String) : [],
    auth_profile: typeof obj.auth_profile === 'string' && obj.auth_profile.trim() ? obj.auth_profile.trim() : null,
    data_checks: Array.isArray(obj.data_checks) ? clonePlainJson(obj.data_checks as DataCheckRule[]) : [],
    pre_vars: Array.isArray(obj.pre_vars) ? clonePlainJson(obj.pre_vars as PreVarStep[]) : [],
    post_vars: Array.isArray(obj.post_vars) ? clonePlainJson(obj.post_vars as PreVarStep[]) : [],
    request: extractRequestSpecFromYamlObj(req),
    extract: Array.isArray(obj.extract) ? (obj.extract as ExtractRule[]) : [],
    assertions: Array.isArray(obj.assertions) ? (obj.assertions as AssertionRule[]) : [],
    is_ai_generated:
      typeof obj.is_ai_generated === 'boolean' ? obj.is_ai_generated : fallback.is_ai_generated,
    review_status:
      obj.review_status === 'draft' ||
      obj.review_status === 'approved' ||
      obj.review_status === 'rejected'
        ? obj.review_status
        : (fallback.review_status ?? 'approved'),
  };
}

export function buildDebugDraftFromYaml(
  rawYaml: string,
  fallbackEndpointId: number | null,
): CaseDebugDraft {
  const obj = parseYamlObject(rawYaml, { requireName: false });
  const req = obj.request as Record<string, unknown>;
  const hasWebsocket =
    typeof req.websocket === 'object' && req.websocket !== null && !Array.isArray(req.websocket);
  return {
    name: typeof obj.name === 'string' && obj.name.trim() ? obj.name.trim() : '调试草稿',
    endpoint_id:
      'endpoint_id' in obj
        ? typeof obj.endpoint_id === 'number'
          ? obj.endpoint_id
          : null
        : fallbackEndpointId,
    request: extractRequestSpecFromYamlObj(req),
    extract: Array.isArray(obj.extract) ? (obj.extract as ExtractRule[]) : [],
    assertions: Array.isArray(obj.assertions) ? (obj.assertions as AssertionRule[]) : [],
    skip_if:
      typeof obj.skip_if === 'object' && obj.skip_if !== null
        ? (obj.skip_if as SkipCondition)
        : null,
    for_each:
      !hasWebsocket && typeof obj.for_each === 'object' && obj.for_each !== null
        ? (obj.for_each as ForEachSpec)
        : null,
    parameters: Array.isArray(obj.parameters)
      ? (obj.parameters as Array<Record<string, unknown>>)
      : [],
    data_file: typeof obj.data_file === 'string' ? obj.data_file : null,
    load_profile:
      !hasWebsocket && typeof obj.load_profile === 'object' && obj.load_profile !== null
        ? (obj.load_profile as LoadProfile)
        : null,
    auth_profile: typeof obj.auth_profile === 'string' && obj.auth_profile.trim() ? obj.auth_profile.trim() : null,
    data_checks: Array.isArray(obj.data_checks) ? clonePlainJson(obj.data_checks as DataCheckRule[]) : [],
    pre_vars: Array.isArray(obj.pre_vars) ? clonePlainJson(obj.pre_vars as PreVarStep[]) : [],
    post_vars: Array.isArray(obj.post_vars) ? clonePlainJson(obj.post_vars as PreVarStep[]) : [],
  };
}

export function buildDebugDraftFromForm(form: CaseFormState): CaseDebugDraft {
  const { request, extract, assertions } = buildRequestAndRulesFromForm(form);
  return {
    name: form.name.trim() || '调试草稿',
    endpoint_id: form.endpoint_id,
    request,
    extract,
    assertions,
    skip_if: form.advanced.skipIf ? clonePlainJson(form.advanced.skipIf) : null,
    for_each: form.websocketEnabled
      ? null
      : form.advanced.forEach
        ? clonePlainJson(form.advanced.forEach)
        : null,
    parameters: form.parameters,
    data_file: form.data_file || null,
    load_profile: form.websocketEnabled
      ? null
      : form.advanced.loadProfile
        ? clonePlainJson(form.advanced.loadProfile)
        : null,
    auth_profile: form.auth_profile?.trim() ? form.auth_profile.trim() : null,
    data_checks: clonePlainJson(form.data_checks ?? []),
    pre_vars: clonePlainJson(form.pre_vars ?? []),
    post_vars: clonePlainJson(form.post_vars ?? []),
  };
}

export interface RuleMergeOutcome {
  ok: boolean;
  level: 'success' | 'info' | 'error';
  notice: string;
  nextYaml?: string;
  nextExtract?: ExtractRule[];
  nextAssertions?: AssertionDraft[];
}

function isDuplicateExtractRule(list: ExtractRule[], candidate: ExtractRule): ExtractRule | undefined {
  return list.find(
    (r) =>
      (r.source ?? 'json') === (candidate.source ?? 'json') &&
      (r.expression ?? r.jsonpath ?? '') === (candidate.expression ?? candidate.jsonpath ?? ''),
  );
}

function loadYamlObjectForPatch(rawYaml: string): { obj?: Record<string, unknown>; error?: string } {
  try {
    const parsed = jsYaml.load(rawYaml) as unknown;
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return { error: '当前 YAML 语法不合法，请修正后再点选插入' };
    }
    return { obj: parsed as Record<string, unknown> };
  } catch {
    return { error: '当前 YAML 语法有误，请修正后再点选插入' };
  }
}

export function applyExtractRuleToYaml(
  rawYaml: string,
  buildRule: (existingNames: Set<string>) => ExtractRule,
): RuleMergeOutcome {
  const { obj, error } = loadYamlObjectForPatch(rawYaml);
  if (!obj) return { ok: false, level: 'error', notice: error || 'YAML 语法有误' };
  const list = Array.isArray(obj.extract) ? ([...obj.extract] as ExtractRule[]) : [];
  const candidate = buildRule(new Set(list.map((r) => r.var_name).filter(Boolean)));
  const dup = isDuplicateExtractRule(list, candidate);
  if (dup) {
    return { ok: true, level: 'info', notice: `提取规则「${dup.var_name}」已存在` };
  }
  list.push(candidate);
  obj.extract = list;
  return {
    ok: true,
    level: 'success',
    notice: `已添加变量提取 {{${candidate.var_name}}}`,
    nextYaml: jsYaml.dump(obj, { noRefs: true, lineWidth: -1, sortKeys: false }),
    nextExtract: list.map((r) => ({ ...r })),
  };
}

export function applyExtractRuleToForm(
  currentList: readonly ExtractRule[],
  buildRule: (existingNames: Set<string>) => ExtractRule,
): RuleMergeOutcome {
  const list = currentList.map((r) => ({ ...r }));
  const candidate = buildRule(new Set(list.map((r) => r.var_name).filter(Boolean)));
  const dup = isDuplicateExtractRule(list, candidate);
  if (dup) {
    return { ok: true, level: 'info', notice: `提取规则「${dup.var_name}」已存在` };
  }
  list.push(candidate);
  return {
    ok: true,
    level: 'success',
    notice: `已添加变量提取 {{${candidate.var_name}}}`,
    nextExtract: list,
  };
}

export function applyAssertionToYaml(
  rawYaml: string,
  draft: { type: AssertionType; target: string; expectedRaw: string },
): RuleMergeOutcome {
  const { obj, error } = loadYamlObjectForPatch(rawYaml);
  if (!obj) return { ok: false, level: 'error', notice: error || 'YAML 语法有误' };
  const parsedExpected = parseExpectedValue(draft.expectedRaw, draft.type);
  const list = Array.isArray(obj.assertions) ? ([...obj.assertions] as AssertionRule[]) : [];
  const idx = list.findIndex(
    (a) => a.type === draft.type && (a.target ?? '').trim() === draft.target.trim(),
  );
  const nextRule: AssertionRule = {
    type: draft.type,
    target: draft.target,
    expected: parsedExpected,
  };
  const updated = idx >= 0;
  if (updated) list[idx] = nextRule;
  else list.push(nextRule);
  obj.assertions = list;
  return {
    ok: true,
    level: 'success',
    notice: updated ? `已更新断言 ${draft.target || draft.type} 期望值` : `已添加断言 ${draft.type}`,
    nextYaml: jsYaml.dump(obj, { noRefs: true, lineWidth: -1, sortKeys: false }),
    nextAssertions: list.map((r) =>
      makeAssertionDraft(r.type, r.target, formatExpectedForInput(r.expected, r.type)),
    ),
  };
}

export function applyAssertionToForm(
  currentList: readonly AssertionDraft[],
  draft: { type: AssertionType; target: string; expectedRaw: string },
): RuleMergeOutcome {
  const list = currentList.map((a) => ({ ...a }));
  const idx = list.findIndex(
    (a) => a.type === draft.type && a.target.trim() === draft.target.trim(),
  );
  const updated = idx >= 0;
  if (updated) {
    list[idx].expectedRaw = draft.expectedRaw;
  } else {
    list.push(makeAssertionDraft(draft.type, draft.target, draft.expectedRaw));
  }
  return {
    ok: true,
    level: 'success',
    notice: updated ? `已更新断言 ${draft.target || draft.type} 期望值` : `已添加断言 ${draft.type}`,
    nextAssertions: list,
  };
}
