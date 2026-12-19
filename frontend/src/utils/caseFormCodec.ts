import * as jsYaml from 'js-yaml';
import type { SelectGroupOption, SelectOption } from 'naive-ui';
import type {
  AssertionRule,
  AssertionType,
  CaseDebugDraft,
  CasePhase,
  CasePriority,
  CaseType,
  DataCheckRule,
  ExtractRule,
  ForEachSpec,
  HttpMethod,
  LoadProfile,
  PollConfig,
  RetryPolicy,
  SkipCondition,
  TestCaseCreate,
  TestCaseRead,
} from '@/api/types';
import {
  clonePlainJson,
  formatExpectedForInput,
  fromPollConfigPayload,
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
  bodyMode: 'none' | 'json' | 'form' | 'multipart' | 'raw';
  jsonBodyRaw: string;
  formBody: Record<string, unknown>;
  multipartBody: Record<string, unknown>;
  rawBodyRaw: string;
  timeoutMs: number | null;
  advanced: CaseAdvancedModel;
  extract: ExtractRule[];
  assertions: AssertionDraft[];
  auth_profile: string | null;
  data_checks: DataCheckRule[];
  data_file: string | null;
  parameters: Array<Record<string, unknown>>;
  is_ai_generated: boolean;
}

export const CASE_TYPE_OPTIONS: SelectOption[] = [
  { label: '正向', value: 'positive' },
  { label: '边界', value: 'boundary' },
  { label: '异常', value: 'negative' },
  { label: '安全', value: 'security' },
  { label: '性能', value: 'performance' },
  { label: '幂等', value: 'idempotency' },
];

export const PRIORITY_OPTIONS: SelectOption[] = ['P0', 'P1', 'P2', 'P3'].map((p) => ({
  label: p,
  value: p,
}));

export const METHOD_OPTIONS: SelectOption[] = [
  'GET',
  'POST',
  'PUT',
  'DELETE',
  'PATCH',
  'HEAD',
  'OPTIONS',
].map((m) => ({ label: m, value: m }));

export const PHASE_OPTIONS: SelectOption[] = [
  { label: '主测试 (main)', value: 'main' },
  { label: '前置准备 (setup)', value: 'setup' },
  { label: '后置清理 (teardown)', value: 'teardown' },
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

/** 32 类断言按高频程度与语义分 4 组，降低下拉选择时的视觉噪声。 */
export const ASSERTION_TYPE_GROUPS: SelectGroupOption[] = [
  {
    type: 'group',
    label: '常用 (6)',
    key: 'common',
    children: [
      { label: '状态码校验 (status_code)', value: 'status_code' },
      { label: 'JSONPath 等于 (jsonpath_eq)', value: 'jsonpath_eq' },
      { label: 'JSONPath 不等于 (jsonpath_ne)', value: 'jsonpath_ne' },
      { label: 'JSONPath 包含 (jsonpath_contains)', value: 'jsonpath_contains' },
      { label: 'JSONPath 存在性 (jsonpath_exists)', value: 'jsonpath_exists' },
      { label: '响应耗时上限 (response_time_lt)', value: 'response_time_lt' },
    ],
  },
  {
    type: 'group',
    label: '结构、列表与响应头 (10)',
    key: 'structure_and_headers',
    children: [
      { label: 'JSON Schema 契约 (json_schema)', value: 'json_schema' },
      { label: '列表全部等于 (jsonpath_all_eq)', value: 'jsonpath_all_eq' },
      { label: '列表任一等于 (jsonpath_any_eq)', value: 'jsonpath_any_eq' },
      { label: '集合长度等于 (jsonpath_len_eq)', value: 'jsonpath_len_eq' },
      { label: '集合长度 >= (jsonpath_len_gte)', value: 'jsonpath_len_gte' },
      { label: '集合长度 <= (jsonpath_len_lte)', value: 'jsonpath_len_lte' },
      { label: 'JSON 类型校验 (jsonpath_type)', value: 'jsonpath_type' },
      { label: '响应头等于 (header_eq)', value: 'header_eq' },
      { label: '响应头存在性 (header_exists)', value: 'header_exists' },
      { label: '响应头包含 (header_contains)', value: 'header_contains' },
    ],
  },
  {
    type: 'group',
    label: '数值、正则与内容 (9)',
    key: 'numeric_and_content',
    children: [
      { label: '数值大于 (jsonpath_gt)', value: 'jsonpath_gt' },
      { label: '数值大于等于 (jsonpath_gte)', value: 'jsonpath_gte' },
      { label: '数值小于 (jsonpath_lt)', value: 'jsonpath_lt' },
      { label: '数值小于等于 (jsonpath_lte)', value: 'jsonpath_lte' },
      { label: 'JSONPath 正则 (jsonpath_regex)', value: 'jsonpath_regex' },
      { label: '响应体包含关键字 (body_contains)', value: 'body_contains' },
      { label: '响应体不含敏感词 (body_not_contains)', value: 'body_not_contains' },
      { label: '文件 SHA-256 (binary_sha256_eq)', value: 'binary_sha256_eq' },
      { label: '文件大小下限 (binary_size_gte)', value: 'binary_size_gte' },
    ],
  },
  {
    type: 'group',
    label: '安全、并发与重放 (7)',
    key: 'perf_and_replay',
    children: [
      { label: '并发 P95 耗时上限 (p95_latency_lt)', value: 'p95_latency_lt' },
      { label: '并发 P99 耗时上限 (p99_latency_lt)', value: 'p99_latency_lt' },
      { label: '并发错误率上限 (error_rate_lt)', value: 'error_rate_lt' },
      { label: '吞吐量 RPS 下限 (rps_gt)', value: 'rps_gt' },
      { label: '并发成功数上限 (success_count_lte)', value: 'success_count_lte' },
      { label: '重放状态码序列 (repeat_statuses_eq)', value: 'repeat_statuses_eq' },
      { label: '重放结果一致性 (repeat_consistent_jsonpath)', value: 'repeat_consistent_jsonpath' },
    ],
  },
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
      dependsOn: [],
      coveragePoints: [],
    },
    extract: [],
    assertions: [makeAssertionDraft('status_code', '', '200')],
    auth_profile: null,
    data_checks: [],
    data_file: null,
    parameters: [],
    is_ai_generated: false,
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
  form.method = (req?.method as HttpMethod) || 'GET';
  form.path = req?.path ?? '/';
  form.headers = { ...(req?.headers ?? {}) };
  form.query = { ...(req?.query ?? {}) };
  form.timeoutMs = req?.timeout_ms ?? null;

  form.advanced = {
    cookies: req?.cookies ? clonePlainJson(req.cookies) : {},
    delayBeforeMs: req?.delay_before_ms ?? null,
    repeat: req?.repeat ?? 1,
    repeatRerender: Boolean(req?.repeat_rerender),
    skipIf: src.skip_if ? clonePlainJson(src.skip_if) : null,
    forEach: src.for_each ? clonePlainJson(src.for_each) : null,
    retry: req?.retry ? clonePlainJson(req.retry) : null,
    pollUntil: fromPollConfigPayload(req?.poll_until),
    loadProfile: src.load_profile ? clonePlainJson(src.load_profile) : null,
    dependsOn: Array.isArray(src.depends_on) ? [...src.depends_on] : [],
    coveragePoints: Array.isArray(src.coverage_points) ? [...src.coverage_points] : [],
  };

  if (req?.raw_body !== null && req?.raw_body !== undefined) {
    form.bodyMode = 'raw';
    form.rawBodyRaw = req.raw_body;
    form.jsonBodyRaw = '';
    form.formBody = {};
    form.multipartBody = {};
  } else if (req?.multipart_body) {
    form.bodyMode = 'multipart';
    form.multipartBody = clonePlainJson(req.multipart_body);
    form.formBody = {};
    form.jsonBodyRaw = '';
    form.rawBodyRaw = '';
  } else if (req?.form_body) {
    form.bodyMode = 'form';
    form.formBody = { ...req.form_body };
    form.multipartBody = {};
    form.jsonBodyRaw = '';
    form.rawBodyRaw = '';
  } else if (req?.json_body !== null && req?.json_body !== undefined) {
    form.bodyMode = 'json';
    form.jsonBodyRaw = JSON.stringify(req.json_body, null, 2);
    form.formBody = {};
    form.multipartBody = {};
    form.rawBodyRaw = '';
  } else {
    form.bodyMode = 'none';
    form.jsonBodyRaw = '';
    form.formBody = {};
    form.multipartBody = {};
    form.rawBodyRaw = '';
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
  form.data_file = src.data_file ?? null;
  form.parameters = (src.parameters ?? []).map((row) => ({ ...row }));
  form.is_ai_generated = Boolean(src.is_ai_generated);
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
  if (advanced.dependsOn.length > 0) count += 1;
  return count;
}

export function buildRequestAndRulesFromForm(form: CaseFormState) {
  if (!form.path.trim()) {
    throw new Error('请输入请求路径 (path)');
  }
  let jsonBody: unknown = null;
  let formBody: Record<string, unknown> | null = null;
  let multipartBody: Record<string, unknown> | null = null;
  let rawBody: string | null = null;
  if (form.bodyMode === 'raw') {
    rawBody = form.rawBodyRaw;
  } else if (form.bodyMode === 'json' && form.jsonBodyRaw.trim()) {
    jsonBody = JSON.parse(form.jsonBodyRaw);
  } else if (form.bodyMode === 'form') {
    formBody = { ...form.formBody };
  } else if (form.bodyMode === 'multipart') {
    multipartBody = clonePlainJson(form.multipartBody);
  }

  const cleanExtract = sanitizeExtractRules(form.extract);
  const cleanAssertions: AssertionRule[] = form.assertions.map((item) => ({
    type: item.type,
    target: item.target.trim(),
    expected: parseExpectedValue(item.expectedRaw, item.type),
  }));
  const pollUntil = toPollConfigPayload(form.advanced.pollUntil);
  const hasCookies = Object.keys(form.advanced.cookies || {}).length > 0;

  return {
    request: {
      method: form.method,
      path: form.path.trim(),
      headers: { ...form.headers },
      query: { ...form.query },
      json_body: jsonBody,
      ...(formBody !== null ? { form_body: formBody } : {}),
      ...(multipartBody !== null ? { multipart_body: multipartBody } : {}),
      ...(rawBody !== null ? { raw_body: rawBody } : {}),
      ...(form.timeoutMs !== null ? { timeout_ms: form.timeoutMs } : {}),
      ...(form.advanced.repeat > 1 ? { repeat: form.advanced.repeat } : {}),
      ...(hasCookies ? { cookies: clonePlainJson(form.advanced.cookies) } : {}),
      ...(form.advanced.repeatRerender ? { repeat_rerender: true } : {}),
      ...(form.advanced.delayBeforeMs !== null
        ? { delay_before_ms: form.advanced.delayBeforeMs }
        : {}),
      ...(form.advanced.retry ? { retry: clonePlainJson(form.advanced.retry) } : {}),
      ...(pollUntil ? { poll_until: pollUntil } : {}),
    },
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
    load_profile: form.advanced.loadProfile ? clonePlainJson(form.advanced.loadProfile) : null,
    skip_if: form.advanced.skipIf ? clonePlainJson(form.advanced.skipIf) : null,
    for_each: form.advanced.forEach ? clonePlainJson(form.advanced.forEach) : null,
    depends_on: [...form.advanced.dependsOn],
    coverage_points: [...form.advanced.coveragePoints],
    auth_profile: form.auth_profile?.trim() ? form.auth_profile.trim() : null,
    data_checks: clonePlainJson(form.data_checks ?? []),
    request,
    extract,
    assertions,
    is_ai_generated: form.is_ai_generated,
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
  return {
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
    ...(typeof req.timeout_ms === 'number' ? { timeout_ms: req.timeout_ms } : {}),
    ...(typeof req.repeat === 'number' ? { repeat: req.repeat } : {}),
    ...(typeof req.cookies === 'object' && req.cookies !== null && !Array.isArray(req.cookies)
      ? { cookies: clonePlainJson(req.cookies as Record<string, unknown>) }
      : {}),
    ...(typeof req.repeat_rerender === 'boolean' ? { repeat_rerender: req.repeat_rerender } : {}),
    ...(typeof req.delay_before_ms === 'number' ? { delay_before_ms: req.delay_before_ms } : {}),
    ...(typeof req.retry === 'object' && req.retry !== null && !Array.isArray(req.retry)
      ? { retry: clonePlainJson(req.retry as RetryPolicy) }
      : {}),
    ...(typeof req.poll_until === 'object' &&
    req.poll_until !== null &&
    !Array.isArray(req.poll_until)
      ? { poll_until: clonePlainJson(req.poll_until as PollConfig) }
      : {}),
  };
}

export function parseYamlToPayload(
  rawYaml: string,
  fallback: { endpoint_id: number | null; is_ai_generated: boolean },
  opts?: { requireName?: boolean },
): TestCaseCreate {
  const requireName = opts?.requireName ?? true;
  const obj = parseYamlObject(rawYaml, { requireName });
  const req = obj.request as Record<string, unknown>;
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
      typeof obj.load_profile === 'object' && obj.load_profile !== null
        ? (obj.load_profile as LoadProfile)
        : null,
    skip_if:
      typeof obj.skip_if === 'object' && obj.skip_if !== null
        ? (obj.skip_if as SkipCondition)
        : null,
    for_each:
      typeof obj.for_each === 'object' && obj.for_each !== null
        ? (obj.for_each as ForEachSpec)
        : null,
    depends_on: Array.isArray(obj.depends_on) ? obj.depends_on.map(String) : [],
    coverage_points: Array.isArray(obj.coverage_points) ? obj.coverage_points.map(String) : [],
    auth_profile: typeof obj.auth_profile === 'string' && obj.auth_profile.trim() ? obj.auth_profile.trim() : null,
    data_checks: Array.isArray(obj.data_checks) ? clonePlainJson(obj.data_checks as DataCheckRule[]) : [],
    request: extractRequestSpecFromYamlObj(req),
    extract: Array.isArray(obj.extract) ? (obj.extract as ExtractRule[]) : [],
    assertions: Array.isArray(obj.assertions) ? (obj.assertions as AssertionRule[]) : [],
    is_ai_generated:
      typeof obj.is_ai_generated === 'boolean' ? obj.is_ai_generated : fallback.is_ai_generated,
  };
}

export function buildDebugDraftFromYaml(
  rawYaml: string,
  fallbackEndpointId: number | null,
): CaseDebugDraft {
  const obj = parseYamlObject(rawYaml, { requireName: false });
  const req = obj.request as Record<string, unknown>;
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
      typeof obj.for_each === 'object' && obj.for_each !== null
        ? (obj.for_each as ForEachSpec)
        : null,
    parameters: Array.isArray(obj.parameters)
      ? (obj.parameters as Array<Record<string, unknown>>)
      : [],
    data_file: typeof obj.data_file === 'string' ? obj.data_file : null,
    load_profile:
      typeof obj.load_profile === 'object' && obj.load_profile !== null
        ? (obj.load_profile as LoadProfile)
        : null,
    auth_profile: typeof obj.auth_profile === 'string' && obj.auth_profile.trim() ? obj.auth_profile.trim() : null,
    data_checks: Array.isArray(obj.data_checks) ? clonePlainJson(obj.data_checks as DataCheckRule[]) : [],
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
    for_each: form.advanced.forEach ? clonePlainJson(form.advanced.forEach) : null,
    parameters: form.parameters,
    data_file: form.data_file || null,
    load_profile: form.advanced.loadProfile ? clonePlainJson(form.advanced.loadProfile) : null,
    auth_profile: form.auth_profile?.trim() ? form.auth_profile.trim() : null,
    data_checks: clonePlainJson(form.data_checks ?? []),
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
