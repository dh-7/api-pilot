<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue';
import * as jsYaml from 'js-yaml';
import {
  NAlert,
  NButton,
  NCheckbox,
  NCollapse,
  NCollapseItem,
  NDrawer,
  NDrawerContent,
  NDynamicTags,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NRadioButton,
  NRadioGroup,
  NSelect,
  NSpace,
  NSwitch,
  NTabPane,
  NTabs,
  NTag,
  useDialog,
  useMessage,
  type SelectOption,
} from 'naive-ui';
import { PanelRightClose, PanelRightOpen, Play, Plus, Trash2 } from 'lucide-vue-next';
import { createCase, listCasesPaged, updateCase } from '@/api/cases';
import { extractApiErrorMessage } from '@/api/client';
import { listDataFiles } from '@/api/dataFiles';
import { listEndpointsPaged } from '@/api/endpoints';
import type {
  AssertionRule,
  AssertionType,
  CaseDebugDraft,
  CaseDebugResponse,
  CasePhase,
  CasePriority,
  CaseType,
  DataFileSummary,
  EndpointRead,
  ExtractMatchMode,
  ExtractRule,
  ExtractSource,
  ForEachSpec,
  HttpMethod,
  LoadProfile,
  PollConfig,
  RetryPolicy,
  SkipCondition,
  TestCaseCreate,
  TestCaseRead,
} from '@/api/types';
import CaseAdvancedPanel from '@/components/cases/CaseAdvancedPanel.vue';
import MultipartBodyEditor from '@/components/cases/MultipartBodyEditor.vue';
import ResponseInspector from '@/components/cases/ResponseInspector.vue';
import CodeEditor from '@/components/common/CodeEditor.vue';
import DdtGridEditor from '@/components/common/DdtGridEditor.vue';
import KeyValueEditor from '@/components/common/KeyValueEditor.vue';
import TemplateInsertPopover from '@/components/common/TemplateInsertPopover.vue';
import { useProjectStore } from '@/stores/project';
import {
  clonePlainJson,
  formatExpectedForInput,
  fromPollConfigPayload,
  parseExpectedValue,
  sanitizeExtractRules,
  toPollConfigPayload,
  validateCaseFormConflicts,
  type CaseAdvancedModel,
} from '@/utils/caseFormHelpers';
import {
  buildAssertionRuleFromNode,
  buildExtractRuleFromNode,
  buildHeaderAssertionRule,
  buildHeaderExtractRule,
} from '@/utils/responsePicker';
import {
  collectAvailableVariables,
  insertIntoNaiveInput,
  type NaiveInputLike,
} from '@/utils/templateCatalog';

interface Props {
  show: boolean;
  projectId: number;
  editingCase: TestCaseRead | null;
  endpoints?: EndpointRead[];
  dataFiles?: DataFileSummary[];
  initialDraft?: Partial<TestCaseCreate> | null;
  autoRunDebug?: boolean;
}

const props = withDefaults(defineProps<Props>(), {
  endpoints: () => [],
  dataFiles: () => [],
  initialDraft: null,
  autoRunDebug: false,
});

const emit = defineEmits<{
  'update:show': [value: boolean];
  saved: [];
}>();

const message = useMessage();
const dialog = useDialog();
const projectStore = useProjectStore();

const saving = ref(false);
const viewMode = ref<'form' | 'yaml'>('form');
const activeTab = ref('elements');
const yamlNarrowTab = ref<'yaml-code' | 'yaml-result'>('yaml-code');
const yamlSource = ref('');
const yamlBaseline = ref('');
const jsonBodyEditorRef = ref<InstanceType<typeof CodeEditor> | null>(null);
const pathInputRef = ref<NaiveInputLike | null>(null);
const rawBodyInputRef = ref<NaiveInputLike | null>(null);
const assertionExpectedRefs = new Map<number, NaiveInputLike>();
let nextAssertionUid = 1;

function setAssertionExpectedRef(uid: number, el: unknown): void {
  if (el && typeof el === 'object') {
    assertionExpectedRefs.set(uid, el as NaiveInputLike);
  } else {
    assertionExpectedRefs.delete(uid);
  }
}

// 调试工作台状态
const debugSplitOpen = ref(false);
const debugging = ref(false);
const debugResult = ref<CaseDebugResponse | null>(null);
const debugEnvId = ref<number | null>(null);
const prereqCaseIds = ref<number[]>([]);
const debugPersistCookies = ref(false);
const debugOverrideVars = ref<Record<string, unknown>>({});
const debugRowIndex = ref<number>(0);

// 懒加载本地兜底资源与前置用例候选
const localEndpoints = ref<EndpointRead[]>([]);
const localDataFiles = ref<DataFileSummary[]>([]);
const prereqCases = ref<TestCaseRead[]>([]);
const prereqTotal = ref(0);
const prereqLoading = ref(false);

// 脏检查与响应式宽度
const windowWidth = ref(typeof window !== 'undefined' ? window.innerWidth : 1280);
const initialFormSnapshot = ref('');
const skipDirtyConfirmOnce = ref(false);

function onWindowResize(): void {
  windowWidth.value = window.innerWidth;
}

const isWideWorkbench = computed(() => windowWidth.value >= 1100);
watch(isWideWorkbench, (wide) => {
  if (wide && activeTab.value === 'debug-result') {
    activeTab.value = 'request';
  }
});
const drawerWidth = computed(() =>
  debugSplitOpen.value && isWideWorkbench.value ? 'min(1380px, 96vw)' : '860px',
);

const effectiveEndpoints = computed(() =>
  props.endpoints.length > 0 ? props.endpoints : localEndpoints.value,
);
const effectiveDataFiles = computed(() =>
  props.dataFiles.length > 0 ? props.dataFiles : localDataFiles.value,
);

const caseTypeOptions: SelectOption[] = [
  { label: '正向', value: 'positive' },
  { label: '边界', value: 'boundary' },
  { label: '异常', value: 'negative' },
  { label: '安全', value: 'security' },
  { label: '性能', value: 'performance' },
  { label: '幂等', value: 'idempotency' },
];

const priorityOptions: SelectOption[] = ['P0', 'P1', 'P2', 'P3'].map((p) => ({
  label: p,
  value: p,
}));

const methodOptions: SelectOption[] = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'].map(
  (m) => ({ label: m, value: m }),
);

const assertionTypeOptions: SelectOption[] = [
  { label: '状态码校验 (status_code)', value: 'status_code' },
  { label: 'JSONPath 等于 (jsonpath_eq)', value: 'jsonpath_eq' },
  { label: 'JSONPath 不等于 (jsonpath_ne)', value: 'jsonpath_ne' },
  { label: 'JSONPath 包含 (jsonpath_contains)', value: 'jsonpath_contains' },
  { label: 'JSONPath 存在性 (jsonpath_exists)', value: 'jsonpath_exists' },
  { label: '列表全部等于 (jsonpath_all_eq)', value: 'jsonpath_all_eq' },
  { label: '列表任一等于 (jsonpath_any_eq)', value: 'jsonpath_any_eq' },
  { label: '集合长度等于 (jsonpath_len_eq)', value: 'jsonpath_len_eq' },
  { label: '集合长度 >= (jsonpath_len_gte)', value: 'jsonpath_len_gte' },
  { label: '集合长度 <= (jsonpath_len_lte)', value: 'jsonpath_len_lte' },
  { label: 'JSONPath 正则 (jsonpath_regex)', value: 'jsonpath_regex' },
  { label: 'JSON 类型校验 (jsonpath_type)', value: 'jsonpath_type' },
  { label: '响应耗时上限 (response_time_lt)', value: 'response_time_lt' },
  { label: 'JSON Schema 契约 (json_schema)', value: 'json_schema' },
  { label: '响应头等于 (header_eq)', value: 'header_eq' },
  { label: '响应头存在性 (header_exists)', value: 'header_exists' },
  { label: '响应头包含 (header_contains)', value: 'header_contains' },
  { label: '响应体包含关键字 (body_contains)', value: 'body_contains' },
  { label: '响应体不含敏感词 (body_not_contains)', value: 'body_not_contains' },
  { label: '文件 SHA-256 (binary_sha256_eq)', value: 'binary_sha256_eq' },
  { label: '文件大小下限 (binary_size_gte)', value: 'binary_size_gte' },
  { label: '数值大于 (jsonpath_gt)', value: 'jsonpath_gt' },
  { label: '数值大于等于 (jsonpath_gte)', value: 'jsonpath_gte' },
  { label: '数值小于 (jsonpath_lt)', value: 'jsonpath_lt' },
  { label: '数值小于等于 (jsonpath_lte)', value: 'jsonpath_lte' },
  { label: '并发 P95 耗时上限 (p95_latency_lt)', value: 'p95_latency_lt' },
  { label: '并发 P99 耗时上限 (p99_latency_lt)', value: 'p99_latency_lt' },
  { label: '并发错误率上限 (error_rate_lt)', value: 'error_rate_lt' },
  { label: '吞吐量 RPS 下限 (rps_gt)', value: 'rps_gt' },
  { label: '并发成功数上限 (success_count_lte)', value: 'success_count_lte' },
  { label: '重放状态码序列 (repeat_statuses_eq)', value: 'repeat_statuses_eq' },
  { label: '重放结果一致性 (repeat_consistent_jsonpath)', value: 'repeat_consistent_jsonpath' },
];

const extractSourceOptions: SelectOption[] = [
  { label: 'JSONPath', value: 'json' },
  { label: 'Header', value: 'header' },
  { label: 'Cookie', value: 'cookie' },
  { label: 'Regex', value: 'regex' },
  { label: 'Text', value: 'text' },
  { label: 'Binary 元数据', value: 'binary' },
];

const binaryExtractOptions: SelectOption[] = [
  { label: 'SHA-256 (sha256)', value: 'sha256' },
  { label: '字节大小 (byte_length)', value: 'byte_length' },
  { label: '下载文件名 (filename)', value: 'filename' },
];

const extractMatchModeOptions: SelectOption[] = [
  { label: 'first (首个)', value: 'first' },
  { label: 'all (全部列表)', value: 'all' },
  { label: 'count (计数)', value: 'count' },
  { label: 'last (末个)', value: 'last' },
];

const phaseOptions: SelectOption[] = [
  { label: '主测试 (main)', value: 'main' },
  { label: '前置准备 (setup)', value: 'setup' },
  { label: '后置清理 (teardown)', value: 'teardown' },
];

const endpointOptions = computed<SelectOption[]>(() =>
  effectiveEndpoints.value.map((ep) => ({
    label: `${ep.method} ${ep.path}`,
    value: ep.id,
  })),
);

const dataFileOptions = computed<SelectOption[]>(() =>
  effectiveDataFiles.value.map((item) => ({
    label: `${item.data_file} (${item.row_count} 行)`,
    value: item.data_file,
  })),
);

const envSelectOptions = computed<SelectOption[]>(() =>
  projectStore.projectEnvironments.map((env) => ({
    label: `${env.name} (${env.base_url})`,
    value: env.id,
  })),
);

const prereqOptions = computed<SelectOption[]>(() => {
  const selfId = props.editingCase?.id;
  return prereqCases.value
    .filter((tc) => tc.id !== selfId)
    .map((tc) => {
      const vars = (tc.extract || []).map((r) => r.var_name).filter(Boolean);
      const varSuffix = vars.length > 0 ? ` → 提取: ${vars.join(', ')}` : '';
      return {
        label: `[${tc.case_code || `#${tc.id}`}] ${tc.name}${varSuffix}`,
        value: tc.id,
      };
    });
});

interface AssertionDraft {
  uid: number;
  type: AssertionType;
  target: string;
  expectedRaw: string;
}

function makeAssertionDraft(
  type: AssertionType,
  target: string,
  expectedRaw: string,
): AssertionDraft {
  return { uid: nextAssertionUid++, type, target, expectedRaw };
}

const form = reactive({
  endpoint_id: null as number | null,
  case_code: '',
  module: '',
  name: '',
  case_type: 'positive' as CaseType,
  priority: 'P0' as CasePriority,
  phase: 'main' as CasePhase,
  preconditions: [] as string[],
  steps: [] as string[],
  expected_result: '',
  testDataJson: '{}',
  method: 'GET' as HttpMethod,
  path: '/',
  headers: {} as Record<string, unknown>,
  query: {} as Record<string, unknown>,
  bodyMode: 'none' as 'none' | 'json' | 'form' | 'multipart' | 'raw',
  jsonBodyRaw: '',
  formBody: {} as Record<string, unknown>,
  multipartBody: {} as Record<string, unknown>,
  rawBodyRaw: '',
  timeoutMs: null as number | null,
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
  } as CaseAdvancedModel,
  extract: [] as ExtractRule[],
  assertions: [] as AssertionDraft[],
  data_file: null as string | null,
  parameters: [] as Array<Record<string, unknown>>,
  is_ai_generated: false,
});

const selectedDebugEnv = computed(
  () =>
    projectStore.projectEnvironments.find((e) => e.id === debugEnvId.value) ??
    projectStore.activeEnvironment,
);

const selectedPrereqCaseObjs = computed(() =>
  prereqCases.value.filter((tc) => prereqCaseIds.value.includes(tc.id)),
);

const availableVariables = computed(() =>
  collectAvailableVariables(selectedDebugEnv.value, selectedPrereqCaseObjs.value, form.extract),
);

const hasDdtData = computed(() => form.parameters.length > 0 || Boolean(form.data_file));

const dataFileRowCount = computed(() => {
  if (!form.data_file) return 0;
  const matched = effectiveDataFiles.value.find((f) => f.data_file === form.data_file);
  return matched?.row_count ?? 0;
});

const totalDdtRows = computed(() => dataFileRowCount.value + form.parameters.length);

watch(totalDdtRows, (total) => {
  if (total <= 0) {
    debugRowIndex.value = 0;
  } else if (debugRowIndex.value >= total) {
    debugRowIndex.value = total - 1;
  }
});

const ddtRowPreviewLabel = computed(() => {
  if (!hasDdtData.value) return '';
  const idx = debugRowIndex.value || 0;
  if (idx < dataFileRowCount.value) {
    return `来自数据文件第 ${idx + 1} 行`;
  }
  const inlineIdx = idx - dataFileRowCount.value;
  const row = form.parameters[inlineIdx];
  if (!row) return '';
  return `内联第 ${inlineIdx + 1} 行: ${JSON.stringify(row)}`;
});

const activeStrategyCount = computed(() => {
  let count = 0;
  if (Object.keys(form.advanced.cookies || {}).length > 0) count += 1;
  if (form.advanced.delayBeforeMs !== null && form.advanced.delayBeforeMs > 0) count += 1;
  if ((form.advanced.repeat || 1) > 1) count += 1;
  if (form.advanced.skipIf) count += 1;
  if (form.advanced.forEach) count += 1;
  if (form.advanced.retry) count += 1;
  if (form.advanced.pollUntil) count += 1;
  if (form.advanced.loadProfile) count += 1;
  if (form.advanced.dependsOn.length > 0) count += 1;
  return count;
});

const formConflicts = computed(() =>
  validateCaseFormConflicts({
    hasLoadProfile: Boolean(form.advanced.loadProfile),
    hasRetry: Boolean(form.advanced.retry),
    hasPollUntil: Boolean(form.advanced.pollUntil),
    repeat: form.advanced.repeat || 1,
    hasForEach: Boolean(form.advanced.forEach),
    hasParameters: form.parameters.length > 0,
    hasDataFile: Boolean(form.data_file),
  }),
);

function captureFormSnapshot(): string {
  return JSON.stringify({
    ...form,
    assertions: form.assertions.map(({ type, target, expectedRaw }) => ({
      type,
      target,
      expectedRaw,
    })),
  });
}

function isFormDirty(): boolean {
  const formChanged = captureFormSnapshot() !== initialFormSnapshot.value;
  if (viewMode.value === 'yaml') {
    return yamlSource.value !== yamlBaseline.value || formChanged;
  }
  return formChanged;
}

function applySourceDataToForm(src: Partial<TestCaseCreate | TestCaseRead> | null): void {
  if (src) {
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
    form.method = ((req?.method as HttpMethod) || 'GET');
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
    assertionExpectedRefs.clear();
    form.assertions = (src.assertions ?? []).map((rule) =>
      makeAssertionDraft(
        rule.type,
        rule.target,
        formatExpectedForInput(rule.expected, rule.type),
      ),
    );
    form.data_file = src.data_file ?? null;
    form.parameters = (src.parameters ?? []).map((row) => ({ ...row }));
    form.is_ai_generated = Boolean(src.is_ai_generated);
  } else {
    form.endpoint_id = null;
    form.case_code = '';
    form.module = '';
    form.name = '';
    form.case_type = 'positive';
    form.priority = 'P0';
    form.phase = 'main';
    form.preconditions = [];
    form.steps = [];
    form.expected_result = '';
    form.testDataJson = '{}';
    form.method = 'GET';
    form.path = '/health';
    form.headers = {};
    form.query = {};
    form.bodyMode = 'none';
    form.jsonBodyRaw = '';
    form.formBody = {};
    form.multipartBody = {};
    form.rawBodyRaw = '';
    form.timeoutMs = null;
    form.advanced = {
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
    };
    form.extract = [];
    assertionExpectedRefs.clear();
    form.assertions = [makeAssertionDraft('status_code', '', '200')];
    form.data_file = null;
    form.parameters = [];
    form.is_ai_generated = false;
  }
}

function buildRequestAndRulesFromForm() {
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
      ...(form.advanced.delayBeforeMs !== null ? { delay_before_ms: form.advanced.delayBeforeMs } : {}),
      ...(form.advanced.retry ? { retry: clonePlainJson(form.advanced.retry) } : {}),
      ...(pollUntil ? { poll_until: pollUntil } : {}),
    },
    extract: cleanExtract,
    assertions: cleanAssertions,
  };
}

function buildPayloadFromForm(opts?: { requireName?: boolean }): TestCaseCreate {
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
  const { request, extract, assertions } = buildRequestAndRulesFromForm();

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
    request,
    extract,
    assertions,
    is_ai_generated: form.is_ai_generated,
  };
}

function parseYamlObject(rawYaml: string, opts: { requireName: boolean }): Record<string, unknown> {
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

function extractRequestSpecFromYamlObj(req: Record<string, unknown>) {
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
    ...(typeof req.poll_until === 'object' && req.poll_until !== null && !Array.isArray(req.poll_until)
      ? { poll_until: clonePlainJson(req.poll_until as PollConfig) }
      : {}),
  };
}

function parseYamlToPayload(rawYaml: string, opts?: { requireName?: boolean }): TestCaseCreate {
  const requireName = opts?.requireName ?? true;
  const obj = parseYamlObject(rawYaml, { requireName });
  const req = obj.request as Record<string, unknown>;
  return {
    endpoint_id:
      'endpoint_id' in obj
        ? typeof obj.endpoint_id === 'number'
          ? obj.endpoint_id
          : null
        : form.endpoint_id,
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
    request: extractRequestSpecFromYamlObj(req),
    extract: Array.isArray(obj.extract) ? (obj.extract as ExtractRule[]) : [],
    assertions: Array.isArray(obj.assertions) ? (obj.assertions as AssertionRule[]) : [],
    is_ai_generated:
      typeof obj.is_ai_generated === 'boolean' ? obj.is_ai_generated : form.is_ai_generated,
  };
}

function buildDebugDraft(): CaseDebugDraft {
  if (viewMode.value === 'yaml') {
    const obj = parseYamlObject(yamlSource.value, { requireName: false });
    const req = obj.request as Record<string, unknown>;
    return {
      name: typeof obj.name === 'string' && obj.name.trim() ? obj.name.trim() : '调试草稿',
      endpoint_id:
        'endpoint_id' in obj
          ? typeof obj.endpoint_id === 'number'
            ? obj.endpoint_id
            : null
          : form.endpoint_id,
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
    };
  }
  const { request, extract, assertions } = buildRequestAndRulesFromForm();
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
  };
}

function handleSwitchViewMode(nextMode: 'form' | 'yaml'): void {
  if (nextMode === viewMode.value) return;
  if (nextMode === 'yaml') {
    try {
      const payload = buildPayloadFromForm({ requireName: false });
      const dumped = jsYaml.dump(payload, { noRefs: true, lineWidth: -1, sortKeys: false });
      yamlSource.value = dumped;
      yamlBaseline.value = dumped;
      yamlNarrowTab.value = 'yaml-code';
      viewMode.value = 'yaml';
    } catch (error) {
      message.error(error instanceof Error ? error.message : '表单存在格式错误，无法切换 YAML');
    }
    return;
  }

  try {
    const payload = parseYamlToPayload(yamlSource.value, { requireName: false });
    const yamlChanged = yamlSource.value !== yamlBaseline.value;
    applySourceDataToForm(payload);
    if (!yamlChanged) {
      initialFormSnapshot.value = captureFormSnapshot();
    }
    viewMode.value = 'form';
  } catch (error) {
    message.error(error instanceof Error ? error.message : 'YAML 解析失败');
  }
}

async function loadWorkbenchSupport(): Promise<void> {
  if (!props.projectId || props.projectId <= 0) return;
  const tasks: Promise<void>[] = [];
  if (projectStore.projectEnvironments.length === 0) {
    tasks.push(projectStore.loadProjectEnvironments(props.projectId));
  }
  if (props.endpoints.length === 0 && localEndpoints.value.length === 0) {
    tasks.push(
      listEndpointsPaged(props.projectId, { limit: 500, offset: 0 })
        .then((res) => {
          localEndpoints.value = res.items;
        })
        .catch(() => {}),
    );
  }
  if (props.dataFiles.length === 0 && localDataFiles.value.length === 0) {
    tasks.push(
      listDataFiles(props.projectId)
        .then((res) => {
          localDataFiles.value = res;
        })
        .catch(() => {}),
    );
  }
  tasks.push(fetchPrereqCases(''));
  await Promise.all(tasks);
}

async function fetchPrereqCases(keyword: string): Promise<void> {
  if (!props.projectId || props.projectId <= 0) return;
  prereqLoading.value = true;
  try {
    const res = await listCasesPaged(props.projectId, {
      keyword: keyword || undefined,
      limit: 500,
      offset: 0,
      hydrateYaml: false,
    });
    prereqCases.value = res.items;
    prereqTotal.value = res.total;
  } catch {
    // 非阻断
  } finally {
    prereqLoading.value = false;
  }
}

function handlePrereqSearch(query: string): void {
  if (prereqTotal.value > 500) {
    void fetchPrereqCases(query);
  }
}

async function handleRunDebug(): Promise<void> {
  const envId = debugEnvId.value ?? projectStore.activeEnvId;
  if (!envId) {
    message.warning('请先在项目下创建或选择一个目标调试环境');
    return;
  }
  let draft: CaseDebugDraft;
  try {
    draft = buildDebugDraft();
  } catch (error) {
    message.error(error instanceof Error ? error.message : '请求参数校验失败');
    return;
  }

  debugSplitOpen.value = true;
  if (!isWideWorkbench.value) {
    if (viewMode.value === 'yaml') {
      yamlNarrowTab.value = 'yaml-result';
    } else {
      activeTab.value = 'debug-result';
    }
  }
  debugging.value = true;
  try {
    const { debugCase } = await import('@/api/cases');
    debugResult.value = await debugCase(props.projectId, {
      env_id: envId,
      case_id: props.editingCase?.id ?? null,
      draft_case: draft,
      override_vars: debugOverrideVars.value,
      prerequisite_case_ids: prereqCaseIds.value,
      persist_cookies: debugPersistCookies.value,
      dataset_row_index: hasDdtData.value ? (debugRowIndex.value || 0) : 0,
    });
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    debugging.value = false;
  }
}

function syncYamlRuleAppend(updater: (obj: Record<string, unknown>) => void): boolean {
  try {
    const parsed = jsYaml.load(yamlSource.value) as unknown;
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      message.error('当前 YAML 语法不合法，请修正后再点选插入');
      return false;
    }
    const obj = parsed as Record<string, unknown>;
    updater(obj);
    yamlSource.value = jsYaml.dump(obj, { noRefs: true, lineWidth: -1, sortKeys: false });
    return true;
  } catch {
    message.error('当前 YAML 语法有误，请修正后再点选插入');
    return false;
  }
}

function appendExtractRuleWithFactory(
  buildRule: (existingNames: Set<string>) => ExtractRule,
): void {
  if (viewMode.value === 'yaml') {
    let addedRule: ExtractRule | null = null;
    let duplicateName: string | null = null;
    let syncedList: ExtractRule[] | null = null;
    const ok = syncYamlRuleAppend((obj) => {
      const list = Array.isArray(obj.extract) ? ([...obj.extract] as ExtractRule[]) : [];
      const existingNames = new Set(list.map((r) => r.var_name).filter(Boolean));
      const candidate = buildRule(existingNames);
      const existingRule = list.find(
        (r) =>
          (r.source ?? 'json') === (candidate.source ?? 'json') &&
          (r.expression ?? r.jsonpath ?? '') === (candidate.expression ?? candidate.jsonpath ?? ''),
      );
      if (existingRule) {
        duplicateName = existingRule.var_name;
        return;
      }
      list.push(candidate);
      obj.extract = list;
      addedRule = candidate;
      syncedList = list;
    });
    if (!ok) return;
    if (duplicateName) {
      message.info(`提取规则「${duplicateName}」已存在`);
      return;
    }
    if (addedRule && syncedList) {
      form.extract = (syncedList as ExtractRule[]).map((r) => ({ ...r }));
      message.success(`已添加变量提取 {{${(addedRule as ExtractRule).var_name}}}`);
    }
    return;
  }

  const existingNames = new Set(form.extract.map((r) => r.var_name).filter(Boolean));
  const rule = buildRule(existingNames);
  const existingRule = form.extract.find(
    (r) =>
      (r.source ?? 'json') === (rule.source ?? 'json') &&
      (r.expression ?? r.jsonpath ?? '') === (rule.expression ?? rule.jsonpath ?? ''),
  );
  if (existingRule) {
    message.info(`提取规则「${existingRule.var_name}」已存在`);
    return;
  }
  form.extract.push(rule);
  message.success(`已添加变量提取 {{${rule.var_name}}}`);
}

function upsertAssertionToCase(ruleDraft: {
  type: AssertionType;
  target: string;
  expectedRaw: string;
}): void {
  if (viewMode.value === 'yaml') {
    const parsedExpected = parseExpectedValue(ruleDraft.expectedRaw, ruleDraft.type);
    let updatedExisting = false;
    let syncedAssertions: AssertionRule[] | null = null;
    const ok = syncYamlRuleAppend((obj) => {
      const list = Array.isArray(obj.assertions) ? ([...obj.assertions] as AssertionRule[]) : [];
      const yIdx = list.findIndex(
        (a) => a.type === ruleDraft.type && (a.target ?? '').trim() === ruleDraft.target.trim(),
      );
      const nextRule: AssertionRule = {
        type: ruleDraft.type,
        target: ruleDraft.target,
        expected: parsedExpected,
      };
      if (yIdx >= 0) {
        list[yIdx] = nextRule;
        updatedExisting = true;
      } else {
        list.push(nextRule);
      }
      obj.assertions = list;
      syncedAssertions = list;
    });
    if (!ok) return;
    if (syncedAssertions) {
      assertionExpectedRefs.clear();
      form.assertions = (syncedAssertions as AssertionRule[]).map((rule) =>
        makeAssertionDraft(
          rule.type,
          rule.target,
          formatExpectedForInput(rule.expected, rule.type),
        ),
      );
    }
    message.success(
      updatedExisting
        ? `已更新断言 ${ruleDraft.target || ruleDraft.type} 期望值`
        : `已添加断言 ${ruleDraft.type}`,
    );
    return;
  }

  const idx = form.assertions.findIndex(
    (a) => a.type === ruleDraft.type && a.target.trim() === ruleDraft.target.trim(),
  );
  if (idx >= 0) {
    form.assertions[idx].expectedRaw = ruleDraft.expectedRaw;
  } else {
    form.assertions.push(
      makeAssertionDraft(ruleDraft.type, ruleDraft.target, ruleDraft.expectedRaw),
    );
  }
  message.success(
    idx >= 0
      ? `已更新断言 ${ruleDraft.target || ruleDraft.type} 期望值`
      : `已添加断言 ${ruleDraft.type}`,
  );
}

function handlePickJsonExtract(payload: { path: string; value: unknown }): void {
  appendExtractRuleWithFactory((existing) => buildExtractRuleFromNode(payload.path, existing));
}

function handlePickJsonAssertion(payload: { path: string; value: unknown }): void {
  upsertAssertionToCase(buildAssertionRuleFromNode(payload.path, payload.value));
}

function handlePickHeaderExtract(headerName: string): void {
  appendExtractRuleWithFactory((existing) => buildHeaderExtractRule(headerName, existing));
}

function handlePickHeaderAssertion(payload: { name: string; value: string }): void {
  upsertAssertionToCase(buildHeaderAssertionRule(payload.name, payload.value));
}

function handlePickBinarySha256(sha256: string): void {
  upsertAssertionToCase({ type: 'binary_sha256_eq', target: '', expectedRaw: sha256 });
}

function handlePickBinarySize(byteLength: number): void {
  upsertAssertionToCase({
    type: 'binary_size_gte',
    target: '',
    expectedRaw: String(byteLength),
  });
}

function addExtractRule(): void {
  form.extract.push({
    var_name: '',
    source: 'json' as ExtractSource,
    expression: '$.',
    jsonpath: '$.',
    match_mode: 'first' as ExtractMatchMode,
  });
}

function addAssertionRule(): void {
  form.assertions.push(makeAssertionDraft('status_code', '', '200'));
}

function removeAssertionRule(idx: number): void {
  const removed = form.assertions[idx];
  if (removed) {
    assertionExpectedRefs.delete(removed.uid);
  }
  form.assertions.splice(idx, 1);
}

async function handleSubmit(): Promise<void> {
  let payload: TestCaseCreate;
  try {
    payload = viewMode.value === 'yaml' ? parseYamlToPayload(yamlSource.value) : buildPayloadFromForm();
  } catch (error) {
    message.error(error instanceof Error ? error.message : '输入校验失败');
    return;
  }

  const conflicts = validateCaseFormConflicts({
    hasLoadProfile: Boolean(payload.load_profile),
    hasRetry: Boolean(payload.request.retry),
    hasPollUntil: Boolean(payload.request.poll_until),
    repeat: payload.request.repeat || 1,
    hasForEach: Boolean(payload.for_each),
    hasParameters: (payload.parameters?.length ?? 0) > 0,
    hasDataFile: Boolean(payload.data_file),
  });
  if (conflicts.length > 0) {
    message.error(conflicts[0]);
    if (viewMode.value === 'form') {
      activeTab.value = 'advanced';
    }
    return;
  }

  saving.value = true;
  try {
    if (props.editingCase) {
      await updateCase(props.editingCase.id, {
        ...payload,
        case_code: payload.case_code || undefined,
        module: payload.module || undefined,
        expected_result: payload.expected_result || undefined,
      });
      message.success('用例已更新并同步至 YAML');
    } else {
      await createCase(props.projectId, payload);
      message.success('用例已创建并持久化 YAML');
    }
    skipDirtyConfirmOnce.value = true;
    emit('update:show', false);
    emit('saved');
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    saving.value = false;
  }
}

function handleDrawerUpdateShow(nextShow: boolean): void {
  if (nextShow) {
    emit('update:show', true);
    return;
  }
  if (skipDirtyConfirmOnce.value) {
    skipDirtyConfirmOnce.value = false;
    emit('update:show', false);
    return;
  }
  if (isFormDirty()) {
    dialog.warning({
      title: '放弃未保存更改？',
      content: '当前用例表单存在未保存的编辑或新增断言，确定直接关闭抽屉吗？',
      positiveText: '放弃并关闭',
      negativeText: '继续编辑',
      onPositiveClick: () => {
        emit('update:show', false);
      },
    });
    return;
  }
  emit('update:show', false);
}

function handleKeydown(evt: KeyboardEvent): void {
  if (!props.show) return;
  if ((evt.ctrlKey || evt.metaKey) && evt.key === 'Enter') {
    evt.preventDefault();
    void handleRunDebug();
  } else if ((evt.ctrlKey || evt.metaKey) && evt.key.toLowerCase() === 's') {
    evt.preventDefault();
    void handleSubmit();
  }
}

watch(
  () => props.projectId,
  () => {
    localEndpoints.value = [];
    localDataFiles.value = [];
    prereqCases.value = [];
    prereqTotal.value = 0;
    prereqCaseIds.value = [];
    debugEnvId.value = null;
    debugResult.value = null;
  },
);

watch(
  () => [props.show, props.editingCase, props.initialDraft] as const,
  async ([visible, tc, draft]) => {
    if (!visible) return;
    viewMode.value = 'form';
    yamlNarrowTab.value = 'yaml-code';
    yamlSource.value = '';
    yamlBaseline.value = '';
    activeTab.value = draft ? 'request' : 'elements';
    debugResult.value = null;
    prereqCaseIds.value = [];
    debugPersistCookies.value = false;
    debugOverrideVars.value = {};
    debugRowIndex.value = 0;
    debugSplitOpen.value = Boolean(props.autoRunDebug || draft);
    applySourceDataToForm(tc ?? draft ?? null);
    initialFormSnapshot.value = captureFormSnapshot();

    await loadWorkbenchSupport();
    debugEnvId.value = projectStore.activeEnvId ?? projectStore.projectEnvironments[0]?.id ?? null;

    if (props.autoRunDebug) {
      void handleRunDebug();
    }
  },
);

onMounted(() => {
  window.addEventListener('resize', onWindowResize);
  window.addEventListener('keydown', handleKeydown);
});

onBeforeUnmount(() => {
  window.removeEventListener('resize', onWindowResize);
  window.removeEventListener('keydown', handleKeydown);
});
</script>

<template>
  <NDrawer
    :show="show"
    :width="drawerWidth"
    style="max-width: 96vw"
    @update:show="handleDrawerUpdateShow"
  >
    <NDrawerContent>
      <template #header>
        <div class="drawer-header-bar">
          <NSpace align="center" :size="8">
            <span>
              {{
                editingCase
                  ? `编辑用例 · ${editingCase.case_code}`
                  : initialDraft
                    ? '接口快速调试 & 保存用例'
                    : '新建标准化用例'
              }}
            </span>
            <NTag size="tiny" :bordered="false" type="info">Ctrl+Enter 试跑 / Ctrl+S 保存</NTag>
          </NSpace>

          <NSpace align="center" :size="8">
            <NButton
              v-if="isWideWorkbench"
              size="small"
              quaternary
              @click="debugSplitOpen = !debugSplitOpen"
            >
              <template #icon>
                <PanelRightClose v-if="debugSplitOpen" :size="14" />
                <PanelRightOpen v-else :size="14" />
              </template>
              {{ debugSplitOpen ? '收起调试台' : '展开调试台' }}
            </NButton>
            <NRadioGroup :value="viewMode" size="small" @update:value="handleSwitchViewMode">
              <NRadioButton value="form">结构化表单</NRadioButton>
              <NRadioButton value="yaml">YAML 源码</NRadioButton>
            </NRadioGroup>
          </NSpace>
        </div>
      </template>

      <div class="debug-toolbar-card">
        <div class="debug-toolbar-main">
          <NSelect
            v-model:value="debugEnvId"
            :options="envSelectOptions"
            size="small"
            filterable
            placeholder="选择试跑环境"
            style="width: 240px"
          />
          <NButton
            size="small"
            type="success"
            :loading="debugging"
            @click="handleRunDebug"
          >
            <template #icon><Play :size="13" /></template>
            立即试跑
          </NButton>
        </div>

        <NCollapse style="margin-top: 8px">
          <NCollapseItem title="调试上下文（前置依赖 / Cookie 会话 / 临时变量 / DDT 行号）" name="ctx">
            <NSpace vertical :size="8">
              <div class="grid-ctx" :class="{ 'is-compact': !hasDdtData }">
                <NFormItem label="按顺序先执行的前置用例 (0~5 条)" label-placement="top" size="small">
                  <NSelect
                    v-model:value="prereqCaseIds"
                    multiple
                    filterable
                    :remote="prereqTotal > 500"
                    :loading="prereqLoading"
                    :max-tag-count="3"
                    :options="prereqOptions"
                    placeholder="如：先登录获取 token"
                    @search="handlePrereqSearch"
                    @update:value="(vals: number[]) => (prereqCaseIds = vals.slice(0, 5))"
                  />
                </NFormItem>
                <NFormItem label="保持 Cookie 会话" label-placement="top" size="small">
                  <NSwitch v-model:value="debugPersistCookies" />
                </NFormItem>
                <NFormItem
                  v-if="hasDdtData"
                  label="DDT 行索引 (0 开始)"
                  label-placement="top"
                  size="small"
                >
                  <NInputNumber
                    v-model:value="debugRowIndex"
                    :min="0"
                    :max="totalDdtRows > 0 ? totalDdtRows - 1 : undefined"
                    style="width: 100%"
                  />
                </NFormItem>
              </div>
              <div v-if="hasDdtData && ddtRowPreviewLabel" class="ddt-row-hint mono-text">
                当前试跑数据：{{ ddtRowPreviewLabel }}（共 {{ totalDdtRows || '待载入' }} 行）
              </div>
              <NFormItem label="临时变量覆盖 (override_vars)" label-placement="top" size="small">
                <KeyValueEditor
                  v-model="debugOverrideVars"
                  :available-variables="availableVariables"
                  highlight-sensitive
                  sensitive-tooltip="该覆盖变量名包含敏感关键词，试跑日志与快照中将自动脱敏保护。"
                  key-placeholder="变量名，如 order_id"
                  value-placeholder="覆盖值"
                />
              </NFormItem>
            </NSpace>
          </NCollapseItem>
        </NCollapse>
      </div>

      <div class="workbench-split" :class="{ 'is-split': debugSplitOpen && isWideWorkbench }">
        <div class="workbench-left">
          <div v-if="viewMode === 'yaml'">
            <NTabs v-if="!isWideWorkbench" v-model:value="yamlNarrowTab" type="line">
              <NTabPane name="yaml-code" tab="YAML 源码">
                <CodeEditor v-model="yamlSource" language="yaml" min-height="480px" max-height="640px" />
              </NTabPane>
              <NTabPane
                name="yaml-result"
                :tab="`试跑响应${debugResult ? ` (${debugResult.status})` : ''}`"
              >
                <ResponseInspector
                  :result="debugResult"
                  :loading="debugging"
                  @pick-extract="handlePickJsonExtract"
                  @pick-assertion="handlePickJsonAssertion"
                  @pick-header-extract="handlePickHeaderExtract"
                  @pick-header-assertion="handlePickHeaderAssertion"
                  @pick-binary-sha256="handlePickBinarySha256"
                  @pick-binary-size="handlePickBinarySize"
                />
              </NTabPane>
            </NTabs>
            <CodeEditor v-else v-model="yamlSource" language="yaml" min-height="480px" max-height="640px" />
          </div>

          <NTabs v-else v-model:value="activeTab" type="line">
            <NTabPane name="elements" tab="八大要素">
              <NForm label-placement="top" size="small">
                <NFormItem label="用例标题 (name，仅保存时必填)" required>
                  <NInput v-model:value="form.name" placeholder="例如：创建订单-正常下单" />
                </NFormItem>
                <div class="grid-3">
                  <NFormItem label="用例编号 (case_code)">
                    <NInput v-model:value="form.case_code" placeholder="留空自动生成" class="mono-text" />
                  </NFormItem>
                  <NFormItem label="所属模块 (module)">
                    <NInput v-model:value="form.module" placeholder="支持 / 分级，如 orders/checkout" />
                  </NFormItem>
                  <NFormItem label="关联接口 (endpoint_id)">
                    <NSelect
                      v-model:value="form.endpoint_id"
                      :options="endpointOptions"
                      clearable
                      filterable
                      placeholder="可选关联"
                    />
                  </NFormItem>
                </div>
                <div class="grid-3">
                  <NFormItem label="用例类型 (case_type)">
                    <NSelect v-model:value="form.case_type" :options="caseTypeOptions" />
                  </NFormItem>
                  <NFormItem label="优先级 (priority)">
                    <NSelect v-model:value="form.priority" :options="priorityOptions" />
                  </NFormItem>
                  <NFormItem label="执行阶段 (phase)">
                    <NSelect v-model:value="form.phase" :options="phaseOptions" />
                  </NFormItem>
                </div>
                <NFormItem label="AI 生成标记">
                  <NSwitch v-model:value="form.is_ai_generated" />
                </NFormItem>
                <NFormItem label="前置条件 (preconditions)">
                  <NDynamicTags v-model:value="form.preconditions" />
                </NFormItem>
                <NFormItem label="测试步骤 (steps)">
                  <NDynamicTags v-model:value="form.steps" />
                </NFormItem>
                <NFormItem label="预期结果 (expected_result)">
                  <NInput
                    v-model:value="form.expected_result"
                    type="textarea"
                    :rows="2"
                    placeholder="留空则依据断言规则自动推导"
                  />
                </NFormItem>
                <NFormItem label="测试数据摘要 JSON (test_data)">
                  <CodeEditor v-model="form.testDataJson" language="json" min-height="110px" max-height="220px" />
                </NFormItem>
              </NForm>
            </NTabPane>

            <NTabPane
              name="request"
              :tab="`请求与变量提取${form.extract.length > 0 ? ` (${form.extract.length})` : ''}`"
            >
              <NForm label-placement="top" size="small">
                <div class="grid-req-3">
                  <NFormItem label="请求方法" required>
                    <NSelect v-model:value="form.method" :options="methodOptions" />
                  </NFormItem>
                  <NFormItem label="请求路径（支持 {{var}} 与 @service_alias/path）" required>
                    <NSpace :size="4" :wrap="false" style="width: 100%">
                      <NInput
                        ref="pathInputRef"
                        v-model:value="form.path"
                        class="mono-text"
                        placeholder="/api/orders"
                        style="flex: 1; min-width: 0"
                      />
                      <TemplateInsertPopover
                        :variables="availableVariables"
                        button-label="{x}"
                        @insert="
                          (s) =>
                            insertIntoNaiveInput(pathInputRef, form.path, s, (val) => {
                              form.path = val;
                            })
                        "
                      />
                    </NSpace>
                  </NFormItem>
                  <NFormItem label="单用例超时 (timeout_ms)">
                    <NInputNumber
                      v-model:value="form.timeoutMs"
                      :min="100"
                      :max="300000"
                      :step="500"
                      clearable
                      placeholder="默认 30000"
                      style="width: 100%"
                    />
                  </NFormItem>
                </div>
                <NFormItem label="Headers">
                  <KeyValueEditor
                    v-model="form.headers"
                    raw-string
                    highlight-sensitive
                    :available-variables="availableVariables"
                    sensitive-tooltip="该请求头包含敏感关键词，运行快照、日志与导出预览中将自动脱敏保护。"
                  />
                </NFormItem>
                <NFormItem label="Query Params">
                  <KeyValueEditor
                    v-model="form.query"
                    :available-variables="availableVariables"
                    highlight-sensitive
                    sensitive-tooltip="该查询参数包含敏感关键词，运行快照、日志与导出预览中将自动脱敏保护。"
                  />
                </NFormItem>
                <NFormItem label="请求体类型">
                  <NRadioGroup v-model:value="form.bodyMode" size="small">
                    <NRadioButton value="none">无 Body</NRadioButton>
                    <NRadioButton value="json">JSON Body</NRadioButton>
                    <NRadioButton value="form">Form 表单</NRadioButton>
                    <NRadioButton value="multipart">Multipart 上传</NRadioButton>
                    <NRadioButton value="raw">Raw 原始报文</NRadioButton>
                  </NRadioGroup>
                </NFormItem>
                <NFormItem v-if="form.bodyMode === 'json'" label="JSON Body">
                  <CodeEditor
                    ref="jsonBodyEditorRef"
                    v-model="form.jsonBodyRaw"
                    language="json"
                    min-height="120px"
                    max-height="260px"
                  >
                    <template #toolbar-extra>
                      <TemplateInsertPopover
                        :variables="availableVariables"
                        @insert="(s) => jsonBodyEditorRef?.insertText(s)"
                      />
                    </template>
                  </CodeEditor>
                </NFormItem>
                <NFormItem v-else-if="form.bodyMode === 'form'" label="Form Body (application/x-www-form-urlencoded)">
                  <KeyValueEditor
                    v-model="form.formBody"
                    raw-string
                    highlight-sensitive
                    :available-variables="availableVariables"
                    sensitive-tooltip="该表单字段包含敏感关键词，运行快照、日志与导出预览中将自动脱敏保护。"
                  />
                </NFormItem>
                <NFormItem v-else-if="form.bodyMode === 'multipart'" label="Multipart 表单 / 文件上传">
                  <MultipartBodyEditor v-model="form.multipartBody" />
                </NFormItem>
                <NFormItem v-else-if="form.bodyMode === 'raw'" label="Raw Body（支持畸形 JSON 或 text/plain）">
                  <NSpace vertical style="width: 100%" :size="4">
                    <NSpace justify="end">
                      <TemplateInsertPopover
                        :variables="availableVariables"
                        @insert="
                          (s) =>
                            insertIntoNaiveInput(rawBodyInputRef, form.rawBodyRaw, s, (val) => {
                              form.rawBodyRaw = val;
                            })
                        "
                      />
                    </NSpace>
                    <NInput
                      ref="rawBodyInputRef"
                      v-model:value="form.rawBodyRaw"
                      type="textarea"
                      :rows="4"
                      class="mono-text"
                      placeholder="{malformed_json"
                    />
                  </NSpace>
                </NFormItem>

                <NFormItem label="多来源变量提取 (extract)">
                  <NSpace vertical style="width: 100%" :size="8">
                    <div v-for="(rule, idx) in form.extract" :key="idx" class="extract-card">
                      <div class="extract-row">
                        <NSelect
                          :value="rule.source ?? 'json'"
                          :options="extractSourceOptions"
                          @update:value="
                            (val) => {
                              rule.source = val as ExtractSource;
                              if (val === 'binary' && !rule.expression) {
                                rule.expression = 'sha256';
                              }
                            }
                          "
                        />
                        <NInput v-model:value="rule.var_name" placeholder="var_name，如 auth_token" class="mono-text" />
                        <NSelect
                          v-if="(rule.source ?? 'json') === 'binary'"
                          :value="rule.expression || 'sha256'"
                          :options="binaryExtractOptions"
                          @update:value="(val) => (rule.expression = val)"
                        />
                        <NInput
                          v-else
                          :value="rule.expression ?? rule.jsonpath ?? ''"
                          placeholder="expression/jsonpath，如 $.access_token"
                          class="mono-text"
                          @update:value="
                            (val) => {
                              rule.expression = val;
                              if ((rule.source ?? 'json') === 'json') rule.jsonpath = val;
                            }
                          "
                        />
                        <NSelect
                          :value="rule.match_mode ?? 'first'"
                          :options="extractMatchModeOptions"
                          @update:value="(val) => (rule.match_mode = val as ExtractMatchMode)"
                        />
                        <NButton size="small" type="error" quaternary @click="form.extract.splice(idx, 1)">
                          <template #icon><Trash2 :size="14" /></template>
                        </NButton>
                      </div>
                      <NSpace :size="12" align="center" style="margin-top: 6px; padding-left: 2px">
                        <NCheckbox v-model:checked="rule.required">必填 (required)</NCheckbox>
                        <NCheckbox v-model:checked="rule.sensitive">脱敏 (sensitive)</NCheckbox>
                        <NInput
                          :value="rule.default !== undefined && rule.default !== null ? String(rule.default) : ''"
                          size="tiny"
                          placeholder="默认值 (可选)"
                          class="mono-text"
                          style="width: 150px"
                          @update:value="(v) => (rule.default = v === '' ? undefined : v)"
                        />
                      </NSpace>
                    </div>
                    <NButton size="small" dashed @click="addExtractRule">
                      <template #icon><Plus :size="14" /></template>
                      添加提取规则
                    </NButton>
                  </NSpace>
                </NFormItem>
              </NForm>
            </NTabPane>

            <NTabPane
              name="assertions"
              :tab="`断言与 DDT${form.assertions.length > 0 ? ` (${form.assertions.length})` : ''}`"
            >
              <NForm label-placement="top" size="small">
                <NFormItem label="响应断言规则 (assertions)">
                  <NSpace vertical style="width: 100%" :size="8">
                    <div v-for="(rule, idx) in form.assertions" :key="rule.uid" class="assertion-row">
                      <NSelect v-model:value="rule.type" :options="assertionTypeOptions" />
                      <NInput v-model:value="rule.target" placeholder="target (如 $.code)" class="mono-text" />
                      <NSpace :size="4" :wrap="false">
                        <NInput
                          :ref="(el) => setAssertionExpectedRef(rule.uid, el)"
                          v-model:value="rule.expectedRaw"
                          placeholder="expected (如 200)"
                          class="mono-text"
                          style="flex: 1; min-width: 0"
                        />
                        <TemplateInsertPopover
                          :variables="availableVariables"
                          button-label="+"
                          @insert="
                            (s) =>
                              insertIntoNaiveInput(
                                assertionExpectedRefs.get(rule.uid),
                                rule.expectedRaw,
                                s,
                                (val) => {
                                  rule.expectedRaw = val;
                                },
                              )
                          "
                        />
                      </NSpace>
                      <NButton size="small" type="error" quaternary @click="removeAssertionRule(idx)">
                        <template #icon><Trash2 :size="14" /></template>
                      </NButton>
                    </div>
                    <NButton size="small" dashed @click="addAssertionRule">
                      <template #icon><Plus :size="14" /></template>
                      添加断言规则
                    </NButton>
                  </NSpace>
                </NFormItem>

                <NFormItem label="关联项目 DDT 数据文件 (data_file)">
                  <NSelect
                    v-model:value="form.data_file"
                    :options="dataFileOptions"
                    clearable
                    placeholder="可选 data/*.yaml 文件"
                  />
                </NFormItem>

                <NFormItem label="内联 DDT 参数表 (parameters)">
                  <DdtGridEditor v-model="form.parameters" allow-empty />
                </NFormItem>
              </NForm>
            </NTabPane>

            <NTabPane
              name="advanced"
              :tab="`高阶策略${formConflicts.length > 0 ? ' (!)' : activeStrategyCount > 0 ? ` (${activeStrategyCount})` : ''}`"
            >
              <CaseAdvancedPanel
                v-model="form.advanced"
                :has-parameters="form.parameters.length > 0"
                :has-data-file="Boolean(form.data_file)"
                :assertion-type-options="assertionTypeOptions"
                :available-variables="availableVariables"
              />
            </NTabPane>

            <NTabPane
              v-if="!isWideWorkbench"
              name="debug-result"
              :tab="`试跑响应${debugResult ? ` (${debugResult.status})` : ''}`"
            >
              <ResponseInspector
                :result="debugResult"
                :loading="debugging"
                @pick-extract="handlePickJsonExtract"
                @pick-assertion="handlePickJsonAssertion"
                @pick-header-extract="handlePickHeaderExtract"
                @pick-header-assertion="handlePickHeaderAssertion"
                @pick-binary-sha256="handlePickBinarySha256"
                @pick-binary-size="handlePickBinarySize"
              />
            </NTabPane>
          </NTabs>
        </div>

        <div v-if="debugSplitOpen && isWideWorkbench" class="workbench-right">
          <NAlert
            v-if="debugResult?.status === 'skipped' && prereqCaseIds.length > 0"
            type="info"
            size="small"
            style="margin-bottom: 8px"
          >
            若目标被跳过，请检查“调试上下文 → 前置用例”是否执行失败。
          </NAlert>
          <ResponseInspector
            :result="debugResult"
            :loading="debugging"
            @pick-extract="handlePickJsonExtract"
            @pick-assertion="handlePickJsonAssertion"
            @pick-header-extract="handlePickHeaderExtract"
            @pick-header-assertion="handlePickHeaderAssertion"
            @pick-binary-sha256="handlePickBinarySha256"
            @pick-binary-size="handlePickBinarySize"
          />
        </div>
      </div>

      <template #footer>
        <NSpace justify="space-between" style="width: 100%">
          <NSpace :size="8">
            <NButton size="small" type="success" secondary :loading="debugging" @click="handleRunDebug">
              <template #icon><Play :size="13" /></template>
              试跑 (Ctrl+Enter)
            </NButton>
          </NSpace>
          <NSpace>
            <NButton @click="handleDrawerUpdateShow(false)">取消</NButton>
            <NButton type="primary" :loading="saving" @click="handleSubmit">保存用例 (Ctrl+S)</NButton>
          </NSpace>
        </NSpace>
      </template>
    </NDrawerContent>
  </NDrawer>
</template>

<style scoped>
.drawer-header-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  width: 100%;
  flex-wrap: wrap;
}

.debug-toolbar-card {
  border: 1px solid var(--ap-border-subtle);
  border-radius: 8px;
  padding: 10px 12px;
  margin-bottom: 12px;
  background-color: rgba(16, 185, 129, 0.04);
}

.debug-toolbar-main {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.workbench-split {
  display: block;
}

.workbench-split.is-split {
  display: grid;
  grid-template-columns: 1.05fr 0.95fr;
  gap: 16px;
  align-items: start;
}

.workbench-right {
  position: sticky;
  top: 0;
  max-height: calc(100vh - 160px);
  overflow-y: auto;
  border-left: 1px solid var(--ap-border-subtle);
  padding-left: 14px;
  padding-right: 4px;
}

.grid-ctx {
  display: grid;
  grid-template-columns: 1fr 120px 140px;
  gap: 10px;
}

.grid-ctx.is-compact {
  grid-template-columns: 1fr 120px;
}

.ddt-row-hint {
  font-size: 12px;
  opacity: 0.78;
}

.grid-3 {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}

.grid-req-3 {
  display: grid;
  grid-template-columns: 130px 1fr 170px;
  gap: 12px;
}

.extract-card {
  border: 1px solid var(--ap-border-subtle);
  border-radius: 6px;
  padding: 8px;
}

.extract-row {
  display: grid;
  grid-template-columns: 125px 0.9fr 1.2fr 125px auto;
  gap: 8px;
  align-items: center;
}

.assertion-row {
  display: grid;
  grid-template-columns: 205px 1fr 1fr auto;
  gap: 8px;
  align-items: center;
}

@media (max-width: 768px) {
  .grid-ctx,
  .grid-3,
  .grid-req-3,
  .extract-row,
  .assertion-row {
    grid-template-columns: 1fr;
  }
}
</style>
