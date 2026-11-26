<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue';
import * as jsYaml from 'js-yaml';
import {
  NButton,
  NDrawer,
  NDrawerContent,
  NDynamicTags,
  NForm,
  NFormItem,
  NInput,
  NRadioButton,
  NRadioGroup,
  NSelect,
  NSpace,
  NSwitch,
  NTabPane,
  NTabs,
  useMessage,
  type SelectOption,
} from 'naive-ui';
import { Plus, Trash2 } from 'lucide-vue-next';
import { createCase, updateCase } from '@/api/cases';
import { extractApiErrorMessage } from '@/api/client';
import type {
  AssertionRule,
  AssertionType,
  CasePriority,
  CaseType,
  DataFileSummary,
  EndpointRead,
  ExtractRule,
  HttpMethod,
  TestCaseCreate,
  TestCaseRead,
} from '@/api/types';
import CodeEditor from '@/components/common/CodeEditor.vue';
import DdtGridEditor from '@/components/common/DdtGridEditor.vue';
import KeyValueEditor from '@/components/common/KeyValueEditor.vue';

interface Props {
  show: boolean;
  projectId: number;
  editingCase: TestCaseRead | null;
  endpoints: EndpointRead[];
  dataFiles: DataFileSummary[];
}

const props = defineProps<Props>();
const emit = defineEmits<{
  'update:show': [value: boolean];
  saved: [];
}>();

const message = useMessage();
const saving = ref(false);
const viewMode = ref<'form' | 'yaml'>('form');
const activeTab = ref('elements');
const yamlSource = ref('');

const caseTypeOptions: SelectOption[] = [
  { label: 'positive (正向)', value: 'positive' },
  { label: 'boundary (边界)', value: 'boundary' },
  { label: 'negative (异常)', value: 'negative' },
  { label: 'security (安全)', value: 'security' },
];

const priorityOptions: SelectOption[] = [
  { label: 'P0', value: 'P0' },
  { label: 'P1', value: 'P1' },
  { label: 'P2', value: 'P2' },
  { label: 'P3', value: 'P3' },
];

const methodOptions: SelectOption[] = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'].map(
  (m) => ({ label: m, value: m }),
);

const assertionTypeOptions: SelectOption[] = [
  { label: 'status_code', value: 'status_code' },
  { label: 'jsonpath_eq', value: 'jsonpath_eq' },
  { label: 'jsonpath_contains', value: 'jsonpath_contains' },
  { label: 'jsonpath_exists', value: 'jsonpath_exists' },
  { label: 'response_time_lt', value: 'response_time_lt' },
];

const endpointOptions = computed<SelectOption[]>(() =>
  props.endpoints.map((ep) => ({
    label: `${ep.method} ${ep.path}`,
    value: ep.id,
  })),
);

const dataFileOptions = computed<SelectOption[]>(() =>
  props.dataFiles.map((item) => ({
    label: `${item.data_file} (${item.row_count} 行)`,
    value: item.data_file,
  })),
);

interface AssertionDraft {
  type: AssertionType;
  target: string;
  expectedRaw: string;
}

const form = reactive({
  endpoint_id: null as number | null,
  case_code: '',
  module: '',
  name: '',
  case_type: 'positive' as CaseType,
  priority: 'P0' as CasePriority,
  preconditions: [] as string[],
  steps: [] as string[],
  expected_result: '',
  testDataJson: '{}',
  method: 'GET' as HttpMethod,
  path: '/',
  headers: {} as Record<string, unknown>,
  query: {} as Record<string, unknown>,
  jsonBodyRaw: '',
  extract: [] as ExtractRule[],
  assertions: [] as AssertionDraft[],
  data_file: null as string | null,
  parameters: [] as Array<Record<string, unknown>>,
  is_ai_generated: false,
});

function formatExpectedForInput(val: unknown): string {
  if (typeof val === 'string') return val;
  return JSON.stringify(val);
}

function parseExpectedValue(raw: string, type: AssertionType): unknown {
  const trimmed = raw.trim();
  if (type === 'status_code' || type === 'response_time_lt') {
    const num = Number(trimmed);
    if (!Number.isNaN(num) && trimmed !== '') return num;
  }
  if (type === 'jsonpath_exists') {
    if (trimmed === 'false') return false;
    if (trimmed === 'true' || trimmed === '') return true;
  }
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  if (trimmed === 'null') return null;
  if (/^-?\d+(\.\d+)?$/.test(trimmed)) return Number(trimmed);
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

function hydrateFormFromCase(tc: TestCaseRead | null): void {
  if (tc) {
    form.endpoint_id = tc.endpoint_id;
    form.case_code = tc.case_code;
    form.module = tc.module;
    form.name = tc.name;
    form.case_type = tc.case_type;
    form.priority = tc.priority;
    form.preconditions = [...tc.preconditions];
    form.steps = [...tc.steps];
    form.expected_result = tc.expected_result;
    form.testDataJson = JSON.stringify(tc.test_data ?? {}, null, 2);
    form.method = (tc.request.method as HttpMethod) || 'GET';
    form.path = tc.request.path;
    form.headers = { ...(tc.request.headers ?? {}) };
    form.query = { ...(tc.request.query ?? {}) };
    form.jsonBodyRaw =
      tc.request.json_body === null || tc.request.json_body === undefined
        ? ''
        : JSON.stringify(tc.request.json_body, null, 2);
    form.extract = tc.extract.map((rule) => ({ ...rule }));
    form.assertions = tc.assertions.map((rule) => ({
      type: rule.type,
      target: rule.target,
      expectedRaw: formatExpectedForInput(rule.expected),
    }));
    form.data_file = tc.data_file;
    form.parameters = (tc.parameters ?? []).map((row) => ({ ...row }));
    form.is_ai_generated = tc.is_ai_generated;
  } else {
    form.endpoint_id = null;
    form.case_code = '';
    form.module = '';
    form.name = '';
    form.case_type = 'positive';
    form.priority = 'P0';
    form.preconditions = [];
    form.steps = [];
    form.expected_result = '';
    form.testDataJson = '{}';
    form.method = 'GET';
    form.path = '/health';
    form.headers = {};
    form.query = {};
    form.jsonBodyRaw = '';
    form.extract = [];
    form.assertions = [{ type: 'status_code', target: '', expectedRaw: '200' }];
    form.data_file = null;
    form.parameters = [];
    form.is_ai_generated = false;
  }
}

function buildPayloadFromForm(): TestCaseCreate {
  if (!form.name.trim()) {
    throw new Error('请输入用例标题 (name)');
  }
  if (!form.path.trim()) {
    throw new Error('请输入请求路径 (path)');
  }

  let testData: Record<string, unknown> = {};
  if (form.testDataJson.trim()) {
    const parsed = JSON.parse(form.testDataJson) as unknown;
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw new Error('test_data 必须是合法 JSON 对象');
    }
    testData = parsed as Record<string, unknown>;
  }

  let jsonBody: unknown = null;
  if (form.jsonBodyRaw.trim()) {
    jsonBody = JSON.parse(form.jsonBodyRaw);
  }

  const cleanExtract: ExtractRule[] = form.extract
    .filter((item) => item.var_name.trim() && item.jsonpath.trim())
    .map((item) => ({ var_name: item.var_name.trim(), jsonpath: item.jsonpath.trim() }));

  const cleanAssertions: AssertionRule[] = form.assertions.map((item) => ({
    type: item.type,
    target: item.target.trim(),
    expected: parseExpectedValue(item.expectedRaw, item.type),
  }));

  return {
    endpoint_id: form.endpoint_id,
    case_code: form.case_code.trim(),
    module: form.module.trim(),
    name: form.name.trim(),
    case_type: form.case_type,
    priority: form.priority,
    preconditions: form.preconditions,
    steps: form.steps,
    test_data: testData,
    expected_result: form.expected_result.trim(),
    parameters: form.parameters,
    data_file: form.data_file || null,
    request: {
      method: form.method,
      path: form.path.trim(),
      headers: form.headers,
      query: form.query,
      json_body: jsonBody,
    },
    extract: cleanExtract,
    assertions: cleanAssertions,
    is_ai_generated: form.is_ai_generated,
  };
}

function parseYamlToPayload(rawYaml: string): TestCaseCreate {
  const parsed = jsYaml.load(rawYaml) as unknown;
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('YAML 根节点必须是对象');
  }
  const obj = parsed as Record<string, unknown>;
  if (typeof obj.name !== 'string' || !obj.name.trim()) {
    throw new Error('YAML 缺少有效的 name 字段');
  }
  if (typeof obj.request !== 'object' || obj.request === null || Array.isArray(obj.request)) {
    throw new Error('YAML 缺少有效的 request 对象');
  }
  const req = obj.request as Record<string, unknown>;
  return {
    endpoint_id: typeof obj.endpoint_id === 'number' ? obj.endpoint_id : form.endpoint_id,
    case_code: typeof obj.case_code === 'string' ? obj.case_code : '',
    module: typeof obj.module === 'string' ? obj.module : '',
    name: obj.name.trim(),
    case_type: (obj.case_type as CaseType) || 'positive',
    priority: (obj.priority as CasePriority) || 'P1',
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
    request: {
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
    },
    extract: Array.isArray(obj.extract) ? (obj.extract as ExtractRule[]) : [],
    assertions: Array.isArray(obj.assertions) ? (obj.assertions as AssertionRule[]) : [],
    is_ai_generated:
      typeof obj.is_ai_generated === 'boolean' ? obj.is_ai_generated : form.is_ai_generated,
  };
}

function handleSwitchViewMode(nextMode: 'form' | 'yaml'): void {
  if (nextMode === viewMode.value) return;
  if (nextMode === 'yaml') {
    try {
      const payload = buildPayloadFromForm();
      yamlSource.value = jsYaml.dump(payload, { noRefs: true, lineWidth: -1, sortKeys: false });
      viewMode.value = 'yaml';
    } catch (error) {
      message.error(error instanceof Error ? error.message : '表单存在格式错误，无法切换 YAML');
    }
    return;
  }

  try {
    const payload = parseYamlToPayload(yamlSource.value);
    form.endpoint_id = payload.endpoint_id ?? null;
    form.case_code = payload.case_code ?? '';
    form.module = payload.module ?? '';
    form.name = payload.name;
    form.case_type = payload.case_type;
    form.priority = payload.priority ?? 'P1';
    form.preconditions = [...(payload.preconditions ?? [])];
    form.steps = [...(payload.steps ?? [])];
    form.expected_result = payload.expected_result ?? '';
    form.testDataJson = JSON.stringify(payload.test_data ?? {}, null, 2);
    form.method = (payload.request.method as HttpMethod) || 'GET';
    form.path = payload.request.path;
    form.headers = { ...(payload.request.headers ?? {}) };
    form.query = { ...(payload.request.query ?? {}) };
    form.jsonBodyRaw =
      payload.request.json_body === null || payload.request.json_body === undefined
        ? ''
        : JSON.stringify(payload.request.json_body, null, 2);
    form.extract = (payload.extract ?? []).map((r) => ({ ...r }));
    form.assertions = (payload.assertions ?? []).map((r) => ({
      type: r.type,
      target: r.target,
      expectedRaw: formatExpectedForInput(r.expected),
    }));
    form.data_file = payload.data_file ?? null;
    form.parameters = (payload.parameters ?? []).map((row) => ({ ...row }));
    form.is_ai_generated = payload.is_ai_generated ?? false;
    viewMode.value = 'form';
  } catch (error) {
    message.error(error instanceof Error ? error.message : 'YAML 解析失败');
  }
}

watch(
  () => [props.show, props.editingCase] as const,
  ([visible, tc]) => {
    if (!visible) return;
    viewMode.value = 'form';
    activeTab.value = 'elements';
    hydrateFormFromCase(tc);
  },
);

function addExtractRule(): void {
  form.extract.push({ var_name: '', jsonpath: '$.' });
}

function addAssertionRule(): void {
  form.assertions.push({ type: 'status_code', target: '', expectedRaw: '200' });
}

async function handleSubmit(): Promise<void> {
  let payload: TestCaseCreate;
  try {
    payload = viewMode.value === 'yaml' ? parseYamlToPayload(yamlSource.value) : buildPayloadFromForm();
  } catch (error) {
    message.error(error instanceof Error ? error.message : '输入校验失败');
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
    emit('update:show', false);
    emit('saved');
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    saving.value = false;
  }
}
</script>

<template>
  <NDrawer
    :show="show"
    width="820"
    style="max-width: 96vw"
    @update:show="(val: boolean) => emit('update:show', val)"
  >
    <NDrawerContent>
      <template #header>
        <div class="drawer-header-bar">
          <span>{{ editingCase ? `编辑用例 · ${editingCase.case_code}` : '新建标准化用例' }}</span>
          <NRadioGroup :value="viewMode" size="small" @update:value="handleSwitchViewMode">
            <NRadioButton value="form">结构化表单</NRadioButton>
            <NRadioButton value="yaml">YAML 源码</NRadioButton>
          </NRadioGroup>
        </div>
      </template>

      <div v-if="viewMode === 'yaml'">
        <CodeEditor v-model="yamlSource" language="yaml" min-height="480px" max-height="640px" />
      </div>

      <NTabs v-else v-model:value="activeTab" type="line">
        <NTabPane name="elements" tab="八大要素">
          <NForm label-placement="top" size="small">
            <NFormItem label="用例标题 (name)" required>
              <NInput v-model:value="form.name" placeholder="例如：创建订单-正常下单" />
            </NFormItem>
            <div class="grid-3">
              <NFormItem label="用例编号 (case_code)">
                <NInput v-model:value="form.case_code" placeholder="留空自动生成" class="mono-text" />
              </NFormItem>
              <NFormItem label="所属模块 (module)">
                <NInput v-model:value="form.module" placeholder="留空按路径推导" />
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
              <NFormItem label="AI 生成标记">
                <NSwitch v-model:value="form.is_ai_generated" />
              </NFormItem>
            </div>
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

        <NTabPane name="request" tab="请求与变量提取">
          <NForm label-placement="top" size="small">
            <div class="grid-req">
              <NFormItem label="Method" required>
                <NSelect v-model:value="form.method" :options="methodOptions" />
              </NFormItem>
              <NFormItem label="Path（支持 {{var}} 与 {path_param}）" required>
                <NInput v-model:value="form.path" class="mono-text" placeholder="/api/orders" />
              </NFormItem>
            </div>
            <NFormItem label="Headers">
              <KeyValueEditor v-model="form.headers" highlight-sensitive />
            </NFormItem>
            <NFormItem label="Query Params">
              <KeyValueEditor v-model="form.query" />
            </NFormItem>
            <NFormItem label="JSON Body（无 Body 请留空）">
              <CodeEditor v-model="form.jsonBodyRaw" language="json" min-height="120px" max-height="260px" />
            </NFormItem>
            <NFormItem label="JSONPath 变量提取 (extract)">
              <NSpace vertical style="width: 100%" :size="8">
                <div v-for="(rule, idx) in form.extract" :key="idx" class="rule-row">
                  <NInput v-model:value="rule.var_name" placeholder="var_name，如 auth_token" class="mono-text" />
                  <NInput v-model:value="rule.jsonpath" placeholder="jsonpath，如 $.access_token" class="mono-text" />
                  <NButton size="small" type="error" quaternary @click="form.extract.splice(idx, 1)">
                    <template #icon><Trash2 :size="14" /></template>
                  </NButton>
                </div>
                <NButton size="small" dashed @click="addExtractRule">
                  <template #icon><Plus :size="14" /></template>
                  添加提取规则
                </NButton>
              </NSpace>
            </NFormItem>
          </NForm>
        </NTabPane>

        <NTabPane name="assertions" tab="断言与 DDT">
          <NForm label-placement="top" size="small">
            <NFormItem label="响应断言规则 (assertions)">
              <NSpace vertical style="width: 100%" :size="8">
                <div v-for="(rule, idx) in form.assertions" :key="idx" class="assertion-row">
                  <NSelect v-model:value="rule.type" :options="assertionTypeOptions" />
                  <NInput v-model:value="rule.target" placeholder="target (如 $.code)" class="mono-text" />
                  <NInput v-model:value="rule.expectedRaw" placeholder="expected (如 200)" class="mono-text" />
                  <NButton size="small" type="error" quaternary @click="form.assertions.splice(idx, 1)">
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
      </NTabs>

      <template #footer>
        <NSpace justify="end">
          <NButton @click="emit('update:show', false)">取消</NButton>
          <NButton type="primary" :loading="saving" @click="handleSubmit">保存用例</NButton>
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
}

.grid-3 {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}

.grid-req {
  display: grid;
  grid-template-columns: 140px 1fr;
  gap: 12px;
}

.rule-row {
  display: grid;
  grid-template-columns: 1fr 1.4fr auto;
  gap: 8px;
  align-items: center;
}

.assertion-row {
  display: grid;
  grid-template-columns: 150px 1fr 1fr auto;
  gap: 8px;
  align-items: center;
}

@media (max-width: 768px) {
  .grid-3,
  .grid-req,
  .assertion-row {
    grid-template-columns: 1fr;
  }
}
</style>
