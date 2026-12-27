<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue';
import { useWindowWidth } from '@/composables/useWindowWidth';
import * as jsYaml from 'js-yaml';
import {
  NAlert, NButton, NDrawer, NDrawerContent, NRadioButton, NRadioGroup,
  NSpace, NTabPane, NTabs, NTag, useDialog, useMessage,
} from 'naive-ui';
import { PanelRightClose, PanelRightOpen, Play } from 'lucide-vue-next';
import { createCase, updateCase } from '@/api/cases';
import { extractApiErrorMessage } from '@/api/client';
import { extractHighRiskReviewDetail } from '@/utils/caseRisk';
import type {
  AssertionType, CaseDebugDraft, CaseDebugResponse, DataFileSummary,
  EndpointRead, ExtractRule, TestCaseCreate, TestCaseRead,
} from '@/api/types';
import CaseAdvancedPanel from '@/components/cases/CaseAdvancedPanel.vue';
import CaseAssertionsDdtTab from '@/components/cases/CaseAssertionsDdtTab.vue';
import CaseDebugContextBar from '@/components/cases/CaseDebugContextBar.vue';
import CaseElementsTab from '@/components/cases/CaseElementsTab.vue';
import CaseRequestExtractTab from '@/components/cases/CaseRequestExtractTab.vue';
import ResponseInspector from '@/components/cases/ResponseInspector.vue';
import CodeEditor from '@/components/common/CodeEditor.vue';
import { useCaseFormSupport } from '@/composables/useCaseFormSupport';
import { useProjectStore } from '@/stores/project';
import {
  ASSERTION_TYPE_GROUPS, applyAssertionToForm, applyAssertionToYaml,
  applyExtractRuleToForm, applyExtractRuleToYaml, applySourceDataToFormState,
  buildDebugDraftFromForm, buildDebugDraftFromYaml, buildPayloadFromForm,
  captureCaseFormSnapshot, countActiveStrategies, createEmptyCaseFormState,
  makeAssertionDraft, parseYamlToPayload,
  type AssertionDraft, type CaseFormState, type RuleMergeOutcome,
} from '@/utils/caseFormCodec';
import { validateCaseFormConflicts } from '@/utils/caseFormHelpers';
import {
  buildAssertionRuleFromNode, buildExtractRuleFromNode,
  buildHeaderAssertionRule, buildHeaderExtractRule,
} from '@/utils/responsePicker';
import { collectAvailableVariables } from '@/utils/templateCatalog';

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
const activeTab = ref('request');
const yamlNarrowTab = ref<'yaml-code' | 'yaml-result'>('yaml-code');
const yamlSource = ref('');
const yamlBaseline = ref('');
const requestTabRef = ref<InstanceType<typeof CaseRequestExtractTab> | null>(null);
let focusTimer: ReturnType<typeof setTimeout> | null = null;

// 调试工作台状态
const debugSplitOpen = ref(false);
const debugging = ref(false);
const debugResult = ref<CaseDebugResponse | null>(null);
const debugEnvId = ref<number | null>(null);
const prereqCaseIds = ref<number[]>([]);
const debugPersistCookies = ref(false);
const debugRunDataChecks = ref(false);
const debugOverrideVars = ref<Record<string, unknown>>({});
const debugRowIndex = ref<number>(0);

// 脏检查与响应式宽度
const windowWidth = useWindowWidth();
const initialFormSnapshot = ref('');
const skipDirtyConfirmOnce = ref(false);

const form = reactive<CaseFormState>(createEmptyCaseFormState());

const {
  prereqTotal, prereqLoading, effectiveDataFiles, endpointOptions,
  dataFileOptions, envSelectOptions, prereqOptions, selectedPrereqCaseObjs,
  loadWorkbenchSupport, handlePrereqSearch, resetSupportOnProjectChange,
} = useCaseFormSupport({
  projectId: () => props.projectId,
  editingCaseId: () => props.editingCase?.id,
  propEndpoints: () => props.endpoints,
  propDataFiles: () => props.dataFiles,
  prereqCaseIds,
});

const isWideWorkbench = computed(() => windowWidth.value >= 1100);
watch(isWideWorkbench, (wide) => {
  if (wide && activeTab.value === 'debug-result') activeTab.value = 'request';
});

const drawerWidth = computed(() =>
  debugSplitOpen.value && isWideWorkbench.value ? 'min(1380px, 96vw)' : '860px',
);
const selectedDebugEnv = computed(
  () =>
    projectStore.projectEnvironments.find((e) => e.id === debugEnvId.value) ??
    projectStore.activeEnvironment,
);
const availableVariables = computed(() =>
  collectAvailableVariables(
    selectedDebugEnv.value,
    selectedPrereqCaseObjs.value,
    form.extract,
    form.pre_vars,
  ),
);
const preVarPresetOptions = computed(() => {
  const presets = selectedDebugEnv.value?.pre_var_presets ?? {};
  return Object.keys(presets)
    .sort()
    .map((name) => ({
      label: `${name}${presets[name]?.description ? ` · ${presets[name].description}` : ''}`,
      value: name,
    }));
});
const helperHookOptions = computed(() => {
  const hooks = selectedDebugEnv.value?.helper_hooks ?? {};
  return Object.keys(hooks)
    .sort()
    .map((name) => ({
      label: `${name} (${hooks[name]?.method || 'POST'})`,
      value: name,
    }));
});
const authProfileOptions = computed(() => {
  const opts = [
    { label: 'none（不注入鉴权，测试 401/匿名访问）', value: 'none' },
  ];
  const profiles = selectedDebugEnv.value?.auth_profiles ?? {};
  for (const name of Object.keys(profiles).sort()) {
    opts.push({ label: `${name}（环境多角色槽位）`, value: name });
  }
  return opts;
});
const dataSourceOptions = computed(() => {
  const sources = selectedDebugEnv.value?.data_sources ?? {};
  return Object.keys(sources)
    .sort()
    .map((name) => ({
      label: `${name} (${sources[name].type})`,
      value: name,
    }));
});

const hasDdtData = computed(() => form.parameters.length > 0 || Boolean(form.data_file));
const dataFileRowCount = computed(() =>
  form.data_file
    ? effectiveDataFiles.value.find((f) => f.data_file === form.data_file)?.row_count ?? 0
    : 0,
);
const totalDdtRows = computed(() => dataFileRowCount.value + form.parameters.length);

watch(totalDdtRows, (total) => {
  if (total <= 0) debugRowIndex.value = 0;
  else if (debugRowIndex.value >= total) debugRowIndex.value = total - 1;
});

const ddtRowPreviewLabel = computed(() => {
  if (!hasDdtData.value) return '';
  const idx = debugRowIndex.value || 0;
  if (idx < dataFileRowCount.value) return `来自数据文件第 ${idx + 1} 行`;
  const inlineIdx = idx - dataFileRowCount.value;
  const row = form.parameters[inlineIdx];
  return row ? `内联第 ${inlineIdx + 1} 行: ${JSON.stringify(row)}` : '';
});

const activeStrategyCount = computed(() => countActiveStrategies(form.advanced));
const formConflicts = computed(() =>
  validateCaseFormConflicts({
    hasLoadProfile: Boolean(form.advanced.loadProfile),
    hasRetry: Boolean(form.advanced.retry),
    hasPollUntil: Boolean(form.advanced.pollUntil),
    repeat: form.advanced.repeat || 1,
    hasForEach: Boolean(form.advanced.forEach),
    hasParameters: form.parameters.length > 0,
    hasDataFile: Boolean(form.data_file),
    hasSseStream: Boolean(form.advanced.sseStream),
    isGraphql: form.bodyMode === 'graphql',
    method: form.method,
    hasWebsocket: form.websocketEnabled,
    hasRequestBody: form.bodyMode !== 'none',
  }),
);

function isFormDirty(): boolean {
  const formChanged = captureCaseFormSnapshot(form) !== initialFormSnapshot.value;
  return viewMode.value === 'yaml'
    ? yamlSource.value !== yamlBaseline.value || formChanged
    : formChanged;
}

function patchForm(updates: Partial<CaseFormState>): void {
  Object.assign(form, updates);
}

function addExtractRule(): void {
  form.extract.push({
    var_name: '',
    source: 'json',
    expression: '$.',
    jsonpath: '$.',
    match_mode: 'first',
  });
}

function updateExtractRule(idx: number, rule: ExtractRule): void {
  form.extract[idx] = rule;
}

function addAssertionRule(): void {
  form.assertions.push(makeAssertionDraft('status_code', '', '200'));
}

function updateAssertionRule(idx: number, updates: Partial<AssertionDraft>): void {
  const current = form.assertions[idx];
  if (current) form.assertions[idx] = { ...current, ...updates };
}

function applyMergeOutcome(outcome: RuleMergeOutcome): void {
  if (outcome.nextYaml !== undefined) yamlSource.value = outcome.nextYaml;
  if (outcome.nextExtract) form.extract = outcome.nextExtract;
  if (outcome.nextAssertions) form.assertions = outcome.nextAssertions;
  message[outcome.level](outcome.notice);
}

const pickExtract = (fn: (existing: Set<string>) => ExtractRule) =>
  applyMergeOutcome(
    viewMode.value === 'yaml'
      ? applyExtractRuleToYaml(yamlSource.value, fn)
      : applyExtractRuleToForm(form.extract, fn),
  );

const pickAssertion = (draft: { type: AssertionType; target: string; expectedRaw: string }) =>
  applyMergeOutcome(
    viewMode.value === 'yaml'
      ? applyAssertionToYaml(yamlSource.value, draft)
      : applyAssertionToForm(form.assertions, draft),
  );

const inspectorHandlers = {
  'pick-extract': (p: { path: string; value: unknown }) =>
    pickExtract((ex) => buildExtractRuleFromNode(p.path, ex)),
  'pick-assertion': (p: { path: string; value: unknown }) =>
    pickAssertion(buildAssertionRuleFromNode(p.path, p.value)),
  'pick-header-extract': (name: string) => pickExtract((ex) => buildHeaderExtractRule(name, ex)),
  'pick-header-assertion': (p: { name: string; value: string }) =>
    pickAssertion(buildHeaderAssertionRule(p.name, p.value)),
  'pick-binary-sha256': (sha256: string) =>
    pickAssertion({ type: 'binary_sha256_eq', target: '', expectedRaw: sha256 }),
  'pick-binary-size': (byteLength: number) =>
    pickAssertion({ type: 'binary_size_gte', target: '', expectedRaw: String(byteLength) }),
  'pick-sse-assertion': (draft: { type: AssertionType; target: string; expectedRaw: string }) =>
    pickAssertion(draft),
};

function handleSwitchViewMode(nextMode: 'form' | 'yaml'): void {
  if (nextMode === viewMode.value) return;
  if (nextMode === 'yaml') {
    try {
      const dumped = jsYaml.dump(buildPayloadFromForm(form, { requireName: false }), {
        noRefs: true,
        lineWidth: -1,
        sortKeys: false,
      });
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
    const payload = parseYamlToPayload(yamlSource.value, form, { requireName: false });
    const yamlChanged = yamlSource.value !== yamlBaseline.value;
    applySourceDataToFormState(form, payload);
    if (!yamlChanged) initialFormSnapshot.value = captureCaseFormSnapshot(form);
    viewMode.value = 'form';
  } catch (error) {
    message.error(error instanceof Error ? error.message : 'YAML 解析失败');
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
    draft =
      viewMode.value === 'yaml'
        ? buildDebugDraftFromYaml(yamlSource.value, form.endpoint_id)
        : buildDebugDraftFromForm(form);
  } catch (error) {
    message.error(error instanceof Error ? error.message : '请求参数校验失败');
    return;
  }
  debugSplitOpen.value = true;
  if (!isWideWorkbench.value) {
    if (viewMode.value === 'yaml') yamlNarrowTab.value = 'yaml-result';
    else activeTab.value = 'debug-result';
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
      run_data_checks: debugRunDataChecks.value,
      dataset_row_index: hasDdtData.value ? debugRowIndex.value || 0 : 0,
    });
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    debugging.value = false;
  }
}

async function handleSubmit(): Promise<void> {
  let payload: TestCaseCreate;
  try {
    payload =
      viewMode.value === 'yaml'
        ? parseYamlToPayload(yamlSource.value, form)
        : buildPayloadFromForm(form);
  } catch (error) {
    const msg = error instanceof Error ? error.message : '输入校验失败';
    if (viewMode.value === 'form' && msg.includes('用例标题')) activeTab.value = 'elements';
    message.error(msg);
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
    hasSseStream: payload.request.stream_mode === 'sse',
    isGraphql: Boolean(payload.request.graphql),
    method: payload.request.method,
    hasWebsocket: Boolean(payload.request.websocket),
    hasRequestBody:
      payload.request.json_body !== null && payload.request.json_body !== undefined
        ? true
        : Boolean(
            payload.request.form_body !== null &&
              payload.request.form_body !== undefined,
          ) ||
          Boolean(
            payload.request.multipart_body !== null &&
              payload.request.multipart_body !== undefined,
          ) ||
          (payload.request.raw_body !== null && payload.request.raw_body !== undefined) ||
          Boolean(payload.request.graphql),
  });
  if (conflicts.length > 0) {
    message.error(conflicts[0]);
    if (viewMode.value === 'form') activeTab.value = 'advanced';
    return;
  }
  saving.value = true;
  try {
    if (props.editingCase) {
      const updateBody = {
        ...payload,
        case_code: payload.case_code || undefined,
        module: payload.module || undefined,
        expected_result: payload.expected_result || undefined,
      };
      await updateCase(props.editingCase.id, updateBody);
      message.success('用例已更新并同步至 YAML');
    } else {
      await createCase(props.projectId, payload);
      message.success('用例已创建并持久化 YAML');
    }
    skipDirtyConfirmOnce.value = true;
    emit('update:show', false);
    emit('saved');
  } catch (error) {
    const highRisk = extractHighRiskReviewDetail(error);
    if (!highRisk) {
      message.error(extractApiErrorMessage(error));
      return;
    }
    const editingTargetId = props.editingCase?.id ?? null;
    dialog.warning({
      title: '确认通过高危写操作用例？',
      content: `${highRisk.message}\n${highRisk.high_risk_cases
        .flatMap((c) => c.risk_reasons)
        .join('；')}`,
      positiveText: '确认已隔离测试库并保存',
      negativeText: '取消',
      onPositiveClick: async () => {
        saving.value = true;
        try {
          if (editingTargetId !== null) {
            await updateCase(editingTargetId, {
              ...payload,
              case_code: payload.case_code || undefined,
              module: payload.module || undefined,
              expected_result: payload.expected_result || undefined,
              acknowledge_high_risk: true,
            });
            message.success('用例已更新并确认高危风险');
          } else {
            await createCase(props.projectId, {
              ...payload,
              acknowledge_high_risk: true,
            });
            message.success('用例已创建并确认高危风险');
          }
          skipDirtyConfirmOnce.value = true;
          emit('update:show', false);
          emit('saved');
        } catch (retryError) {
          message.error(extractApiErrorMessage(retryError));
        } finally {
          saving.value = false;
        }
      },
    });
  } finally {
    saving.value = false;
  }
}

function handleDrawerUpdateShow(nextShow: boolean): void {
  if (nextShow) return emit('update:show', true);
  if (skipDirtyConfirmOnce.value) {
    skipDirtyConfirmOnce.value = false;
    return emit('update:show', false);
  }
  if (isFormDirty()) {
    dialog.warning({
      title: '放弃未保存更改？',
      content: '当前用例表单存在未保存的编辑或新增断言，确定直接关闭抽屉吗？',
      positiveText: '放弃并关闭',
      negativeText: '继续编辑',
      onPositiveClick: () => emit('update:show', false),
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
    resetSupportOnProjectChange();
    debugEnvId.value = null;
    debugResult.value = null;
  },
);

watch(
  () => [props.show, props.editingCase, props.initialDraft] as const,
  async ([visible, tc, draft]) => {
    if (focusTimer) {
      clearTimeout(focusTimer);
      focusTimer = null;
    }
    if (!visible) return;
    viewMode.value = 'form';
    yamlNarrowTab.value = 'yaml-code';
    yamlSource.value = '';
    yamlBaseline.value = '';
    activeTab.value = 'request';
    debugResult.value = null;
    prereqCaseIds.value = [];
    debugPersistCookies.value = false;
    debugRunDataChecks.value = false;
    debugOverrideVars.value = {};
    debugRowIndex.value = 0;
    debugSplitOpen.value = Boolean(props.autoRunDebug || draft);
    applySourceDataToFormState(form, tc ?? draft ?? null);
    initialFormSnapshot.value = captureCaseFormSnapshot(form);
    if (!tc && !draft) {
      await nextTick();
      focusTimer = setTimeout(() => {
        requestTabRef.value?.focusPathInput();
        focusTimer = null;
      }, 120);
    }
    await loadWorkbenchSupport();
    debugEnvId.value = projectStore.activeEnvId ?? projectStore.projectEnvironments[0]?.id ?? null;
    if (props.autoRunDebug) void handleRunDebug();
  },
);

onMounted(() => {
  window.addEventListener('keydown', handleKeydown);
});
onBeforeUnmount(() => {
  if (focusTimer) clearTimeout(focusTimer);
  window.removeEventListener('keydown', handleKeydown);
});
</script>

<template>
  <NDrawer :show="show" :width="drawerWidth" style="max-width: 96vw" @update:show="handleDrawerUpdateShow">
    <NDrawerContent>
      <template #header>
        <div class="drawer-header-bar">
          <NSpace align="center" :size="8">
            <span>{{ editingCase ? `编辑用例 · ${editingCase.case_code}` : initialDraft ? '接口快速调试 & 保存用例' : '新建标准化用例' }}</span>
            <NTag size="tiny" :bordered="false" type="info">Ctrl+Enter 试跑 / Ctrl+S 保存</NTag>
          </NSpace>
          <NSpace align="center" :size="8">
            <NButton v-if="isWideWorkbench" size="small" quaternary @click="debugSplitOpen = !debugSplitOpen">
              <template #icon><PanelRightClose v-if="debugSplitOpen" :size="14" /><PanelRightOpen v-else :size="14" /></template>
              {{ debugSplitOpen ? '收起调试台' : '展开调试台' }}
            </NButton>
            <NRadioGroup :value="viewMode" size="small" @update:value="handleSwitchViewMode">
              <NRadioButton value="form">结构化表单</NRadioButton>
              <NRadioButton value="yaml">YAML 源码</NRadioButton>
            </NRadioGroup>
          </NSpace>
        </div>
      </template>

      <CaseDebugContextBar
        v-model:debug-env-id="debugEnvId" v-model:prereq-case-ids="prereqCaseIds" v-model:persist-cookies="debugPersistCookies"
        v-model:run-data-checks="debugRunDataChecks" :has-data-checks="form.data_checks.length > 0"
        v-model:row-index="debugRowIndex" v-model:override-vars="debugOverrideVars" :env-options="envSelectOptions"
        :prereq-options="prereqOptions" :prereq-total="prereqTotal" :prereq-loading="prereqLoading"
        :has-ddt-data="hasDdtData" :total-ddt-rows="totalDdtRows" :ddt-row-preview-label="ddtRowPreviewLabel"
        :available-variables="availableVariables" :debugging="debugging"
        @run-debug="handleRunDebug" @search-prereq="handlePrereqSearch"
      />

      <div class="workbench-split" :class="{ 'is-split': debugSplitOpen && isWideWorkbench }">
        <div class="workbench-left">
          <div v-if="viewMode === 'yaml'">
            <NTabs v-if="!isWideWorkbench" v-model:value="yamlNarrowTab" type="line">
              <NTabPane name="yaml-code" tab="YAML 源码">
                <CodeEditor v-model="yamlSource" language="yaml" min-height="480px" max-height="640px" />
              </NTabPane>
              <NTabPane name="yaml-result" :tab="`试跑响应${debugResult ? ` (${debugResult.status})` : ''}`">
                <ResponseInspector :result="debugResult" :loading="debugging" v-on="inspectorHandlers" />
              </NTabPane>
            </NTabs>
            <CodeEditor v-else v-model="yamlSource" language="yaml" min-height="480px" max-height="640px" />
          </div>

          <NTabs v-else v-model:value="activeTab" type="line">
            <NTabPane name="request" :tab="`请求与提取${form.extract.length + form.pre_vars.length + form.post_vars.length > 0 ? ` (前置${form.pre_vars.length} / 后置${form.post_vars.length} / 提取${form.extract.length})` : ''}`">
              <CaseRequestExtractTab
                ref="requestTabRef" :form="form" :available-variables="availableVariables"
                :auth-profile-options="authProfileOptions"
                :pre-var-preset-options="preVarPresetOptions"
                :helper-hook-options="helperHookOptions"
                @patch="patchForm" @add-extract="addExtractRule" @update-extract="updateExtractRule"
                @remove-extract="(idx) => form.extract.splice(idx, 1)"
              />
            </NTabPane>
            <NTabPane name="assertions" :tab="`断言与 DDT${form.assertions.length + form.data_checks.length > 0 ? ` (${form.assertions.length + form.data_checks.length})` : ''}`">
              <CaseAssertionsDdtTab
                :assertions="form.assertions" :data-checks="form.data_checks" :data-source-options="dataSourceOptions"
                :data-file="form.data_file" :parameters="form.parameters"
                :data-file-options="dataFileOptions" :available-variables="availableVariables"
                @add-assertion="addAssertionRule" @update-assertion="updateAssertionRule"
                @remove-assertion="(idx) => form.assertions.splice(idx, 1)"
                @update:data-checks="(val) => (form.data_checks = val)"
                @update:data-file="(val) => (form.data_file = val)"
                @update:parameters="(val) => (form.parameters = val)"
              />
            </NTabPane>
            <NTabPane name="elements" tab="八大要素">
              <CaseElementsTab :form="form" :endpoint-options="endpointOptions" @patch="patchForm" />
            </NTabPane>
            <NTabPane name="advanced" :tab="`高阶策略${formConflicts.length > 0 ? ' (!)' : activeStrategyCount > 0 ? ` (${activeStrategyCount})` : ''}`">
              <CaseAdvancedPanel
                v-model="form.advanced" :has-parameters="form.parameters.length > 0"
                :has-data-file="Boolean(form.data_file)"
                :is-graphql="form.bodyMode === 'graphql'"
                :method="form.method"
                :has-websocket="form.websocketEnabled"
                :has-request-body="form.bodyMode !== 'none'"
                :assertion-type-options="ASSERTION_TYPE_GROUPS"
                :available-variables="availableVariables"
              />
            </NTabPane>
            <NTabPane v-if="!isWideWorkbench" name="debug-result" :tab="`试跑响应${debugResult ? ` (${debugResult.status})` : ''}`">
              <ResponseInspector :result="debugResult" :loading="debugging" v-on="inspectorHandlers" />
            </NTabPane>
          </NTabs>
        </div>

        <div v-if="debugSplitOpen && isWideWorkbench" class="workbench-right">
          <NAlert v-if="debugResult?.status === 'skipped' && prereqCaseIds.length > 0" type="info" size="small" style="margin-bottom: 8px">
            若目标被跳过，请检查“调试上下文 → 前置用例”是否执行失败。
          </NAlert>
          <ResponseInspector :result="debugResult" :loading="debugging" v-on="inspectorHandlers" />
        </div>
      </div>

      <template #footer>
        <NSpace justify="space-between" style="width: 100%">
          <NButton size="small" type="success" secondary :loading="debugging" @click="handleRunDebug">
            <template #icon><Play :size="13" /></template>试跑 (Ctrl+Enter)
          </NButton>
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
.drawer-header-bar { display: flex; align-items: center; justify-content: space-between; gap: 12px; width: 100%; flex-wrap: wrap; }
.workbench-split { display: block; }
.workbench-split.is-split { display: grid; grid-template-columns: 1.05fr 0.95fr; gap: 16px; align-items: start; }
.workbench-right { position: sticky; top: 0; max-height: calc(100vh - 160px); overflow-y: auto; border-left: 1px solid var(--ap-border-subtle); padding-left: 14px; padding-right: 4px; }
</style>
