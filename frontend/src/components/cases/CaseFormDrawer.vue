<script lang="ts">
export interface YamlDirtyBaselineTracker {
  readonly formWasCleanBeforeYaml: boolean;
  markEnteringYaml(currentFormSnapshot: string, initialFormSnapshot: string): boolean;
  shouldResetBaselineOnLeaveYaml(yamlSource: string, yamlBaseline: string): boolean;
  reset(): void;
}

/**
 * YAML 往返脏基线追踪：仅当切入 YAML 前表单干净且 YAML 未修改时，
 * 切回表单才允许重设持久化基线，避免脏表单往返 YAML 后丢失未保存提示。
 */
export function createYamlDirtyBaselineTracker(): YamlDirtyBaselineTracker {
  let formWasCleanBeforeYaml = true;
  return {
    get formWasCleanBeforeYaml() {
      return formWasCleanBeforeYaml;
    },
    markEnteringYaml(currentFormSnapshot: string, initialFormSnapshot: string): boolean {
      formWasCleanBeforeYaml = currentFormSnapshot === initialFormSnapshot;
      return formWasCleanBeforeYaml;
    },
    shouldResetBaselineOnLeaveYaml(yamlSource: string, yamlBaseline: string): boolean {
      const yamlChanged = yamlSource !== yamlBaseline;
      return formWasCleanBeforeYaml && !yamlChanged;
    },
    reset(): void {
      formWasCleanBeforeYaml = true;
    },
  };
}

export interface CaseDrawerGuardState {
  show: boolean;
  saving: boolean;
  debugging: boolean;
  highRiskConfirmOpen: boolean;
}

export function canStartCaseSubmit(
  state: Pick<CaseDrawerGuardState, 'saving' | 'highRiskConfirmOpen'>,
): boolean {
  return !state.saving && !state.highRiskConfirmOpen;
}

export function canStartCaseDebug(
  state: Pick<CaseDrawerGuardState, 'debugging'>,
): boolean {
  return !state.debugging;
}

export function shouldHandleCaseShortcut(state: CaseDrawerGuardState): boolean {
  return state.show && !state.saving && !state.debugging && !state.highRiskConfirmOpen;
}

export function canHandleCaseDrawerKeydown(state: CaseDrawerGuardState): boolean {
  return shouldHandleCaseShortcut(state);
}

export function canCloseCaseDrawer(
  state: Pick<CaseDrawerGuardState, 'saving'>,
): boolean {
  return !state.saving;
}

export function isCaseDrawerDirty(baseDirty: boolean, ddtYamlDirty: boolean): boolean {
  return baseDirty || ddtYamlDirty;
}

export type CaseDrawerCloseAction = 'blocked' | 'close-immediately' | 'confirm-discard';

export interface CaseDrawerCloseDecisionInput {
  saving: boolean;
  skipDirtyConfirmOnce: boolean;
  dirty: boolean;
}

export function resolveCaseDrawerCloseDecision(
  input: CaseDrawerCloseDecisionInput,
): CaseDrawerCloseAction {
  if (input.saving) return 'blocked';
  if (input.skipDirtyConfirmOnce) return 'close-immediately';
  if (input.dirty) return 'confirm-discard';
  return 'close-immediately';
}

export interface CaseDrawerDirtyGuard {
  readonly skipDirtyConfirmOnce: boolean;
  markSaveSucceeded(): void;
  completeSave(closeDrawer: () => void): void;
  resetOnDrawerWatch(): void;
  requestClose(input: { saving: boolean; dirty: boolean }): CaseDrawerCloseAction;
}

/**
 * 抽屉脏关闭守卫：保存成功的一次性跳过仅在本次同步关闭事件内有效，
 * 抽屉关闭/重开 watcher 触发时强制清零，杜绝标记跨会话泄漏后绕过脏确认。
 */
export function createCaseDrawerDirtyGuard(): CaseDrawerDirtyGuard {
  let skipDirtyConfirmOnce = false;

  function resetSkip(): void {
    skipDirtyConfirmOnce = false;
  }

  return {
    get skipDirtyConfirmOnce() {
      return skipDirtyConfirmOnce;
    },
    markSaveSucceeded(): void {
      skipDirtyConfirmOnce = true;
    },
    completeSave(closeDrawer: () => void): void {
      skipDirtyConfirmOnce = true;
      try {
        closeDrawer();
      } finally {
        resetSkip();
      }
    },
    resetOnDrawerWatch: resetSkip,
    requestClose(input: { saving: boolean; dirty: boolean }): CaseDrawerCloseAction {
      const action = resolveCaseDrawerCloseDecision({
        saving: input.saving,
        skipDirtyConfirmOnce,
        dirty: input.dirty,
      });
      if (action === 'close-immediately') resetSkip();
      return action;
    },
  };
}

export interface CaseViewModeSwitchDecision {
  allowed: boolean;
  reason?: string;
}

export function evaluateCaseViewModeSwitch(
  currentMode: 'form' | 'yaml',
  targetMode: 'form' | 'yaml',
  ddtYamlDirty: boolean,
): CaseViewModeSwitchDecision {
  if (currentMode === 'form' && targetMode === 'yaml' && ddtYamlDirty) {
    return {
      allowed: false,
      reason: '内联 DDT 表格存在未应用的 YAML 草稿，请先点击应用或放弃后再切换至整用例 YAML 模式',
    };
  }
  return { allowed: true };
}

export interface DebugRequestSeqGuard {
  readonly inFlight: boolean;
  tryStart(): number | null;
  isCurrent(token: number): boolean;
  finish(token: number): boolean;
  invalidate(): void;
}

/**
 * 调试请求序号守卫：同一时刻仅允许 1 个请求在途，
 * 项目切换/抽屉重开时 invalidate 递增 debugSeq，迟到响应不得覆写 debugResult。
 */
export function createDebugRequestSeqGuard(): DebugRequestSeqGuard {
  let debugSeq = 0;
  let inFlight = false;
  return {
    get inFlight() {
      return inFlight;
    },
    tryStart(): number | null {
      if (inFlight) return null;
      inFlight = true;
      debugSeq += 1;
      return debugSeq;
    },
    isCurrent(token: number): boolean {
      return token === debugSeq;
    },
    finish(token: number): boolean {
      if (token !== debugSeq) return false;
      inFlight = false;
      return true;
    },
    invalidate(): void {
      debugSeq += 1;
      inFlight = false;
    },
  };
}

export interface DrawerDebugState<TResult = unknown> {
  result: TResult | null;
  debugging: boolean;
}

export interface DrawerDebugRunOptions<TDraft, TResult> {
  /** 非重入检查通过后、校验之前已清空旧结果；返回 null 表示校验失败不发请求 */
  prepare: () => TDraft | null;
  /** 发起真实调试请求 */
  run: (draft: TDraft) => Promise<TResult>;
  onError?: (error: unknown) => void;
}

export interface DrawerDebugController<TResult = unknown> {
  readonly result: TResult | null;
  readonly debugging: boolean;
  readonly inFlight: boolean;
  clearResult(): void;
  start(): number | null;
  isCurrent(token: number): boolean;
  applyResult(token: number, result: TResult): boolean;
  finish(token: number): boolean;
  invalidate(): void;
  reset(): void;
  execute<TDraft>(options: DrawerDebugRunOptions<TDraft, TResult>): Promise<boolean>;
}

/**
 * 抽屉调试生命周期控制器：统一处理旧结果清理、在途锁、迟到响应丢弃与关闭作废。
 * 校验失败路径会先清空上一次成功结果；抽屉关闭 invalidate 后旧回包绝不回写。
 */
export function createDrawerDebugController<TResult = unknown>(
  state: DrawerDebugState<TResult> = { result: null, debugging: false },
  guard: DebugRequestSeqGuard = createDebugRequestSeqGuard(),
): DrawerDebugController<TResult> {
  const invalidate = (): void => {
    guard.invalidate();
    state.debugging = false;
  };

  return {
    get result() {
      return state.result;
    },
    get debugging() {
      return state.debugging;
    },
    get inFlight() {
      return guard.inFlight;
    },
    clearResult(): void {
      state.result = null;
    },
    start(): number | null {
      const token = guard.tryStart();
      if (token === null) return null;
      state.debugging = true;
      return token;
    },
    isCurrent(token: number): boolean {
      return guard.isCurrent(token);
    },
    applyResult(token: number, result: TResult): boolean {
      if (!guard.isCurrent(token)) return false;
      state.result = result;
      return true;
    },
    finish(token: number): boolean {
      if (!guard.finish(token)) return false;
      state.debugging = false;
      return true;
    },
    invalidate,
    reset(): void {
      guard.invalidate();
      state.debugging = false;
      state.result = null;
    },
    async execute<TDraft>(options: DrawerDebugRunOptions<TDraft, TResult>): Promise<boolean> {
      if (guard.inFlight) return false;
      // 进入试跑即清理旧结果，避免 env/draft 校验失败后界面残留上一次成功响应
      state.result = null;
      let draft: TDraft | null;
      try {
        draft = options.prepare();
      } catch (error) {
        options.onError?.(error);
        return false;
      }
      if (draft === null) return false;
      const token = guard.tryStart();
      if (token === null) return false;
      state.debugging = true;
      try {
        const result = await options.run(draft);
        if (!guard.isCurrent(token)) return false;
        state.result = result;
        return true;
      } catch (error) {
        if (guard.isCurrent(token)) options.onError?.(error);
        return false;
      } finally {
        if (guard.finish(token)) state.debugging = false;
      }
    },
  };
}
</script>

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
import {
  deriveExpectedResultFromAssertions,
  validateCaseFormConflicts,
} from '@/utils/caseFormHelpers';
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
const highRiskConfirmOpen = ref(false);
const viewMode = ref<'form' | 'yaml'>('form');
const ddtYamlDirty = ref(false);
const activeTab = ref('request');
const yamlNarrowTab = ref<'yaml-code' | 'yaml-result'>('yaml-code');
const yamlSource = ref('');
const yamlBaseline = ref('');
const requestTabRef = ref<InstanceType<typeof CaseRequestExtractTab> | null>(null);
let focusTimer: ReturnType<typeof setTimeout> | null = null;
let drawerWatchSeq = 0;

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
const dirtyGuard = createCaseDrawerDirtyGuard();
const yamlDirtyTracker = createYamlDirtyBaselineTracker();
const debugGuard = createDebugRequestSeqGuard();
const debugController = createDrawerDebugController<CaseDebugResponse>(
  {
    get result() {
      return debugResult.value;
    },
    set result(value: CaseDebugResponse | null) {
      debugResult.value = value;
    },
    get debugging() {
      return debugging.value;
    },
    set debugging(value: boolean) {
      debugging.value = value;
    },
  },
  debugGuard,
);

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
    [],
    form.auth_profile,
  ),
);
const assertionAvailableVariables = computed(() =>
  collectAvailableVariables(
    selectedDebugEnv.value,
    selectedPrereqCaseObjs.value,
    form.extract,
    form.pre_vars,
    form.post_vars,
    form.auth_profile,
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
  const baseDirty =
    viewMode.value === 'yaml'
      ? yamlSource.value !== yamlBaseline.value || formChanged
      : formChanged;
  return isCaseDrawerDirty(baseDirty, ddtYamlDirty.value);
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
  const decision = evaluateCaseViewModeSwitch(
    viewMode.value,
    nextMode,
    ddtYamlDirty.value,
  );
  if (!decision.allowed) {
    message.warning(decision.reason ?? '存在未应用的草稿，无法切换视图');
    return;
  }
  if (nextMode === 'yaml') {
    yamlDirtyTracker.markEnteringYaml(
      captureCaseFormSnapshot(form),
      initialFormSnapshot.value,
    );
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
    const shouldResetBaseline = yamlDirtyTracker.shouldResetBaselineOnLeaveYaml(
      yamlSource.value,
      yamlBaseline.value,
    );
    applySourceDataToFormState(form, payload);
    if (shouldResetBaseline) initialFormSnapshot.value = captureCaseFormSnapshot(form);
    viewMode.value = 'form';
  } catch (error) {
    message.error(error instanceof Error ? error.message : 'YAML 解析失败');
  }
}

async function handleRunDebug(): Promise<void> {
  if (!props.show) return;
  if (!canStartCaseDebug({ debugging: debugging.value })) return;
  debugResult.value = null;
  await debugController.execute<{ envId: number; draft: CaseDebugDraft }>({
    prepare: () => {
      const envId = debugEnvId.value ?? projectStore.activeEnvId;
      if (!envId) {
        message.warning('请先在项目下创建或选择一个目标调试环境');
        return null;
      }
      try {
        const draft =
          viewMode.value === 'yaml'
            ? buildDebugDraftFromYaml(yamlSource.value, form.endpoint_id)
            : buildDebugDraftFromForm(form);
        return { envId, draft };
      } catch (error) {
        message.error(error instanceof Error ? error.message : '请求参数校验失败');
        return null;
      }
    },
    run: async ({ envId, draft }) => {
      debugSplitOpen.value = true;
      if (!isWideWorkbench.value) {
        if (viewMode.value === 'yaml') yamlNarrowTab.value = 'yaml-result';
        else activeTab.value = 'debug-result';
      }
      const { debugCase } = await import('@/api/cases');
      return debugCase(props.projectId, {
        env_id: envId,
        case_id: props.editingCase?.id ?? null,
        draft_case: draft,
        override_vars: debugOverrideVars.value,
        prerequisite_case_ids: prereqCaseIds.value,
        persist_cookies: debugPersistCookies.value,
        run_data_checks: debugRunDataChecks.value,
        dataset_row_index: hasDdtData.value ? debugRowIndex.value || 0 : 0,
      });
    },
    onError: (error) => {
      message.error(extractApiErrorMessage(error));
    },
  });
}

async function handleSubmit(): Promise<void> {
  if (ddtYamlDirty.value) {
    message.warning('内联 DDT 表格存在未应用的 YAML 草稿，请先点击应用或放弃后再保存用例');
    return;
  }
  if (!canStartCaseSubmit({
    saving: saving.value,
    highRiskConfirmOpen: highRiskConfirmOpen.value,
  })) return;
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
  const resolvedExpectedResult =
    (payload.expected_result ?? '').trim() ||
    deriveExpectedResultFromAssertions(payload.assertions ?? []);
  saving.value = true;
  try {
    if (props.editingCase) {
      const updateBody = {
        ...payload,
        case_code: payload.case_code || undefined,
        module: payload.module || undefined,
        expected_result: resolvedExpectedResult,
      };
      await updateCase(props.editingCase.id, updateBody);
      message.success('用例已更新并同步至 YAML');
    } else {
      await createCase(props.projectId, payload);
      message.success('用例已创建并持久化 YAML');
    }
    ddtYamlDirty.value = false;
    dirtyGuard.completeSave(() => emit('update:show', false));
    emit('saved');
  } catch (error) {
    const highRisk = extractHighRiskReviewDetail(error);
    if (!highRisk) {
      message.error(extractApiErrorMessage(error));
      return;
    }
    const editingTargetId = props.editingCase?.id ?? null;
    highRiskConfirmOpen.value = true;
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
              expected_result: resolvedExpectedResult,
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
          ddtYamlDirty.value = false;
          dirtyGuard.completeSave(() => emit('update:show', false));
          emit('saved');
        } catch (retryError) {
          message.error(extractApiErrorMessage(retryError));
        } finally {
          highRiskConfirmOpen.value = false;
          saving.value = false;
        }
      },
      onNegativeClick: () => {
        highRiskConfirmOpen.value = false;
      },
      onClose: () => {
        highRiskConfirmOpen.value = false;
      },
    });
  } finally {
    saving.value = false;
  }
}

function handleDrawerUpdateShow(nextShow: boolean): void {
  if (nextShow) return emit('update:show', true);
  if (!canCloseCaseDrawer({ saving: saving.value })) return;
  const action = dirtyGuard.requestClose({
    saving: saving.value,
    dirty: isFormDirty(),
  });
  if (action === 'blocked') return;
  if (action === 'confirm-discard') {
    dialog.warning({
      title: '放弃未保存更改？',
      content: '当前用例表单存在未保存的编辑或新增断言，确定直接关闭抽屉吗？',
      positiveText: '放弃并关闭',
      negativeText: '继续编辑',
      onPositiveClick: () => {
        ddtYamlDirty.value = false;
        emit('update:show', false);
      },
    });
    return;
  }
  ddtYamlDirty.value = false;
  emit('update:show', false);
}

function handleKeydown(evt: KeyboardEvent): void {
  if (
    !shouldHandleCaseShortcut({
      show: props.show,
      saving: saving.value,
      debugging: debugging.value,
      highRiskConfirmOpen: highRiskConfirmOpen.value,
    })
  ) {
    return;
  }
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
    debugGuard.invalidate();
    debugging.value = false;
    debugEnvId.value = null;
    debugResult.value = null;
  },
);

watch(
  () => [props.show, props.editingCase, props.initialDraft] as const,
  async ([visible, tc, draft]) => {
    const seq = ++drawerWatchSeq;
    // 抽屉关闭或重开都必须清零一次性跳过标记，防止跨会话泄漏绕过脏确认
    dirtyGuard.resetOnDrawerWatch();
    if (focusTimer) {
      clearTimeout(focusTimer);
      focusTimer = null;
    }
    ddtYamlDirty.value = false;
    // 抽屉关闭/重开都必须立即作废在途调试请求，旧回包不得覆写 debugResult
    debugGuard.invalidate();
    debugging.value = false;
    if (!visible) return;
    viewMode.value = 'form';
    yamlNarrowTab.value = 'yaml-code';
    yamlSource.value = '';
    yamlBaseline.value = '';
    yamlDirtyTracker.reset();
    highRiskConfirmOpen.value = false;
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
      if (seq !== drawerWatchSeq || !props.show) return;
      focusTimer = setTimeout(() => {
        requestTabRef.value?.focusPathInput();
        focusTimer = null;
      }, 120);
    }
    await loadWorkbenchSupport();
    if (seq !== drawerWatchSeq || !props.show) return;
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
              <NTabPane name="yaml-code" display-directive="show:lazy" tab="YAML 源码">
                <CodeEditor v-model="yamlSource" language="yaml" min-height="480px" max-height="640px" />
              </NTabPane>
              <NTabPane name="yaml-result" display-directive="show:lazy" :tab="`试跑响应${debugResult ? ` (${debugResult.status})` : ''}`">
                <ResponseInspector :result="debugResult" :loading="debugging" v-on="inspectorHandlers" />
              </NTabPane>
            </NTabs>
            <CodeEditor v-else v-model="yamlSource" language="yaml" min-height="480px" max-height="640px" />
          </div>

          <NTabs v-else v-model:value="activeTab" type="line">
            <NTabPane name="request" display-directive="show:lazy" :tab="`请求与提取${form.extract.length + form.pre_vars.length + form.post_vars.length > 0 ? ` (前置${form.pre_vars.length} / 后置${form.post_vars.length} / 提取${form.extract.length})` : ''}`">
              <CaseRequestExtractTab
                ref="requestTabRef" :form="form" :available-variables="availableVariables"
                :auth-profile-options="authProfileOptions"
                :pre-var-preset-options="preVarPresetOptions"
                :helper-hook-options="helperHookOptions"
                @patch="patchForm" @add-extract="addExtractRule" @update-extract="updateExtractRule"
                @remove-extract="(idx) => form.extract.splice(idx, 1)"
              />
            </NTabPane>
            <NTabPane name="assertions" display-directive="show:lazy" :tab="`断言与 DDT${form.assertions.length + form.data_checks.length > 0 ? ` (${form.assertions.length + form.data_checks.length})` : ''}`">
              <CaseAssertionsDdtTab
                :assertions="form.assertions" :data-checks="form.data_checks" :data-source-options="dataSourceOptions"
                :data-file="form.data_file" :parameters="form.parameters"
                :data-file-options="dataFileOptions" :available-variables="assertionAvailableVariables"
                @add-assertion="addAssertionRule" @update-assertion="updateAssertionRule"
                @remove-assertion="(idx) => form.assertions.splice(idx, 1)"
                @update:data-checks="(val) => (form.data_checks = val)"
                @update:data-file="(val) => (form.data_file = val)"
                @update:parameters="(val) => (form.parameters = val)"
                @update:ddt-yaml-dirty="ddtYamlDirty = $event"
              />
            </NTabPane>
            <NTabPane name="elements" display-directive="show:lazy" tab="八大要素">
              <CaseElementsTab :form="form" :endpoint-options="endpointOptions" @patch="patchForm" />
            </NTabPane>
            <NTabPane name="advanced" display-directive="show:lazy" :tab="`高阶策略${formConflicts.length > 0 ? ' (!)' : activeStrategyCount > 0 ? ` (${activeStrategyCount})` : ''}`">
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
            <NTabPane v-if="!isWideWorkbench" name="debug-result" display-directive="show:lazy" :tab="`试跑响应${debugResult ? ` (${debugResult.status})` : ''}`">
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
