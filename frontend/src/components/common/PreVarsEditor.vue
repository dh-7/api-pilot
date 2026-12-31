<script lang="ts">
import type {
  PreVarHelperStep as PreVarHelperStepSpec,
  PreVarStep,
} from '@/api/types';

export type HelperJsonBodyParseResult =
  | { status: 'empty' }
  | { status: 'ok'; value: unknown }
  | { status: 'error'; error: string };

/** 签名模板固定为 3 步，插入前校验剩余步骤容量，避免只写入半截签名链。 */
export function canApplyStepTemplate(
  currentCount: number,
  templateCount: number,
  maxSteps: number,
): boolean {
  return currentCount + templateCount <= maxSteps;
}

/** Helper JSON Body 输入解析：空串代表清空，非法 JSON 只返回错误态，绝不透传原始字符串。 */
export function parseHelperJsonBodyInput(raw: string): HelperJsonBodyParseResult {
  const trimmed = raw.trim();
  if (!trimmed) return { status: 'empty' };
  try {
    return { status: 'ok', value: JSON.parse(trimmed) as unknown };
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return { status: 'error', error: `JSON 语法错误：${detail}` };
  }
}

export interface HelperBodyLocalState {
  drafts: Record<number, string>;
  errors: Record<number, string>;
  committed: Record<number, string>;
}

export function createHelperBodyLocalState(): HelperBodyLocalState {
  return { drafts: {}, errors: {}, committed: {} };
}

function hasStateEntry(record: Record<number, string>, idx: number): boolean {
  return Object.prototype.hasOwnProperty.call(record, idx);
}

/** 将任意已提交 JSON 值规范化为稳定比较键，跨深拷贝后仍可识别同一已提交值。 */
export function helperBodyValueKey(value: unknown): string | null {
  if (value === undefined) return null;
  try {
    const serialized = JSON.stringify(value);
    return serialized === undefined ? null : serialized;
  } catch {
    return null;
  }
}

/** 展示已提交的 JSON Body：字符串值必须带引号回显（如 "hello"），避免被误读为非法原文。 */
export function formatHelperBody(val: unknown): string {
  if (val === null || val === undefined) return '';
  if (typeof val === 'string') {
    return JSON.stringify(val);
  }
  try {
    const serialized = JSON.stringify(val, null, 2);
    return serialized === undefined ? String(val) : serialized;
  } catch {
    return String(val);
  }
}

/**
 * 仅将疑似历史遗留的原始 JSON 容器文本报错；
 * 已通过输入框成功解析提交的字符串值按 committedKey 精确豁免，绝不再误报非法 JSON。
 */
export function resolveStoredHelperBodyError(
  step: Pick<PreVarHelperStepSpec, 'json_body'>,
  committedKey?: string,
): string {
  const body = step.json_body;
  if (typeof body !== 'string') return '';
  if (committedKey !== undefined && helperBodyValueKey(body) === committedKey) return '';
  // 合法 JSON 字符串值（如 "hello" / 任意普通文本）零误报，仅校验形如遗留容器的原文
  const firstChar = body.trimStart().charAt(0);
  if (firstChar !== '{' && firstChar !== '[') return '';
  const result = parseHelperJsonBodyInput(body);
  return result.status === 'error' ? result.error : '';
}

/** 同步本地草稿/错误/已提交键：外部用例切换（resetExternal）时彻底丢弃旧用例草稿。 */
export function syncHelperBodyLocalState(
  prev: HelperBodyLocalState,
  steps: PreVarStep[] | null | undefined,
  resetExternal = false,
): HelperBodyLocalState {
  const base = resetExternal ? createHelperBodyLocalState() : prev;
  const next = createHelperBodyLocalState();
  (steps ?? []).forEach((step, idx) => {
    if (!step || typeof step !== 'object') return;
    const kind = step.kind ?? ('preset' in step ? 'preset' : 'helper' in step ? 'helper' : 'expr');
    if (kind !== 'helper') return;
    const helperStep = step as PreVarHelperStepSpec;
    if (!resetExternal && hasStateEntry(base.drafts, idx)) {
      next.drafts[idx] = base.drafts[idx];
    }
    if (!resetExternal && hasStateEntry(base.errors, idx)) {
      next.errors[idx] = base.errors[idx];
    }
    const bodyKey = helperBodyValueKey(helperStep.json_body);
    let committedKey: string | undefined;
    if (
      !resetExternal &&
      bodyKey !== null &&
      hasStateEntry(base.committed, idx) &&
      base.committed[idx] === bodyKey
    ) {
      committedKey = base.committed[idx];
      next.committed[idx] = committedKey;
    }
    const legacyError = resolveStoredHelperBodyError(helperStep, committedKey);
    if (legacyError && !hasStateEntry(next.drafts, idx)) {
      next.errors[idx] = legacyError;
    }
  });
  return next;
}
</script>

<script setup lang="ts">
import { computed, ref, toRaw, watch } from 'vue';
import {
  NButton,
  NCheckbox,
  NDropdown,
  NEmpty,
  NInput,
  NSelect,
  NSpace,
  NTag,
  useMessage,
  type DropdownOption,
  type SelectOption,
} from 'naive-ui';
import { ArrowDown, ArrowUp, Lock, Plus, Sparkles, Trash2 } from 'lucide-vue-next';
import type {
  HelperExtractRule,
  HelperExtractSource,
  PreVarExprStep,
  PreVarHelperStep,
  PreVarPresetStep,
} from '@/api/types';
import KeyValueEditor from '@/components/common/KeyValueEditor.vue';
import TemplateInsertPopover from '@/components/common/TemplateInsertPopover.vue';
import {
  insertIntoNaiveInput,
  type AvailableVariableItem,
  type NaiveInputLike,
} from '@/utils/templateCatalog';

interface Props {
  modelValue: PreVarStep[];
  availableVariables?: AvailableVariableItem[];
  presetOptions?: SelectOption[];
  helperOptions?: SelectOption[];
  allowPreset?: boolean;
  allowHelper?: boolean;
  readonly?: boolean;
  maxSteps?: number;
}

const props = withDefaults(defineProps<Props>(), {
  availableVariables: () => [],
  presetOptions: () => [],
  helperOptions: () => [],
  allowPreset: true,
  allowHelper: true,
  readonly: false,
  maxSteps: 30,
});

const emit = defineEmits<{
  'update:modelValue': [value: PreVarStep[]];
}>();

const exprInputRefs = ref<Record<number, NaiveInputLike | null>>({});
const message = useMessage();
const helperBodyDrafts = ref<Record<number, string>>({});
const helperBodyJsonErrors = ref<Record<number, string>>({});
const helperBodyCommitted = ref<Record<number, string>>({});
const warnedLegacyBodyKeys = new Set<string>();
let lastEmittedStepsRaw: PreVarStep[] | null = null;
let lastSeenStepsRaw: PreVarStep[] | null = null;
const SIGN_TEMPLATE_STEP_COUNT = 3;

function emitSteps(next: PreVarStep[]): void {
  lastEmittedStepsRaw = toRaw(next);
  emit('update:modelValue', next);
}

const HELPER_SOURCE_OPTIONS: SelectOption[] = [
  { label: 'JSONPath', value: 'json' },
  { label: 'Header', value: 'header' },
  { label: 'Cookie', value: 'cookie' },
  { label: 'Regex', value: 'regex' },
  { label: 'Text', value: 'text' },
];

const stepKindOptions = computed<SelectOption[]>(() => {
  const opts: SelectOption[] = [{ label: '表达式 (expr)', value: 'expr' }];
  if (props.allowPreset) {
    opts.push({ label: '引用环境预设 (preset)', value: 'preset' });
  }
  if (props.allowHelper) {
    opts.push({ label: '受控外部 Helper (helper)', value: 'helper' });
  }
  return opts;
});

const hasTemplateCapacity = computed(() =>
  canApplyStepTemplate(
    props.modelValue?.length ?? 0,
    SIGN_TEMPLATE_STEP_COUNT,
    props.maxSteps,
  ),
);

const templateDropdownOptions = computed<DropdownOption[]>(() => {
  const disabled = !hasTemplateCapacity.value;
  return [
    {
      label: 'HMAC-SHA256 网关签名（3 步：ts → nonce → signature）',
      key: 'hmac_gateway',
      disabled,
    },
    {
      label: '国密 SM3 规范签名（3 步：ts → canonical → sm3_upper）',
      key: 'sm3_gateway',
      disabled,
    },
  ];
});

function inferKind(step: PreVarStep): 'expr' | 'preset' | 'helper' {
  if (step.kind === 'preset' || step.kind === 'helper' || step.kind === 'expr') {
    return step.kind;
  }
  if ('preset' in step) return 'preset';
  if ('helper' in step) return 'helper';
  return 'expr';
}

function cloneSteps(list: PreVarStep[]): PreVarStep[] {
  return JSON.parse(JSON.stringify(list ?? [])) as PreVarStep[];
}

function stepVariablesBefore(index: number): AvailableVariableItem[] {
  // 按执行顺序仅提示当前步骤之前已产出的变量，避免自引用误导
  const base = props.availableVariables.filter((v) => v.origin !== 'pre_var');
  const prior: AvailableVariableItem[] = [];
  const seen = new Set<string>();
  const pushPrior = (name: string, label: string): void => {
    const clean = name.trim();
    if (!clean || seen.has(clean)) return;
    seen.add(clean);
    prior.push({
      name: clean,
      snippet: `{{${clean}}}`,
      origin: 'pre_var',
      sourceLabel: label,
    });
  };
  for (let i = 0; i < index; i += 1) {
    const st = props.modelValue[i];
    if (!st) continue;
    const k = inferKind(st);
    if (k === 'expr') {
      pushPrior((st as PreVarExprStep).name ?? '', `前序步骤 #${i + 1}`);
    } else if (k === 'helper') {
      for (const ext of (st as PreVarHelperStep).extract ?? []) {
        pushPrior(ext.var_name ?? '', `前序 Helper #${i + 1}`);
      }
    }
  }
  return [...prior, ...base];
}

function addStep(kind: 'expr' | 'preset' | 'helper' = 'expr'): void {
  if ((props.modelValue?.length ?? 0) >= props.maxSteps) return;
  const next = cloneSteps(props.modelValue);
  if (kind === 'preset') {
    const firstPreset = String(props.presetOptions[0]?.value ?? '');
    next.push({ kind: 'preset', preset: firstPreset } satisfies PreVarPresetStep);
  } else if (kind === 'helper') {
    const firstHelper = String(props.helperOptions[0]?.value ?? '');
    next.push({
      kind: 'helper',
      helper: firstHelper,
      path: '',
      query: {},
      json_body: null,
      extract: [{ var_name: 'helper_val', source: 'json', expression: '$.data', required: true }],
      sensitive: false,
    } satisfies PreVarHelperStep);
  } else {
    next.push({ kind: 'expr', name: '', expr: '', sensitive: false } satisfies PreVarExprStep);
  }
  emitSteps(next);
}

function buildTemplateSteps(key: string): PreVarExprStep[] {
  return key === 'sm3_gateway'
    ? [
        { kind: 'expr', name: 'req_ts', expr: '{{$timestamp()}}', sensitive: false },
        {
          kind: 'expr',
          name: 'sign_base',
          expr: '{{$join("&", {{_req_method}}, {{_req_path}}, {{req_ts}})}}',
          sensitive: false,
        },
        {
          kind: 'expr',
          name: 'x_sm3_sign',
          expr: '{{$upper({{$sm3({{$join(":", {{api_secret}}, {{sign_base}})}})}})}}',
          sensitive: true,
        },
      ]
    : [
        { kind: 'expr', name: 'req_ts', expr: '{{$timestamp()}}', sensitive: false },
        { kind: 'expr', name: 'req_nonce', expr: '{{$random_str(16)}}', sensitive: false },
        {
          kind: 'expr',
          name: 'x_signature',
          expr: '{{$hmac_sha256({{api_secret}}, {{$join("|", {{req_ts}}, {{req_nonce}}, {{_req_path}})}})}}',
          sensitive: true,
        },
      ];
}

function applySignTemplate(key: string): void {
  const templateSteps = buildTemplateSteps(key);
  const currentCount = props.modelValue?.length ?? 0;
  if (!canApplyStepTemplate(currentCount, templateSteps.length, props.maxSteps)) {
    const remaining = Math.max(0, props.maxSteps - currentCount);
    message.warning(
      `剩余步骤容量不足（需 ${templateSteps.length} 步，仅剩 ${remaining} 步），无法插入完整签名模板`,
    );
    return;
  }
  const next = cloneSteps(props.modelValue);
  next.push(...templateSteps);
  emitSteps(next);
}

function resetHelperBodyLocalState(): void {
  helperBodyDrafts.value = {};
  helperBodyJsonErrors.value = {};
  helperBodyCommitted.value = {};
}

function removeStep(idx: number): void {
  const next = cloneSteps(props.modelValue);
  next.splice(idx, 1);
  resetHelperBodyLocalState();
  emitSteps(next);
}

function moveStep(idx: number, delta: -1 | 1): void {
  const target = idx + delta;
  if (target < 0 || target >= props.modelValue.length) return;
  const next = cloneSteps(props.modelValue);
  const [moved] = next.splice(idx, 1);
  next.splice(target, 0, moved);
  resetHelperBodyLocalState();
  emitSteps(next);
}

function switchStepKind(idx: number, newKind: 'expr' | 'preset' | 'helper'): void {
  const next = cloneSteps(props.modelValue);
  resetHelperBodyLocalState();
  if (newKind === 'preset') {
    next[idx] = { kind: 'preset', preset: String(props.presetOptions[0]?.value ?? '') };
  } else if (newKind === 'helper') {
    next[idx] = {
      kind: 'helper',
      helper: String(props.helperOptions[0]?.value ?? ''),
      path: '',
      query: {},
      json_body: null,
      extract: [{ var_name: 'helper_val', source: 'json', expression: '$.data', required: true }],
      sensitive: false,
    };
  } else {
    next[idx] = { kind: 'expr', name: '', expr: '', sensitive: false };
  }
  emitSteps(next);
}

function patchStep(idx: number, patch: Record<string, unknown>): void {
  const next = cloneSteps(props.modelValue);
  next[idx] = { ...(next[idx] as unknown as Record<string, unknown>), ...patch } as unknown as PreVarStep;
  emitSteps(next);
}

function hasLocalEntry(record: Record<number, string>, idx: number): boolean {
  return Object.prototype.hasOwnProperty.call(record, idx);
}

function helperBodyDisplayValue(idx: number, step: PreVarHelperStep): string {
  if (hasLocalEntry(helperBodyDrafts.value, idx)) return helperBodyDrafts.value[idx];
  return formatHelperBody(step.json_body);
}

function helperBodyDisplayError(idx: number, step: PreVarHelperStep): string {
  if (hasLocalEntry(helperBodyDrafts.value, idx)) {
    return helperBodyJsonErrors.value[idx] ?? '';
  }
  return (
    helperBodyJsonErrors.value[idx] ||
    resolveStoredHelperBodyError(step, helperBodyCommitted.value[idx])
  );
}

function clearHelperBodyError(idx: number): void {
  if (!hasLocalEntry(helperBodyJsonErrors.value, idx)) return;
  const nextErrors = { ...helperBodyJsonErrors.value };
  delete nextErrors[idx];
  helperBodyJsonErrors.value = nextErrors;
}

function clearHelperBodyCommitted(idx: number): void {
  if (!hasLocalEntry(helperBodyCommitted.value, idx)) return;
  const nextCommitted = { ...helperBodyCommitted.value };
  delete nextCommitted[idx];
  helperBodyCommitted.value = nextCommitted;
}

function updateHelperBodyRaw(idx: number, raw: string): void {
  helperBodyDrafts.value = { ...helperBodyDrafts.value, [idx]: raw };
  const result = parseHelperJsonBodyInput(raw);
  if (result.status === 'empty') {
    clearHelperBodyError(idx);
    clearHelperBodyCommitted(idx);
    patchStep(idx, { json_body: null });
    return;
  }
  if (result.status === 'ok') {
    clearHelperBodyError(idx);
    const key = helperBodyValueKey(result.value);
    if (key !== null) {
      helperBodyCommitted.value = { ...helperBodyCommitted.value, [idx]: key };
    } else {
      clearHelperBodyCommitted(idx);
    }
    patchStep(idx, { json_body: result.value });
    return;
  }
  // 非法 JSON 仅记录本地错误提示，绝不把原始字符串写入 modelValue
  helperBodyJsonErrors.value = { ...helperBodyJsonErrors.value, [idx]: result.error };
}

// 兼容历史数据：仅当外部切换用例 / 加载遗留数据时重新同步草稿与错误态
watch(
  () => props.modelValue,
  (steps) => {
    const raw = toRaw(steps ?? []);
    const isOwnEmit = lastEmittedStepsRaw !== null && raw === lastEmittedStepsRaw;
    lastEmittedStepsRaw = null;
    const shouldResetExternal =
      !isOwnEmit && (lastSeenStepsRaw === null || raw !== lastSeenStepsRaw);
    const synced = syncHelperBodyLocalState(
      {
        drafts: helperBodyDrafts.value,
        errors: helperBodyJsonErrors.value,
        committed: helperBodyCommitted.value,
      },
      steps,
      shouldResetExternal,
    );
    helperBodyDrafts.value = synced.drafts;
    helperBodyJsonErrors.value = synced.errors;
    helperBodyCommitted.value = synced.committed;
    lastSeenStepsRaw = raw;

    (steps ?? []).forEach((step, idx) => {
      if (!step || typeof step !== 'object') return;
      if (inferKind(step) !== 'helper') return;
      const helperStep = step as PreVarHelperStep;
      if (hasLocalEntry(synced.drafts, idx)) return;
      const legacyError = resolveStoredHelperBodyError(helperStep, synced.committed[idx]);
      if (!legacyError) return;
      const warnKey = `${idx}:${String(helperStep.json_body)}`;
      if (warnedLegacyBodyKeys.has(warnKey)) return;
      warnedLegacyBodyKeys.add(warnKey);
      message.warning(
        `步骤 #${idx + 1} 的 Helper JSON Body 为非法 JSON，已按原始文本展示，请修正后再继续编辑`,
      );
    });
  },
  { immediate: true, deep: true },
);

function addHelperExtract(idx: number): void {
  const step = props.modelValue[idx] as PreVarHelperStep;
  const rules = [...(step.extract ?? [])];
  if (rules.length >= 10) return;
  rules.push({ var_name: '', source: 'json', expression: '$.', required: true, sensitive: false });
  patchStep(idx, { extract: rules });
}

function updateHelperExtract(idx: number, rIdx: number, patch: Partial<HelperExtractRule>): void {
  const step = props.modelValue[idx] as PreVarHelperStep;
  const rules = [...(step.extract ?? [])];
  if (!rules[rIdx]) return;
  rules[rIdx] = { ...rules[rIdx], ...patch };
  patchStep(idx, { extract: rules });
}

function removeHelperExtract(idx: number, rIdx: number): void {
  const step = props.modelValue[idx] as PreVarHelperStep;
  const rules = [...(step.extract ?? [])];
  if (rules.length <= 1) return;
  rules.splice(rIdx, 1);
  patchStep(idx, { extract: rules });
}
</script>

<template>
  <div class="pre-vars-editor">
    <NEmpty
      v-if="readonly && (!modelValue || modelValue.length === 0)"
      size="small"
      description="未配置前置变量预处理步骤"
    />

    <!-- 只读流水线预览模式 -->
    <div v-else-if="readonly" class="pv-readonly-list">
      <div v-for="(step, idx) in modelValue" :key="idx" class="pv-readonly-row">
        <NTag size="tiny" :bordered="false" class="mono-text">#{{ idx + 1 }}</NTag>
        <template v-if="inferKind(step) === 'expr'">
          <NTag size="tiny" type="primary" :bordered="false">expr</NTag>
          <span class="mono-text pv-name">{{ (step as PreVarExprStep).name }}</span>
          <NTag v-if="(step as PreVarExprStep).sensitive" size="tiny" type="warning" :bordered="false">
            <template #icon><Lock :size="10" /></template>
            脱敏
          </NTag>
          <span class="pv-eq">=</span>
          <code class="mono-text pv-expr">{{ (step as PreVarExprStep).expr }}</code>
        </template>
        <template v-else-if="inferKind(step) === 'preset'">
          <NTag size="tiny" type="success" :bordered="false">preset</NTag>
          <span class="mono-text pv-name">引用预设：{{ (step as PreVarPresetStep).preset }}</span>
        </template>
        <template v-else>
          <NTag size="tiny" type="info" :bordered="false">helper</NTag>
          <span class="mono-text pv-name">{{ (step as PreVarHelperStep).helper }}</span>
          <span v-if="(step as PreVarHelperStep).path" class="mono-text pv-sub">
            {{ (step as PreVarHelperStep).path }}
          </span>
          <NTag v-if="(step as PreVarHelperStep).sensitive" size="tiny" type="warning" :bordered="false">
            <template #icon><Lock :size="10" /></template>
            脱敏
          </NTag>
          <NSpace :size="4" wrap>
            <NTag
              v-for="(ext, eIdx) in (step as PreVarHelperStep).extract"
              :key="eIdx"
              size="tiny"
              :bordered="false"
              class="mono-text"
            >
              {{ ext.var_name }} ← {{ ext.expression || ext.jsonpath || ext.source }}
            </NTag>
          </NSpace>
        </template>
      </div>
    </div>

    <!-- 可视化编辑编排模式 -->
    <NSpace v-else vertical :size="8" style="width: 100%">
      <div v-for="(step, idx) in modelValue" :key="idx" class="pv-card">
        <div class="pv-card-head">
          <NSpace :size="6" align="center">
            <NTag size="tiny" :bordered="false" class="mono-text">步骤 {{ idx + 1 }}</NTag>
            <NSelect
              size="tiny"
              :value="inferKind(step)"
              :options="stepKindOptions"
              style="width: 175px"
              @update:value="(v) => switchStepKind(idx, v as 'expr' | 'preset' | 'helper')"
            />
          </NSpace>
          <NSpace :size="4">
            <NButton size="tiny" quaternary :disabled="idx === 0" title="上移" @click="moveStep(idx, -1)">
              <template #icon><ArrowUp :size="12" /></template>
            </NButton>
            <NButton
              size="tiny"
              quaternary
              :disabled="idx === modelValue.length - 1"
              title="下移"
              @click="moveStep(idx, 1)"
            >
              <template #icon><ArrowDown :size="12" /></template>
            </NButton>
            <NButton size="tiny" type="error" quaternary title="删除步骤" @click="removeStep(idx)">
              <template #icon><Trash2 :size="12" /></template>
            </NButton>
          </NSpace>
        </div>

        <!-- 1. 表达式步骤 -->
        <div v-if="inferKind(step) === 'expr'" class="pv-expr-grid">
          <NInput
            size="small"
            class="mono-text"
            :value="(step as PreVarExprStep).name"
            placeholder="变量名 (如 sign_base)"
            @update:value="(v) => patchStep(idx, { name: v })"
          />
          <NSpace :size="4" :wrap="false" style="width: 100%">
            <NInput
              :ref="(el) => (exprInputRefs[idx] = el as unknown as NaiveInputLike | null)"
              size="small"
              class="mono-text"
              style="flex: 1; min-width: 0"
              :value="(step as PreVarExprStep).expr"
              placeholder="表达式，如 {{$hmac_sha256({{api_secret}}, {{sign_base}})}}"
              @update:value="(v) => patchStep(idx, { expr: v })"
            />
            <TemplateInsertPopover
              :variables="stepVariablesBefore(idx)"
              button-label="{x}"
              @insert="
                (snippet) =>
                  insertIntoNaiveInput(
                    exprInputRefs[idx],
                    (step as PreVarExprStep).expr || '',
                    snippet,
                    (val) => patchStep(idx, { expr: val }),
                  )
              "
            />
          </NSpace>
          <NCheckbox
            :checked="Boolean((step as PreVarExprStep).sensitive)"
            @update:checked="(v) => patchStep(idx, { sensitive: v })"
          >
            敏感脱敏
          </NCheckbox>
        </div>

        <!-- 2. 引用环境预设 -->
        <div v-else-if="inferKind(step) === 'preset'" class="pv-preset-row">
          <NSelect
            size="small"
            filterable
            tag
            :value="(step as PreVarPresetStep).preset || null"
            :options="presetOptions"
            placeholder="选择环境预处理预设（在环境配置中定义）"
            @update:value="(v) => patchStep(idx, { preset: v ? String(v).trim() : '' })"
          />
        </div>

        <!-- 3. 受控外部 HTTP Helper Hook -->
        <NSpace v-else vertical :size="6" style="width: 100%">
          <div class="pv-helper-top">
            <NSelect
              size="small"
              filterable
              tag
              :value="(step as PreVarHelperStep).helper || null"
              :options="helperOptions"
              placeholder="选择环境注册的 Helper 名称"
              @update:value="(v) => patchStep(idx, { helper: v ? String(v).trim() : '' })"
            />
            <NInput
              size="small"
              class="mono-text"
              :value="(step as PreVarHelperStep).path ?? ''"
              placeholder="可选相对路径（如 /sign，禁止 http:// 与 ..）"
              @update:value="(v) => patchStep(idx, { path: v || null })"
            />
            <NCheckbox
              :checked="Boolean((step as PreVarHelperStep).sensitive)"
              @update:checked="(v) => patchStep(idx, { sensitive: v })"
            >
              整步脱敏
            </NCheckbox>
          </div>
          <div class="pv-helper-subgrid">
            <div>
              <div class="pv-mini-label">Query 参数（可选）</div>
              <KeyValueEditor
                :model-value="(step as PreVarHelperStep).query ?? {}"
                :available-variables="stepVariablesBefore(idx)"
                @update:model-value="(v) => patchStep(idx, { query: v })"
              />
            </div>
            <div>
              <div class="pv-mini-label">JSON Body（可选，POST 时发送）</div>
              <NInput
                size="small"
                type="textarea"
                :rows="3"
                class="mono-text"
                :value="helperBodyDisplayValue(idx, step as PreVarHelperStep)"
                placeholder='{"payload": "{{sign_base}}"}'
                @update:value="(v) => updateHelperBodyRaw(idx, v)"
              />
              <div
                v-if="helperBodyDisplayError(idx, step as PreVarHelperStep)"
                class="pv-json-error"
              >
                {{ helperBodyDisplayError(idx, step as PreVarHelperStep) }}
              </div>
            </div>
          </div>
          <div>
            <div class="pv-mini-label">从 Helper 响应提取变量（至少 1 条）</div>
            <NSpace vertical :size="6" style="width: 100%">
              <div
                v-for="(ext, rIdx) in (step as PreVarHelperStep).extract"
                :key="rIdx"
                class="pv-ext-row"
              >
                <NSelect
                  size="tiny"
                  :value="ext.source ?? 'json'"
                  :options="HELPER_SOURCE_OPTIONS"
                  @update:value="(v) => updateHelperExtract(idx, rIdx, { source: v as HelperExtractSource })"
                />
                <NInput
                  size="tiny"
                  class="mono-text"
                  :value="ext.var_name"
                  placeholder="变量名 (如 sig)"
                  @update:value="(v) => updateHelperExtract(idx, rIdx, { var_name: v })"
                />
                <NInput
                  size="tiny"
                  class="mono-text"
                  :value="ext.expression ?? ext.jsonpath ?? ''"
                  placeholder="$.signature"
                  @update:value="(v) => updateHelperExtract(idx, rIdx, { expression: v, jsonpath: v })"
                />
                <NCheckbox
                  :checked="Boolean(ext.sensitive)"
                  @update:checked="(v) => updateHelperExtract(idx, rIdx, { sensitive: v })"
                >
                  脱敏
                </NCheckbox>
                <NButton
                  size="tiny"
                  quaternary
                  type="error"
                  :disabled="(step as PreVarHelperStep).extract.length <= 1"
                  @click="removeHelperExtract(idx, rIdx)"
                >
                  <template #icon><Trash2 :size="12" /></template>
                </NButton>
              </div>
              <NButton size="tiny" dashed @click="addHelperExtract(idx)">
                <template #icon><Plus :size="12" /></template>
                添加提取字段
              </NButton>
            </NSpace>
          </div>
        </NSpace>
      </div>

      <NSpace :size="6" align="center" wrap>
        <NButton
          size="small"
          dashed
          :disabled="(modelValue?.length ?? 0) >= maxSteps"
          @click="addStep('expr')"
        >
          <template #icon><Plus :size="13" /></template>
          添加表达式步骤
        </NButton>
        <NButton
          v-if="allowPreset"
          size="small"
          dashed
          :disabled="(modelValue?.length ?? 0) >= maxSteps"
          @click="addStep('preset')"
        >
          引用环境预设
        </NButton>
        <NButton
          v-if="allowHelper"
          size="small"
          dashed
          :disabled="(modelValue?.length ?? 0) >= maxSteps"
          @click="addStep('helper')"
        >
          调用外部 Helper
        </NButton>
        <NDropdown :options="templateDropdownOptions" @select="(k) => applySignTemplate(String(k))">
          <NButton
            size="small"
            secondary
            type="primary"
            :disabled="!hasTemplateCapacity"
            :title="hasTemplateCapacity ? undefined : '剩余步骤容量不足 3 步，无法插入完整签名模板'"
          >
            <template #icon><Sparkles :size="13" /></template>
            快捷签名模板
          </NButton>
        </NDropdown>
        <span v-if="!hasTemplateCapacity" class="pv-template-hint">
          剩余容量不足 3 步，无法插入完整签名模板
        </span>
      </NSpace>
    </NSpace>
  </div>
</template>

<style scoped>
.pre-vars-editor {
  width: 100%;
}

.pv-card {
  border: 1px solid var(--ap-border-subtle);
  border-radius: 8px;
  padding: 8px 10px;
  background: var(--ap-bg-elevated, transparent);
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.pv-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.pv-expr-grid {
  display: grid;
  grid-template-columns: 165px minmax(0, 1fr) auto;
  gap: 8px;
  align-items: center;
}

.pv-helper-top {
  display: grid;
  grid-template-columns: 180px minmax(0, 1fr) auto;
  gap: 8px;
  align-items: center;
}

.pv-helper-subgrid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 8px;
}

.pv-ext-row {
  display: grid;
  grid-template-columns: 100px 130px minmax(0, 1fr) auto auto;
  gap: 6px;
  align-items: center;
}

.pv-mini-label {
  font-size: 11px;
  color: var(--ap-text-3);
  margin-bottom: 4px;
}

.pv-json-error {
  margin-top: 4px;
  font-size: 12px;
  line-height: 1.4;
  color: var(--ap-danger, #e88080);
  word-break: break-word;
}

.pv-template-hint {
  font-size: 12px;
  color: var(--ap-danger, #e88080);
}

.pv-readonly-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.pv-readonly-row {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  padding: 5px 8px;
  border-radius: 6px;
  border: 1px solid var(--ap-border-subtle);
  font-size: 12px;
}

.pv-name {
  font-weight: 600;
}

.pv-eq {
  opacity: 0.6;
}

.pv-expr {
  word-break: break-all;
  opacity: 0.9;
}

.pv-sub {
  opacity: 0.72;
}

@media (max-width: 768px) {
  .pv-expr-grid,
  .pv-helper-top,
  .pv-helper-subgrid,
  .pv-ext-row {
    grid-template-columns: 1fr;
  }
}
</style>
