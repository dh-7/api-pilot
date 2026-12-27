<script setup lang="ts">
import { computed, ref } from 'vue';
import {
  NButton,
  NCheckbox,
  NDropdown,
  NEmpty,
  NInput,
  NSelect,
  NSpace,
  NTag,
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
  PreVarStep,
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

const templateDropdownOptions: DropdownOption[] = [
  { label: 'HMAC-SHA256 网关签名（3 步：ts → nonce → signature）', key: 'hmac_gateway' },
  { label: '国密 SM3 规范签名（3 步：ts → canonical → sm3_upper）', key: 'sm3_gateway' },
];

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
  emit('update:modelValue', next);
}

function applySignTemplate(key: string): void {
  const next = cloneSteps(props.modelValue);
  const templateSteps: PreVarExprStep[] =
    key === 'sm3_gateway'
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
  for (const st of templateSteps) {
    if (next.length < props.maxSteps) {
      next.push(st);
    }
  }
  emit('update:modelValue', next);
}

function removeStep(idx: number): void {
  const next = cloneSteps(props.modelValue);
  next.splice(idx, 1);
  emit('update:modelValue', next);
}

function moveStep(idx: number, delta: -1 | 1): void {
  const target = idx + delta;
  if (target < 0 || target >= props.modelValue.length) return;
  const next = cloneSteps(props.modelValue);
  const [moved] = next.splice(idx, 1);
  next.splice(target, 0, moved);
  emit('update:modelValue', next);
}

function switchStepKind(idx: number, newKind: 'expr' | 'preset' | 'helper'): void {
  const next = cloneSteps(props.modelValue);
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
  emit('update:modelValue', next);
}

function patchStep(idx: number, patch: Record<string, unknown>): void {
  const next = cloneSteps(props.modelValue);
  next[idx] = { ...(next[idx] as unknown as Record<string, unknown>), ...patch } as unknown as PreVarStep;
  emit('update:modelValue', next);
}

function updateHelperBodyRaw(idx: number, raw: string): void {
  const trimmed = raw.trim();
  if (!trimmed) {
    patchStep(idx, { json_body: null });
    return;
  }
  try {
    patchStep(idx, { json_body: JSON.parse(trimmed) });
  } catch {
    // 保留未完成输入的字符串形式，待用户补完或校验提示
    patchStep(idx, { json_body: raw });
  }
}

function formatHelperBody(val: unknown): string {
  if (val === null || val === undefined) return '';
  if (typeof val === 'string') return val;
  try {
    return JSON.stringify(val, null, 2);
  } catch {
    return String(val);
  }
}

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
                :value="formatHelperBody((step as PreVarHelperStep).json_body)"
                placeholder='{"payload": "{{sign_base}}"}'
                @update:value="(v) => updateHelperBodyRaw(idx, v)"
              />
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
          <NButton size="small" secondary type="primary">
            <template #icon><Sparkles :size="13" /></template>
            快捷签名模板
          </NButton>
        </NDropdown>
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
