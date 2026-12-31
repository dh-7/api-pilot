<script lang="ts">
import type {
  AssertionRule as AssertionRuleSpec,
  ExtractRule as ExtractRuleSpec,
} from '@/api/types';

/** 与后端 schemas/test_case.py 中 DataCheckRule 的列表长度上限保持一致。 */
export const MAX_REDIS_ARGS = 20;
export const MAX_SUB_ASSERTIONS = 20;
export const MAX_SUB_EXTRACTS = 10;

export function canAddRedisArg(argsLen: number): boolean {
  return argsLen < MAX_REDIS_ARGS;
}

export function canRemoveRedisArg(argsLen: number): boolean {
  return argsLen > 1;
}

export function canAddSubAssertion(count: number): boolean {
  return count < MAX_SUB_ASSERTIONS;
}

export function canAddExtract(count: number): boolean {
  return count < MAX_SUB_EXTRACTS;
}

export function appendRedisArg(
  args: readonly string[] | null | undefined,
  nextArg = '',
): string[] | null {
  const list = Array.isArray(args) ? [...args] : [];
  if (!canAddRedisArg(list.length)) return null;
  list.push(nextArg);
  return list;
}

export function removeRedisArgAt(
  args: readonly string[] | null | undefined,
  argIdx: number,
): string[] | null {
  if (!Array.isArray(args) || !canRemoveRedisArg(args.length)) return null;
  if (!Number.isInteger(argIdx) || argIdx < 0 || argIdx >= args.length) return null;
  const list = [...args];
  list.splice(argIdx, 1);
  return list;
}

export function appendSubAssertion(
  assertions: readonly AssertionRuleSpec[] | null | undefined,
  defaultTarget = '$.rows[0].id',
): AssertionRuleSpec[] | null {
  const list = Array.isArray(assertions) ? [...assertions] : [];
  if (!canAddSubAssertion(list.length)) return null;
  list.push({ type: 'jsonpath_exists', target: defaultTarget, expected: true });
  return list;
}

export function appendExtractRule(
  rules: readonly ExtractRuleSpec[] | null | undefined,
  defaultExpr = '$.rows[0].id',
  defaultVarName?: string,
): ExtractRuleSpec[] | null {
  const list = Array.isArray(rules) ? [...rules] : [];
  if (!canAddExtract(list.length)) return null;
  list.push({
    var_name: defaultVarName ?? `dc_var_${list.length + 1}`,
    source: 'json',
    expression: defaultExpr,
  });
  return list;
}
</script>

<script setup lang="ts">
import {
  NButton,
  NCard,
  NEmpty,
  NFormItem,
  NInput,
  NRadioButton,
  NRadioGroup,
  NSelect,
  NSpace,
  useMessage,
  type SelectOption,
} from 'naive-ui';
import { Plus, Trash2 } from 'lucide-vue-next';
import type { AssertionRule, AssertionType, DataCheckRule, ExtractRule } from '@/api/types';
import KeyValueEditor from '@/components/common/KeyValueEditor.vue';
import { ASSERTION_TYPE_GROUPS } from '@/utils/caseFormCodec';
import { formatExpectedForInput, parseExpectedValue } from '@/utils/caseFormHelpers';
import type { AvailableVariableItem } from '@/utils/templateCatalog';

const MAX_DATA_CHECKS = 10;
const REDIS_ARGS_LIMIT = MAX_REDIS_ARGS;
const SUB_ASSERTIONS_LIMIT = MAX_SUB_ASSERTIONS;
const SUB_EXTRACTS_LIMIT = MAX_SUB_EXTRACTS;
const dataCheckGuards = {
  canAddRedisArg,
  canRemoveRedisArg,
  canAddSubAssertion,
  canAddExtract,
} as const;
const REDIS_CMD_OPTIONS: SelectOption[] = [
  'GET',
  'MGET',
  'HGET',
  'HGETALL',
  'EXISTS',
  'TTL',
  'LLEN',
  'SCARD',
  'ZSCORE',
].map((cmd) => ({ label: cmd, value: cmd }));

interface Props {
  modelValue: DataCheckRule[];
  dataSourceOptions: SelectOption[];
  availableVariables: AvailableVariableItem[];
}

const props = defineProps<Props>();
const emit = defineEmits<{
  'update:modelValue': [value: DataCheckRule[]];
}>();
const message = useMessage();

function cloneRules(): DataCheckRule[] {
  return JSON.parse(JSON.stringify(props.modelValue || [])) as DataCheckRule[];
}

function getMode(rule: DataCheckRule): 'sql' | 'redis' {
  return rule.redis_cmd ? 'redis' : 'sql';
}

function addRule(): void {
  if (props.modelValue.length >= MAX_DATA_CHECKS) return;
  const next = cloneRules();
  const defaultSource =
    typeof props.dataSourceOptions[0]?.value === 'string'
      ? props.dataSourceOptions[0].value
      : 'biz_pg';
  next.push({
    name: `check_${next.length + 1}`,
    source: defaultSource,
    sql: 'SELECT 1 AS ok',
    params: {},
    redis_cmd: null,
    redis_args: [],
    extract: [],
    assertions: [{ type: 'jsonpath_eq', target: '$.rows[0].ok', expected: 1 }],
  });
  emit('update:modelValue', next);
}

function removeRule(idx: number): void {
  const next = cloneRules();
  next.splice(idx, 1);
  emit('update:modelValue', next);
}

function patchRule(idx: number, patch: Partial<DataCheckRule>): void {
  const next = cloneRules();
  if (!next[idx]) return;
  next[idx] = { ...next[idx], ...patch };
  emit('update:modelValue', next);
}

function switchMode(idx: number, mode: 'sql' | 'redis'): void {
  if (mode === 'redis') {
    patchRule(idx, {
      sql: null,
      params: {},
      redis_cmd: 'GET',
      redis_args: ['example:key'],
    });
  } else {
    patchRule(idx, {
      redis_cmd: null,
      redis_args: [],
      sql: 'SELECT 1 AS ok',
      params: {},
    });
  }
}

function addRedisArg(idx: number): void {
  const next = cloneRules();
  if (!next[idx]) return;
  const args = appendRedisArg(next[idx].redis_args);
  if (!args) return;
  next[idx].redis_args = args;
  emit('update:modelValue', next);
}

function updateRedisArg(idx: number, argIdx: number, val: string): void {
  const next = cloneRules();
  if (!next[idx]) return;
  const args = Array.isArray(next[idx].redis_args) ? [...next[idx].redis_args!] : [];
  args[argIdx] = val;
  next[idx].redis_args = args;
  emit('update:modelValue', next);
}

function removeRedisArg(idx: number, argIdx: number): void {
  const next = cloneRules();
  if (!next[idx]) return;
  const currentArgs = Array.isArray(next[idx].redis_args) ? next[idx].redis_args : [];
  if (!canRemoveRedisArg(currentArgs.length)) {
    message.warning('Redis 命令至少需要保留 1 个参数');
    return;
  }
  const args = removeRedisArgAt(currentArgs, argIdx);
  if (!args) return;
  next[idx].redis_args = args;
  emit('update:modelValue', next);
}

function addSubAssertion(idx: number): void {
  const next = cloneRules();
  if (!next[idx]) return;
  const defaultTarget = next[idx].redis_cmd ? '$.value' : '$.rows[0].id';
  const list = appendSubAssertion(next[idx].assertions, defaultTarget);
  if (!list) return;
  next[idx].assertions = list;
  emit('update:modelValue', next);
}

function updateSubAssertion(idx: number, aIdx: number, patch: Partial<AssertionRule>): void {
  const next = cloneRules();
  if (!next[idx]?.assertions?.[aIdx]) return;
  next[idx].assertions![aIdx] = { ...next[idx].assertions![aIdx], ...patch };
  emit('update:modelValue', next);
}

function updateSubAssertionExpected(idx: number, aIdx: number, raw: string): void {
  const rule = props.modelValue[idx]?.assertions?.[aIdx];
  if (!rule) return;
  updateSubAssertion(idx, aIdx, { expected: parseExpectedValue(raw, rule.type) });
}

function removeSubAssertion(idx: number, aIdx: number): void {
  const next = cloneRules();
  if (!next[idx]?.assertions) return;
  next[idx].assertions!.splice(aIdx, 1);
  emit('update:modelValue', next);
}

function addExtract(idx: number): void {
  const next = cloneRules();
  if (!next[idx]) return;
  const defaultExpr = next[idx].redis_cmd ? '$.value' : '$.rows[0].id';
  const list = appendExtractRule(next[idx].extract, defaultExpr);
  if (!list) return;
  next[idx].extract = list;
  emit('update:modelValue', next);
}

function updateExtract(idx: number, eIdx: number, patch: Partial<ExtractRule>): void {
  const next = cloneRules();
  if (!next[idx]?.extract?.[eIdx]) return;
  next[idx].extract![eIdx] = { ...next[idx].extract![eIdx], ...patch };
  emit('update:modelValue', next);
}

function removeExtract(idx: number, eIdx: number): void {
  const next = cloneRules();
  if (!next[idx]?.extract) return;
  next[idx].extract!.splice(eIdx, 1);
  emit('update:modelValue', next);
}
</script>

<template>
  <NSpace vertical style="width: 100%" :size="10">
    <NEmpty
      v-if="modelValue.length === 0"
      size="small"
      description="暂无只读数据校验规则（可选，支持 PG / SQLite / Redis 落库核对）"
    />

    <NCard
      v-for="(rule, idx) in modelValue"
      :key="idx"
      size="small"
      embedded
    >
      <template #header>
        <div class="dc-header">
          <span class="mono-text">#{{ idx + 1 }} {{ rule.name || 'data_check' }}</span>
          <NButton size="tiny" type="error" quaternary @click="removeRule(idx)">
            <template #icon><Trash2 :size="13" /></template>
            删除
          </NButton>
        </div>
      </template>

      <NSpace vertical style="width: 100%" :size="8">
        <div class="dc-meta-row">
          <NFormItem label="规则名称" label-placement="top" size="small">
            <NInput
              :value="rule.name"
              placeholder="如 verify_order_row"
              class="mono-text"
              @update:value="(v) => patchRule(idx, { name: v })"
            />
          </NFormItem>
          <NFormItem label="引用数据源 (source)" label-placement="top" size="small">
            <NSelect
              :value="rule.source"
              :options="dataSourceOptions"
              filterable
              tag
              placeholder="如 biz_pg"
              @update:value="(v: string) => patchRule(idx, { source: v })"
            />
          </NFormItem>
          <NFormItem label="查询模式" label-placement="top" size="small">
            <NRadioGroup
              :value="getMode(rule)"
              size="small"
              @update:value="(m: 'sql' | 'redis') => switchMode(idx, m)"
            >
              <NRadioButton value="sql">SQL 只读</NRadioButton>
              <NRadioButton value="redis">Redis 只读</NRadioButton>
            </NRadioGroup>
          </NFormItem>
        </div>

        <template v-if="getMode(rule) === 'sql'">
          <NFormItem label="只读 SQL（支持 :param_name 参数化，禁止写语句与多语句）" label-placement="top" size="small">
            <NInput
              :value="rule.sql ?? ''"
              type="textarea"
              :rows="2"
              class="mono-text"
              placeholder="SELECT status, amount FROM orders WHERE id = :order_id"
              @update:value="(v) => patchRule(idx, { sql: v })"
            />
          </NFormItem>
          <NFormItem label="SQL 命名参数 (params)" label-placement="top" size="small">
            <KeyValueEditor
              :model-value="rule.params ?? {}"
              :available-variables="availableVariables"
              highlight-sensitive
              key-placeholder="参数名，如 order_id"
              value-placeholder="值或 {{order_id}}"
              @update:model-value="(v) => patchRule(idx, { params: v })"
            />
          </NFormItem>
        </template>

        <template v-else>
          <NFormItem label="Redis 只读命令 (redis_cmd)" label-placement="top" size="small">
            <NSelect
              :value="rule.redis_cmd ?? 'GET'"
              :options="REDIS_CMD_OPTIONS"
              style="width: 180px"
              @update:value="(v) => patchRule(idx, { redis_cmd: v })"
            />
          </NFormItem>
          <NFormItem label="命令参数 (redis_args)" label-placement="top" size="small">
            <NSpace vertical style="width: 100%" :size="6">
              <div v-for="(arg, argIdx) in rule.redis_args ?? []" :key="argIdx" class="dc-arg-row">
                <NInput
                  :value="arg"
                  class="mono-text"
                  :placeholder="argIdx === 0 ? 'Key，如 order:{{order_id}}' : '附加参数（如 Hash field）'"
                  @update:value="(v) => updateRedisArg(idx, argIdx, v)"
                />
                <NButton
                  size="small"
                  type="error"
                  quaternary
                  :disabled="!dataCheckGuards.canRemoveRedisArg(rule.redis_args?.length ?? 0)"
                  title="Redis 命令至少需要保留 1 个参数"
                  @click="removeRedisArg(idx, argIdx)"
                >
                  <template #icon><Trash2 :size="13" /></template>
                </NButton>
              </div>
              <NButton
                size="tiny"
                dashed
                :disabled="!dataCheckGuards.canAddRedisArg(rule.redis_args?.length ?? 0)"
                @click="addRedisArg(idx)"
              >
                <template #icon><Plus :size="12" /></template>
                添加参数 ({{ rule.redis_args?.length ?? 0 }}/{{ REDIS_ARGS_LIMIT }})
              </NButton>
            </NSpace>
          </NFormItem>
        </template>

        <NFormItem label="结果变量提取 (extract，可选)" label-placement="top" size="small">
          <NSpace vertical style="width: 100%" :size="6">
            <div v-for="(ex, eIdx) in rule.extract ?? []" :key="eIdx" class="dc-extract-row">
              <NInput
                :value="ex.var_name"
                class="mono-text"
                placeholder="变量名，如 db_status"
                @update:value="(v) => updateExtract(idx, eIdx, { var_name: v })"
              />
              <NInput
                :value="ex.expression ?? ex.jsonpath ?? ''"
                class="mono-text"
                :placeholder="getMode(rule) === 'redis' ? '$.value' : '$.rows[0].status'"
                @update:value="(v) => updateExtract(idx, eIdx, { source: 'json', expression: v })"
              />
              <NButton size="small" type="error" quaternary @click="removeExtract(idx, eIdx)">
                <template #icon><Trash2 :size="13" /></template>
              </NButton>
            </div>
            <NButton
              size="tiny"
              dashed
              :disabled="!dataCheckGuards.canAddExtract(rule.extract?.length ?? 0)"
              @click="addExtract(idx)"
            >
              <template #icon><Plus :size="12" /></template>
              添加提取规则 ({{ rule.extract?.length ?? 0 }}/{{ SUB_EXTRACTS_LIMIT }})
            </NButton>
          </NSpace>
        </NFormItem>

        <NFormItem label="结果断言 (assertions，可选)" label-placement="top" size="small" style="margin-bottom: 0">
          <NSpace vertical style="width: 100%" :size="6">
            <div v-for="(asrt, aIdx) in rule.assertions ?? []" :key="aIdx" class="dc-assert-row">
              <NSelect
                :value="asrt.type"
                :options="ASSERTION_TYPE_GROUPS"
                filterable
                @update:value="(v: AssertionType) => updateSubAssertion(idx, aIdx, { type: v })"
              />
              <NInput
                :value="asrt.target"
                class="mono-text"
                :placeholder="getMode(rule) === 'redis' ? '$.value' : '$.rows[0].status'"
                @update:value="(v) => updateSubAssertion(idx, aIdx, { target: v })"
              />
              <NInput
                :value="formatExpectedForInput(asrt.expected, asrt.type)"
                class="mono-text"
                placeholder="expected"
                @update:value="(v) => updateSubAssertionExpected(idx, aIdx, v)"
              />
              <NButton size="small" type="error" quaternary @click="removeSubAssertion(idx, aIdx)">
                <template #icon><Trash2 :size="13" /></template>
              </NButton>
            </div>
            <NButton
              size="tiny"
              dashed
              :disabled="!dataCheckGuards.canAddSubAssertion(rule.assertions?.length ?? 0)"
              @click="addSubAssertion(idx)"
            >
              <template #icon><Plus :size="12" /></template>
              添加子断言 ({{ rule.assertions?.length ?? 0 }}/{{ SUB_ASSERTIONS_LIMIT }})
            </NButton>
          </NSpace>
        </NFormItem>
      </NSpace>
    </NCard>

    <NButton
      size="small"
      dashed
      :disabled="modelValue.length >= MAX_DATA_CHECKS"
      @click="addRule"
    >
      <template #icon><Plus :size="13" /></template>
      添加只读数据校验规则 ({{ modelValue.length }}/{{ MAX_DATA_CHECKS }})
    </NButton>
  </NSpace>
</template>

<style scoped>
.dc-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  width: 100%;
  font-size: 13px;
}

.dc-meta-row {
  display: grid;
  grid-template-columns: 1fr 1fr 190px;
  gap: 8px;
}

.dc-arg-row {
  display: grid;
  grid-template-columns: 1fr auto;
  gap: 6px;
  align-items: center;
}

.dc-extract-row {
  display: grid;
  grid-template-columns: 180px 1fr auto;
  gap: 6px;
  align-items: center;
}

.dc-assert-row {
  display: grid;
  grid-template-columns: 180px 1fr 1fr auto;
  gap: 6px;
  align-items: center;
}

@media (max-width: 768px) {
  .dc-meta-row,
  .dc-extract-row,
  .dc-assert-row {
    grid-template-columns: 1fr;
  }
}
</style>
