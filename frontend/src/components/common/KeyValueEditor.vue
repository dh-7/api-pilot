<script lang="ts">
export interface KvRow {
  id: number;
  key: string;
  value: string;
}

function parseValue(raw: string): unknown {
  const trimmed = raw.trim();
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

/**
 * 找出修剪后重复出现的键（按首次重复出现顺序返回，忽略空键）。
 */
export function findDuplicateKeys(rows: readonly KvRow[]): string[] {
  const seen = new Set<string>();
  const reported = new Set<string>();
  const duplicates: string[] = [];
  for (const row of rows) {
    const key = (row?.key ?? '').trim();
    if (!key) continue;
    if (seen.has(key)) {
      if (!reported.has(key)) {
        reported.add(key);
        duplicates.push(key);
      }
    } else {
      seen.add(key);
    }
  }
  return duplicates;
}

/**
 * 构建可安全提交的键值对象：重复键仅保留首次出现的值，后行不覆盖先行。
 */
export function buildSafeKvObject(
  rows: readonly KvRow[],
  rawString: boolean,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const row of rows) {
    const key = (row?.key ?? '').trim();
    if (!key || Object.prototype.hasOwnProperty.call(out, key)) continue;
    out[key] = rawString ? row.value : parseValue(row.value);
  }
  return out;
}
</script>

<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { NAlert, NButton, NInput, NSpace, NTag, NTooltip } from 'naive-ui';
import { Lock, Plus, Trash2 } from 'lucide-vue-next';
import TemplateInsertPopover from '@/components/common/TemplateInsertPopover.vue';
import {
  insertIntoNaiveInput,
  type AvailableVariableItem,
  type NaiveInputLike,
} from '@/utils/templateCatalog';

interface Props {
  modelValue: Record<string, unknown>;
  keyPlaceholder?: string;
  valuePlaceholder?: string;
  highlightSensitive?: boolean;
  rawString?: boolean;
  availableVariables?: AvailableVariableItem[];
  enableTemplateInsert?: boolean;
  sensitiveTooltip?: string;
}

const props = withDefaults(defineProps<Props>(), {
  keyPlaceholder: '键名，如 Authorization',
  valuePlaceholder: '值（支持 {{var}}）',
  highlightSensitive: false,
  rawString: false,
  availableVariables: undefined,
  enableTemplateInsert: false,
  sensitiveTooltip: '该字段包含敏感关键词，运行快照、日志与导出预览中将自动脱敏保护。',
});

const emit = defineEmits<{
  'update:modelValue': [value: Record<string, unknown>];
}>();

let nextRowId = 1;
const valueInputRefs = new Map<number, NaiveInputLike>();

function setValueInputRef(id: number, el: unknown): void {
  if (el && typeof el === 'object') {
    valueInputRefs.set(id, el as NaiveInputLike);
  } else {
    valueInputRefs.delete(id);
  }
}

const showTemplateInsert = computed(
  () => props.enableTemplateInsert || props.availableVariables !== undefined,
);

const SENSITIVE_RE = /(token|secret|password|passwd|api_?key|authorization)/i;

const rows = ref<KvRow[]>([]);
let syncing = false;

function serializeValue(val: unknown): string {
  if (val === null || val === undefined) {
    return '';
  }
  if (typeof val === 'string') {
    return val;
  }
  return JSON.stringify(val);
}

function loadFromProps(obj: Record<string, unknown>): void {
  syncing = true;
  valueInputRefs.clear();
  rows.value = Object.entries(obj || {}).map(([k, v]) => ({
    id: nextRowId++,
    key: k,
    value: serializeValue(v),
  }));
  syncing = false;
}

const duplicateKeys = computed(() => findDuplicateKeys(rows.value));
const duplicateKeySet = computed(() => new Set(duplicateKeys.value));

function isDuplicateKey(key: string): boolean {
  const trimmed = key.trim();
  return trimmed !== '' && duplicateKeySet.value.has(trimmed);
}

function emitRows(): void {
  if (syncing) return;
  // 重复键时仅保留首次出现的值，后行不覆盖先行已有值；界面高亮并提示去重
  emit('update:modelValue', buildSafeKvObject(rows.value, props.rawString));
}

watch(
  () => [props.modelValue, props.rawString] as const,
  ([next, useRaw]) => {
    const currentOut = buildSafeKvObject(rows.value, useRaw);
    if (JSON.stringify(currentOut) !== JSON.stringify(next || {})) {
      loadFromProps(next || {});
    }
  },
  { immediate: true, deep: true },
);

function addRow(): void {
  rows.value.push({ id: nextRowId++, key: '', value: '' });
}

function removeRow(index: number): void {
  const removed = rows.value[index];
  if (removed) {
    valueInputRefs.delete(removed.id);
  }
  rows.value.splice(index, 1);
  emitRows();
}

function handleInsertValueSnippet(row: KvRow, snippet: string): void {
  insertIntoNaiveInput(valueInputRefs.get(row.id), row.value, snippet, (nextValue) => {
    row.value = nextValue;
    emitRows();
  });
}

const rowCount = computed(() => rows.value.length);
</script>

<template>
  <NSpace vertical style="width: 100%" :size="8">
    <NAlert v-if="duplicateKeys.length > 0" type="error" size="small" :bordered="false">
      检测到重复键：{{ duplicateKeys.join('、') }}，请去重后再保存
    </NAlert>
    <div v-for="(item, idx) in rows" :key="item.id" class="kv-row">
      <div class="key-col">
        <NInput
          v-model:value="item.key"
          size="small"
          :placeholder="keyPlaceholder"
          class="mono-text"
          :status="isDuplicateKey(item.key) ? 'error' : undefined"
          @update:value="emitRows"
        />
        <NTooltip v-if="highlightSensitive && SENSITIVE_RE.test(item.key)" trigger="hover">
          <template #trigger>
            <NTag size="tiny" type="warning" :bordered="false" style="flex-shrink: 0">
              <template #icon><Lock :size="10" /></template>
              敏感
            </NTag>
          </template>
          {{ sensitiveTooltip }}
        </NTooltip>
      </div>
      <div v-if="showTemplateInsert" class="value-col">
        <NInput
          :ref="(el) => setValueInputRef(item.id, el)"
          v-model:value="item.value"
          size="small"
          :placeholder="valuePlaceholder"
          class="mono-text"
          style="flex: 1; min-width: 0"
          :status="isDuplicateKey(item.key) ? 'error' : undefined"
          @update:value="emitRows"
        />
        <TemplateInsertPopover
          :variables="availableVariables ?? []"
          button-label="{x}"
          size="tiny"
          @insert="(snippet) => handleInsertValueSnippet(item, snippet)"
        />
      </div>
      <NInput
        v-else
        :ref="(el) => setValueInputRef(item.id, el)"
        v-model:value="item.value"
        size="small"
        :placeholder="valuePlaceholder"
        class="mono-text"
        :status="isDuplicateKey(item.key) ? 'error' : undefined"
        @update:value="emitRows"
      />
      <NButton size="small" type="error" quaternary @click="removeRow(idx)">
        <template #icon><Trash2 :size="14" /></template>
      </NButton>
    </div>

    <NSpace justify="space-between" align="center">
      <NButton size="small" dashed @click="addRow">
        <template #icon><Plus :size="14" /></template>
        添加键值
      </NButton>
      <span v-if="rowCount > 0" style="font-size: 12px; opacity: 0.6">共 {{ rowCount }} 项</span>
    </NSpace>
  </NSpace>
</template>

<style scoped>
.kv-row {
  display: grid;
  grid-template-columns: 1fr 1.4fr auto;
  gap: 8px;
  align-items: center;
}

.key-col {
  display: flex;
  align-items: center;
  gap: 6px;
}

.value-col {
  display: flex;
  align-items: center;
  gap: 4px;
  min-width: 0;
}

@media (max-width: 640px) {
  .kv-row {
    grid-template-columns: 1fr;
  }
}
</style>
