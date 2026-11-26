<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { NButton, NInput, NSpace, NTag, NTooltip } from 'naive-ui';
import { Lock, Plus, Trash2 } from 'lucide-vue-next';

interface Props {
  modelValue: Record<string, unknown>;
  keyPlaceholder?: string;
  valuePlaceholder?: string;
  highlightSensitive?: boolean;
}

const props = withDefaults(defineProps<Props>(), {
  keyPlaceholder: '键名，如 Authorization',
  valuePlaceholder: '值（支持 {{var}}）',
  highlightSensitive: false,
});

const emit = defineEmits<{
  'update:modelValue': [value: Record<string, unknown>];
}>();

interface KvRow {
  key: string;
  value: string;
}

const SENSITIVE_RE = /(token|secret|password|passwd|api_?key|authorization)/i;

function serializeValue(val: unknown): string {
  if (val === null || val === undefined) {
    return '';
  }
  if (typeof val === 'string') {
    return val;
  }
  return JSON.stringify(val);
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

const rows = ref<KvRow[]>([]);
let syncing = false;

function loadFromProps(obj: Record<string, unknown>): void {
  syncing = true;
  rows.value = Object.entries(obj || {}).map(([k, v]) => ({
    key: k,
    value: serializeValue(v),
  }));
  syncing = false;
}

function emitRows(): void {
  if (syncing) return;
  const out: Record<string, unknown> = {};
  for (const row of rows.value) {
    const k = row.key.trim();
    if (k) {
      out[k] = parseValue(row.value);
    }
  }
  emit('update:modelValue', out);
}

watch(
  () => props.modelValue,
  (next) => {
    const currentOut: Record<string, unknown> = {};
    for (const row of rows.value) {
      const k = row.key.trim();
      if (k) currentOut[k] = parseValue(row.value);
    }
    if (JSON.stringify(currentOut) !== JSON.stringify(next || {})) {
      loadFromProps(next || {});
    }
  },
  { immediate: true, deep: true },
);

function addRow(): void {
  rows.value.push({ key: '', value: '' });
}

function removeRow(index: number): void {
  rows.value.splice(index, 1);
  emitRows();
}

const rowCount = computed(() => rows.value.length);
</script>

<template>
  <NSpace vertical style="width: 100%" :size="8">
    <div v-for="(item, idx) in rows" :key="idx" class="kv-row">
      <div class="key-col">
        <NInput
          v-model:value="item.key"
          size="small"
          :placeholder="keyPlaceholder"
          class="mono-text"
          @update:value="emitRows"
        />
        <NTooltip v-if="highlightSensitive && SENSITIVE_RE.test(item.key)" trigger="hover">
          <template #trigger>
            <NTag size="tiny" type="warning" :bordered="false" style="flex-shrink: 0">
              <template #icon><Lock :size="10" /></template>
              敏感
            </NTag>
          </template>
          导出 YAML 时若开启脱敏，该键将被替换为掩码。
        </NTooltip>
      </div>
      <NInput
        v-model:value="item.value"
        size="small"
        :placeholder="valuePlaceholder"
        class="mono-text"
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

@media (max-width: 640px) {
  .kv-row {
    grid-template-columns: 1fr;
  }
}
</style>
