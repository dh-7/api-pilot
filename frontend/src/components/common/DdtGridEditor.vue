<script lang="ts">
import { ref as vueRef, type Ref } from 'vue';

export type DdtViewMode = 'grid' | 'yaml';

export interface DdtYamlDirtyGuard {
  readonly yamlDirty: Ref<boolean>;
  readonly lastSyncedYaml: Ref<string>;
  markSynced(yaml: string): void;
  markUserEdit(nextYaml: string): void;
  markApplied(yaml: string): void;
  shouldSyncFromModel(mode: DdtViewMode): boolean;
  shouldInterceptLeaveYaml(fromMode: DdtViewMode, toMode: DdtViewMode): boolean;
}

/**
 * DDT YAML 草稿脏标记状态机：
 * - 用户编辑 YAML 时与 lastSyncedYaml 比较维护 yamlDirty；
 * - 仅在 yamlDirty=false 时允许外部 modelValue / 切换 Tab 重 dump 覆盖源码；
 * - 离开 yaml Tab 且存在未应用草稿时要求显式处理（应用/放弃/留在本页）。
 */
export function createDdtYamlDirtyGuard(): DdtYamlDirtyGuard {
  const yamlDirty = vueRef(false);
  const lastSyncedYaml = vueRef('');
  return {
    yamlDirty,
    lastSyncedYaml,
    markSynced(yaml: string): void {
      lastSyncedYaml.value = yaml;
      yamlDirty.value = false;
    },
    markUserEdit(nextYaml: string): void {
      yamlDirty.value = nextYaml !== lastSyncedYaml.value;
    },
    markApplied(yaml: string): void {
      lastSyncedYaml.value = yaml;
      yamlDirty.value = false;
    },
    shouldSyncFromModel(mode: DdtViewMode): boolean {
      return mode === 'yaml' && !yamlDirty.value;
    },
    shouldInterceptLeaveYaml(fromMode: DdtViewMode, toMode: DdtViewMode): boolean {
      return fromMode === 'yaml' && toMode === 'grid' && yamlDirty.value;
    },
  };
}
</script>

<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import {
  NButton,
  NEmpty,
  NInput,
  NModal,
  NPopconfirm,
  NSpace,
  NTabPane,
  NTabs,
  NTable,
  NTag,
  useMessage,
} from 'naive-ui';
import * as jsYaml from 'js-yaml';
import { Plus, Trash2 } from 'lucide-vue-next';
import CodeEditor from '@/components/common/CodeEditor.vue';

interface Props {
  modelValue: Array<Record<string, unknown>>;
  allowEmpty?: boolean;
}

const props = withDefaults(defineProps<Props>(), {
  allowEmpty: true,
});

const emit = defineEmits<{
  'update:modelValue': [value: Array<Record<string, unknown>>];
  'update:dirty': [value: boolean];
}>();

const message = useMessage();
const activeMode = ref<DdtViewMode>('grid');
const yamlText = ref('[]');
const yamlGuard = createDdtYamlDirtyGuard();
const yamlDirty = yamlGuard.yamlDirty;
const lastSyncedYaml = yamlGuard.lastSyncedYaml;
const leaveGuardVisible = ref(false);
const pendingLeaveMode = ref<DdtViewMode | null>(null);

const addColModalVisible = ref(false);
const newColName = ref('');

function parseCell(raw: string): unknown {
  const trimmed = raw.trim();
  if (trimmed === '') return '';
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

function formatCell(val: unknown): string {
  if (val === null || val === undefined) return '';
  if (typeof val === 'string') return val;
  return JSON.stringify(val);
}

const columns = computed<string[]>(() => {
  const keys = new Set<string>();
  for (const row of props.modelValue) {
    for (const key of Object.keys(row || {})) {
      keys.add(key);
    }
  }
  return Array.from(keys);
});

function dumpRowsToYaml(rows: Array<Record<string, unknown>>): string {
  return jsYaml.dump(rows, { noRefs: true, lineWidth: -1, sortKeys: false });
}

// 草稿脏态同步给父视图/父抽屉，避免切换文件或关闭时静默丢弃未应用 YAML。
watch(
  yamlDirty,
  () => {
    emit('update:dirty', yamlDirty.value);
  },
  { flush: 'sync' },
);

defineExpose({ isDirty: () => yamlDirty.value });

watch(
  () => [props.modelValue, activeMode.value] as const,
  ([rows, mode]) => {
    if (mode !== 'yaml' || yamlDirty.value) return;
    const dumped = dumpRowsToYaml(rows);
    yamlText.value = dumped;
    lastSyncedYaml.value = dumped;
    yamlDirty.value = false;
  },
  { immediate: true, deep: true },
);

function updateCell(rowIndex: number, colKey: string, rawVal: string): void {
  const next = props.modelValue.map((row, idx) => {
    if (idx !== rowIndex) return { ...row };
    return { ...row, [colKey]: parseCell(rawVal) };
  });
  emit('update:modelValue', next);
}

function addRow(): void {
  const newRow: Record<string, unknown> = {};
  if (columns.value.length === 0) {
    newRow.param_1 = 'value_1';
  } else {
    for (const col of columns.value) {
      newRow[col] = '';
    }
  }
  emit('update:modelValue', [...props.modelValue, newRow]);
}

function removeRow(index: number): void {
  if (!props.allowEmpty && props.modelValue.length <= 1) {
    message.warning('数据文件至少需要保留 1 行数据');
    return;
  }
  const next = [...props.modelValue];
  next.splice(index, 1);
  emit('update:modelValue', next);
}

function handleAddColumn(): void {
  const clean = newColName.value.trim();
  if (!clean) {
    message.warning('请输入字段列名');
    return;
  }
  if (columns.value.includes(clean)) {
    message.warning(`列「${clean}」已存在`);
    return;
  }
  const next =
    props.modelValue.length === 0
      ? [{ [clean]: '' }]
      : props.modelValue.map((row) => ({ ...row, [clean]: '' }));
  emit('update:modelValue', next);
  newColName.value = '';
  addColModalVisible.value = false;
}

function removeColumn(colKey: string): void {
  const next = props.modelValue.map((row) => {
    const copy = { ...row };
    delete copy[colKey];
    return copy;
  });
  emit('update:modelValue', next);
}

function handleYamlInput(nextYaml: string): void {
  yamlText.value = nextYaml;
  yamlDirty.value = yamlText.value !== lastSyncedYaml.value;
}

function handleTabChange(nextValue: string | number): void {
  const nextMode: DdtViewMode = nextValue === 'yaml' ? 'yaml' : 'grid';
  if (nextMode === activeMode.value) return;
  if (yamlGuard.shouldInterceptLeaveYaml(activeMode.value, nextMode)) {
    pendingLeaveMode.value = nextMode;
    leaveGuardVisible.value = true;
    return;
  }
  activeMode.value = nextMode;
}

function handleLeaveGuardShow(show: boolean): void {
  leaveGuardVisible.value = show;
  if (!show) pendingLeaveMode.value = null;
}

function stayOnYamlTab(): void {
  leaveGuardVisible.value = false;
  pendingLeaveMode.value = null;
}

function applyYamlAndSwitch(): void {
  const target = pendingLeaveMode.value;
  leaveGuardVisible.value = false;
  pendingLeaveMode.value = null;
  if (target === 'grid') {
    applyYamlToGrid();
    return;
  }
  if (target) activeMode.value = target;
}

function discardYamlAndSwitch(): void {
  const target = pendingLeaveMode.value ?? 'grid';
  leaveGuardVisible.value = false;
  pendingLeaveMode.value = null;
  const dumped = dumpRowsToYaml(props.modelValue);
  yamlText.value = dumped;
  lastSyncedYaml.value = dumped;
  yamlDirty.value = false;
  activeMode.value = target;
}

function discardYamlChanges(): void {
  const dumped = dumpRowsToYaml(props.modelValue);
  yamlText.value = dumped;
  lastSyncedYaml.value = dumped;
  yamlDirty.value = false;
}

function applyYamlToGrid(): void {
  try {
    const parsed: unknown = jsYaml.load(yamlText.value);
    if (!Array.isArray(parsed)) {
      message.error('DDT YAML 根节点必须是数组 (list of objects)');
      return;
    }
    for (const item of parsed) {
      if (typeof item !== 'object' || item === null || Array.isArray(item)) {
        message.error('每一行参数都必须是键值对象');
        return;
      }
    }
    if (!props.allowEmpty && parsed.length === 0) {
      message.warning('至少保留 1 行参数');
      return;
    }
    const nextRows = parsed as Array<Record<string, unknown>>;
    emit('update:modelValue', nextRows);
    const canonical = dumpRowsToYaml(nextRows);
    yamlText.value = canonical;
    lastSyncedYaml.value = canonical;
    yamlDirty.value = false;
    activeMode.value = 'grid';
    message.success('已从 YAML 同步至表格');
  } catch (error) {
    message.error(error instanceof Error ? `YAML 解析失败：${error.message}` : 'YAML 解析失败');
  }
}
</script>

<template>
  <div class="ddt-editor">
    <NTabs :value="activeMode" type="segment" size="small" @update:value="handleTabChange">
      <NTabPane name="grid" tab="表格视图">
        <NSpace vertical :size="10">
          <NSpace justify="space-between" align="center">
            <NSpace :size="8">
              <NButton size="small" dashed @click="addRow">
                <template #icon><Plus :size="14" /></template>
                新增行
              </NButton>
              <NButton size="small" dashed @click="addColModalVisible = true">
                <template #icon><Plus :size="14" /></template>
                新增字段列
              </NButton>
            </NSpace>
            <NTag size="small" :bordered="false">
              {{ modelValue.length }} 行 × {{ columns.length }} 列
            </NTag>
          </NSpace>

          <NEmpty
            v-if="modelValue.length === 0"
            description="暂无 DDT 参数行，点击上方「新增行」开始配置"
            style="padding: 20px 0"
          />

          <div v-else class="table-scroll">
            <NTable :bordered="true" :single-line="false" size="small">
              <thead>
                <tr>
                  <th style="width: 52px">#</th>
                  <th v-for="col in columns" :key="col">
                    <div class="col-header">
                      <span class="mono-text">{{ col }}</span>
                      <NPopconfirm @positive-click="removeColumn(col)">
                        <template #trigger>
                          <NButton size="tiny" quaternary type="error">
                            <template #icon><Trash2 :size="12" /></template>
                          </NButton>
                        </template>
                        移除列「{{ col }}」？
                      </NPopconfirm>
                    </div>
                  </th>
                  <th style="width: 60px">操作</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="(row, rIdx) in modelValue" :key="rIdx">
                  <td class="mono-text">{{ rIdx + 1 }}</td>
                  <td v-for="col in columns" :key="col">
                    <NInput
                      :value="formatCell(row[col])"
                      size="tiny"
                      class="mono-text"
                      placeholder="-"
                      @update:value="(val: string) => updateCell(rIdx, col, val)"
                    />
                  </td>
                  <td>
                    <NButton size="tiny" type="error" quaternary @click="removeRow(rIdx)">
                      <template #icon><Trash2 :size="13" /></template>
                    </NButton>
                  </td>
                </tr>
              </tbody>
            </NTable>
          </div>
        </NSpace>
      </NTabPane>

      <NTabPane name="yaml" tab="YAML 源码">
        <NSpace vertical :size="10">
          <NSpace justify="space-between" align="center">
            <NTag v-if="yamlDirty" size="small" type="warning" :bordered="false">
              YAML 草稿未应用
            </NTag>
            <NSpace :size="8" style="margin-left: auto">
              <NButton v-if="yamlDirty" size="small" tertiary @click="discardYamlChanges">
                放弃改动
              </NButton>
              <NButton size="small" type="primary" @click="applyYamlToGrid">
                应用 YAML 改动到表格
              </NButton>
            </NSpace>
          </NSpace>
          <CodeEditor
            :model-value="yamlText"
            language="yaml"
            min-height="220px"
            @update:model-value="handleYamlInput"
          />
        </NSpace>
      </NTabPane>
    </NTabs>

    <NModal
      :show="leaveGuardVisible"
      preset="card"
      title="YAML 草稿尚未应用"
      style="width: 460px; max-width: 95vw"
      @update:show="handleLeaveGuardShow"
    >
      <div class="leave-guard-tip">
        当前 YAML 源码存在尚未应用到表格的改动。请选择「应用并切换」「放弃改动并切换」或「留在本页」。
      </div>
      <template #footer>
        <NSpace justify="end">
          <NButton size="small" @click="stayOnYamlTab">留在本页</NButton>
          <NButton size="small" type="warning" secondary @click="discardYamlAndSwitch">
            放弃改动并切换
          </NButton>
          <NButton size="small" type="primary" @click="applyYamlAndSwitch">
            应用并切换
          </NButton>
        </NSpace>
      </template>
    </NModal>

    <NModal
      v-model:show="addColModalVisible"
      preset="card"
      title="新增 DDT 参数列"
      style="width: 380px; max-width: 95vw"
    >
      <NInput
        v-model:value="newColName"
        placeholder="输入参数名，例如 quantity 或 expected_status"
        class="mono-text"
        @keyup.enter="handleAddColumn"
      />
      <template #footer>
        <NSpace justify="end">
          <NButton @click="addColModalVisible = false">取消</NButton>
          <NButton type="primary" @click="handleAddColumn">确定</NButton>
        </NSpace>
      </template>
    </NModal>
  </div>
</template>

<style scoped>
.ddt-editor {
  width: 100%;
}

.table-scroll {
  width: 100%;
  overflow-x: auto;
}

.col-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}

.leave-guard-tip {
  font-size: 13px;
  line-height: 1.7;
}
</style>
