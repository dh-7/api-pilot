<script lang="ts">
function isJsonValueEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') {
    return false;
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    return a.every((item, idx) => isJsonValueEqual(item, b[idx]));
  }
  const objA = a as Record<string, unknown>;
  const objB = b as Record<string, unknown>;
  const keysA = Object.keys(objA);
  const keysB = Object.keys(objB);
  if (keysA.length !== keysB.length) return false;
  return keysA.every(
    (key) =>
      Object.prototype.hasOwnProperty.call(objB, key) && isJsonValueEqual(objA[key], objB[key]),
  );
}

/** 判断 JSON 源码文本解析后的语义是否与目标对象一致（忽略空白与键顺序差异）。 */
export function isJsonTextSemanticallyEqual(rawText: string, obj: unknown): boolean {
  try {
    const parsed = JSON.parse(rawText || '{}') as unknown;
    return isJsonValueEqual(parsed, obj);
  } catch {
    return false;
  }
}
</script>

<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import {
  NAlert,
  NButton,
  NInput,
  NRadioButton,
  NRadioGroup,
  NSelect,
  NSpace,
  NTag,
  useMessage,
} from 'naive-ui';
import { Plus, Trash2, Upload } from 'lucide-vue-next';
import CodeEditor from '@/components/common/CodeEditor.vue';

const MAX_SINGLE_FILE_BYTES = 2 * 1024 * 1024;
const MAX_TOTAL_FILES_BYTES = 8 * 1024 * 1024;

interface MultipartFormRow {
  field: string;
  kind: 'text' | 'file';
  textValue: string;
  filename: string;
  contentType: string;
  contentBase64: string;
  contentText: string;
  fileInputMode: 'binary' | 'text';
  byteSize: number;
}

interface Props {
  modelValue: Record<string, unknown>;
}

const props = defineProps<Props>();
const emit = defineEmits<{
  'update:modelValue': [value: Record<string, unknown>];
}>();

const message = useMessage();
const editMode = ref<'form' | 'json'>('form');
const hasComplexArray = ref(false);
const rows = ref<MultipartFormRow[]>([]);
const jsonRaw = ref('{}');
let syncing = false;

function estimateBase64Bytes(b64: string): number {
  const clean = b64.trim();
  if (!clean) return 0;
  const padding = clean.endsWith('==') ? 2 : clean.endsWith('=') ? 1 : 0;
  return Math.max(0, Math.floor((clean.length * 3) / 4) - padding);
}

function measureUtf8Bytes(text: string): number {
  return new TextEncoder().encode(text).length;
}

function canRepresentAsSimpleRows(obj: Record<string, unknown>): boolean {
  for (const val of Object.values(obj || {})) {
    if (Array.isArray(val)) {
      return false;
    }
  }
  return true;
}

function buildRowsFromObject(obj: Record<string, unknown>): MultipartFormRow[] {
  const nextRows: MultipartFormRow[] = [];
  for (const [k, rawVal] of Object.entries(obj || {})) {
    if (rawVal && typeof rawVal === 'object' && !Array.isArray(rawVal)) {
      const f = rawVal as Record<string, unknown>;
      const b64 = typeof f.content_base64 === 'string' ? f.content_base64 : '';
      const txt = f.content !== undefined && f.content !== null ? String(f.content) : '';
      nextRows.push({
        field: k,
        kind: 'file',
        textValue: '',
        filename: String(f.filename ?? `${k}.bin`),
        contentType: String(f.content_type ?? 'application/octet-stream'),
        contentBase64: b64,
        contentText: txt,
        fileInputMode: b64 ? 'binary' : 'text',
        byteSize: b64 ? estimateBase64Bytes(b64) : new TextEncoder().encode(txt).length,
      });
    } else {
      nextRows.push({
        field: k,
        kind: 'text',
        textValue: rawVal === undefined || rawVal === null ? '' : String(rawVal),
        filename: 'sample.txt',
        contentType: 'text/plain',
        contentBase64: '',
        contentText: '',
        fileInputMode: 'text',
        byteSize: 0,
      });
    }
  }
  return nextRows;
}

function hydrateFromObject(obj: Record<string, unknown>): void {
  syncing = true;
  const safe = obj || {};
  jsonRaw.value = JSON.stringify(safe, null, 2);
  if (!canRepresentAsSimpleRows(safe)) {
    hasComplexArray.value = true;
    editMode.value = 'json';
    syncing = false;
    return;
  }
  hasComplexArray.value = false;
  rows.value = buildRowsFromObject(safe);
  syncing = false;
}

/** 仅同步结构化行，不触碰 jsonRaw，避免覆盖用户正在编辑的 JSON 文本与光标。 */
function syncRowsFromObject(obj: Record<string, unknown>): void {
  if (!canRepresentAsSimpleRows(obj)) {
    hasComplexArray.value = true;
    return;
  }
  syncing = true;
  hasComplexArray.value = false;
  rows.value = buildRowsFromObject(obj);
  syncing = false;
}

let initialized = false;
watch(
  () => props.modelValue,
  (next) => {
    const incoming = next || {};
    if (!initialized) {
      initialized = true;
      hydrateFromObject(incoming);
      return;
    }
    if (isJsonTextSemanticallyEqual(jsonRaw.value, incoming)) {
      // 自身合法 emit 的回写：保留用户输入格式与光标，仅按需同步结构化行
      if (editMode.value === 'json') {
        syncRowsFromObject(incoming);
      }
      return;
    }
    hydrateFromObject(incoming);
  },
  { immediate: true, deep: true },
);

const totalBinaryBytes = computed(() =>
  rows.value.reduce((acc, r) => (r.kind === 'file' ? acc + r.byteSize : acc), 0),
);

const duplicateFieldNames = computed<string[]>(() => {
  const counts = new Map<string, number>();
  for (const r of rows.value) {
    const key = r.field.trim();
    if (!key) continue;
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return Array.from(counts.entries())
    .filter(([, count]) => count > 1)
    .map(([name]) => name);
});

function nextDefaultFileField(): string {
  const existing = new Set(rows.value.map((r) => r.field.trim()).filter(Boolean));
  if (!existing.has('file')) return 'file';
  let idx = 2;
  while (existing.has(`file_${idx}`)) {
    idx += 1;
  }
  return `file_${idx}`;
}

function serializeRows(): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const r of rows.value) {
    const key = r.field.trim();
    if (!key) continue;
    if (r.kind === 'text') {
      out[key] = r.textValue;
    } else if (r.fileInputMode === 'binary' && r.contentBase64) {
      out[key] = {
        filename: r.filename || `${key}.bin`,
        content_type: r.contentType || 'application/octet-stream',
        content_base64: r.contentBase64,
      };
    } else {
      out[key] = {
        filename: r.filename || `${key}.txt`,
        content_type: r.contentType || 'text/plain',
        content: r.contentText,
      };
    }
  }
  return out;
}

function emitRows(): void {
  if (syncing) return;
  const out = serializeRows();
  jsonRaw.value = JSON.stringify(out, null, 2);
  emit('update:modelValue', out);
}

function handleJsonUpdate(raw: string): void {
  jsonRaw.value = raw;
  try {
    const parsed = JSON.parse(raw || '{}') as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      hasComplexArray.value = !canRepresentAsSimpleRows(parsed as Record<string, unknown>);
      emit('update:modelValue', parsed as Record<string, unknown>);
    }
  } catch {
    // 容忍编辑过程中的未闭合 JSON
  }
}

function switchMode(next: 'form' | 'json'): void {
  if (next === 'form') {
    try {
      const parsed = JSON.parse(jsonRaw.value || '{}') as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        message.error('请先确保 JSON 源码是合法对象后再切换表单');
        return;
      }
      if (!canRepresentAsSimpleRows(parsed as Record<string, unknown>)) {
        message.warning('当前包含同字段多文件数组，请保持在 JSON 源码模式编辑');
        return;
      }
      hydrateFromObject(parsed as Record<string, unknown>);
    } catch {
      message.error('JSON 源码语法错误，无法切回表单模式');
      return;
    }
  }
  editMode.value = next;
}

function addRow(kind: 'text' | 'file'): void {
  rows.value.push({
    field: kind === 'file' ? nextDefaultFileField() : '',
    kind,
    textValue: '',
    filename: 'upload.txt',
    contentType: kind === 'file' ? 'application/octet-stream' : 'text/plain',
    contentBase64: '',
    contentText: '',
    fileInputMode: 'text',
    byteSize: 0,
  });
  emitRows();
}

function removeRow(idx: number): void {
  rows.value.splice(idx, 1);
  emitRows();
}

function handleLocalFileChange(idx: number, evt: Event): void {
  const input = evt.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = '';
  if (!file) return;
  if (file.size > MAX_SINGLE_FILE_BYTES) {
    message.error(`单个文件不能超过 2 MiB（当前 ${(file.size / 1024 / 1024).toFixed(2)} MiB）`);
    return;
  }
  const existingOtherBytes = rows.value.reduce(
    (sum, r, i) => (i !== idx && r.kind === 'file' ? sum + r.byteSize : sum),
    0,
  );
  if (existingOtherBytes + file.size > MAX_TOTAL_FILES_BYTES) {
    message.error('单用例全部上传文件总大小不能超过 8 MiB');
    return;
  }

  const reader = new FileReader();
  reader.onload = () => {
    const res = typeof reader.result === 'string' ? reader.result : '';
    const commaIdx = res.indexOf(',');
    const pureB64 = commaIdx >= 0 ? res.slice(commaIdx + 1) : res;
    const row = rows.value[idx];
    if (!row) return;
    row.filename = file.name;
    row.contentType = file.type || 'application/octet-stream';
    row.contentBase64 = pureB64;
    row.fileInputMode = 'binary';
    row.byteSize = file.size;
    emitRows();
    message.success(`已载入文件 ${file.name}`);
  };
  reader.onerror = () => {
    message.error('读取本地文件失败');
  };
  reader.readAsDataURL(file);
}
</script>

<template>
  <div class="mp-editor">
    <div class="mp-toolbar">
      <NRadioGroup :value="editMode" size="small" @update:value="switchMode">
        <NRadioButton value="form">可视化表单</NRadioButton>
        <NRadioButton value="json">JSON 源码</NRadioButton>
      </NRadioGroup>
      <NTag v-if="totalBinaryBytes > 0" size="tiny" type="info" :bordered="false">
        已附加文件 {{ (totalBinaryBytes / 1024).toFixed(1) }} KB / 8 MB
      </NTag>
    </div>

    <NAlert v-if="hasComplexArray" type="info" size="small" style="margin-bottom: 8px">
      当前包含同字段多文件数组结构，已自动保持在 JSON 源码模式以确保无损编辑。
    </NAlert>
    <NAlert
      v-if="editMode === 'form' && duplicateFieldNames.length > 0"
      type="warning"
      size="small"
      style="margin-bottom: 8px"
    >
      检测到重复字段名：{{ duplicateFieldNames.join(', ') }}。表单模式保存时同名字段会被后者覆盖，如需多文件数组请改用 JSON 源码模式。
    </NAlert>

    <div v-if="editMode === 'form'" class="mp-rows">
      <div v-for="(row, idx) in rows" :key="idx" class="mp-row-card">
        <div class="mp-row-top">
          <NInput
            v-model:value="row.field"
            size="small"
            placeholder="字段名，如 file"
            class="mono-text"
            style="width: 150px"
            @update:value="emitRows"
          />
          <NSelect
            v-model:value="row.kind"
            size="small"
            style="width: 110px"
            :options="[
              { label: '上传文件', value: 'file' },
              { label: '文本字段', value: 'text' },
            ]"
            @update:value="emitRows"
          />
          <template v-if="row.kind === 'text'">
            <NInput
              v-model:value="row.textValue"
              size="small"
              placeholder="字段值（支持 {{var}}）"
              class="mono-text"
              style="flex: 1"
              @update:value="emitRows"
            />
          </template>
          <template v-else>
            <NInput
              v-model:value="row.filename"
              size="small"
              placeholder="filename"
              class="mono-text"
              style="width: 145px"
              @update:value="emitRows"
            />
            <NInput
              v-model:value="row.contentType"
              size="small"
              placeholder="Content-Type"
              class="mono-text"
              style="flex: 1"
              @update:value="emitRows"
            />
            <label class="file-pick-btn">
              <Upload :size="12" />
              <span>选本地文件</span>
              <input type="file" hidden @change="handleLocalFileChange(idx, $event)" />
            </label>
          </template>
          <NButton size="small" type="error" quaternary @click="removeRow(idx)">
            <template #icon><Trash2 :size="14" /></template>
          </NButton>
        </div>

        <div v-if="row.kind === 'file'" class="mp-file-body">
          <NSpace v-if="row.fileInputMode === 'binary'" align="center" :size="8">
            <NTag size="tiny" type="success" :bordered="false" class="mono-text">
              Base64 已就绪 ({{ (row.byteSize / 1024).toFixed(1) }} KB)
            </NTag>
            <NButton
              size="tiny"
              quaternary
              @click="
                () => {
                  row.fileInputMode = 'text';
                  row.contentBase64 = '';
                  row.byteSize = measureUtf8Bytes(row.contentText);
                  emitRows();
                }
              "
            >
              切换为纯文本内容
            </NButton>
          </NSpace>
          <NInput
            v-else
            v-model:value="row.contentText"
            size="small"
            placeholder="文件文本内容（或点击右上角“选本地文件”上传二进制）"
            class="mono-text"
            @update:value="
              () => {
                row.byteSize = measureUtf8Bytes(row.contentText);
                emitRows();
              }
            "
          />
        </div>
      </div>

      <NSpace :size="8">
        <NButton size="small" dashed @click="addRow('file')">
          <template #icon><Plus :size="13" /></template>
          添加文件字段
        </NButton>
        <NButton size="small" dashed @click="addRow('text')">
          <template #icon><Plus :size="13" /></template>
          添加文本字段
        </NButton>
      </NSpace>
    </div>

    <CodeEditor
      v-else
      :model-value="jsonRaw"
      language="json"
      min-height="120px"
      max-height="260px"
      @update:model-value="handleJsonUpdate"
    />
  </div>
</template>

<style scoped>
.mp-editor {
  width: 100%;
}

.mp-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 8px;
}

.mp-rows {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.mp-row-card {
  border: 1px solid var(--ap-border-subtle);
  border-radius: 6px;
  padding: 8px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.mp-row-top {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.file-pick-btn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 4px 10px;
  font-size: 12px;
  border-radius: 4px;
  border: 1px dashed rgba(16, 185, 129, 0.6);
  color: #10b981;
  cursor: pointer;
  user-select: none;
}

.file-pick-btn:hover {
  background-color: rgba(16, 185, 129, 0.08);
}

.mp-file-body {
  padding-left: 2px;
}
</style>
