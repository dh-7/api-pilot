<script lang="ts">
import { computed as vueComputed, ref as vueRef } from 'vue';
import { ApiClientError, extractApiErrorMessage } from '@/api/client';
import type {
  DataFileRead as DataFileRecord,
  DataFileSummary as DataFileSummaryRecord,
  DataFileUpsert,
} from '@/api/types';

export interface DataFileSavableState {
  detailLoading: boolean;
  saving: boolean;
  selectedFilename: string | null;
  currentFile: { filename?: string | null } | null;
}

export function canSaveDataFileState(state: DataFileSavableState): boolean {
  return (
    !state.detailLoading &&
    !state.saving &&
    state.selectedFilename !== null &&
    state.currentFile !== null &&
    state.currentFile.filename === state.selectedFilename
  );
}

export type DataFileDirtyConfirmDiscard = (
  currentFilename: string | null,
) => boolean | Promise<boolean>;

/**
 * 切换数据文件前的未应用 YAML 草稿门禁：
 * - 同一文件或草稿干净直接放行；
 * - 存在未应用草稿时必须二次确认，取消则保留原选择与编辑器草稿。
 */
export function confirmSwitchDataFileWhenDirty(
  currentFilename: string | null,
  nextFilename: string,
  isYamlDirty: boolean,
  confirmDiscard: DataFileDirtyConfirmDiscard,
): boolean | Promise<boolean> {
  if (nextFilename === currentFilename) return true;
  if (!isYamlDirty) return true;
  const confirmed = confirmDiscard(currentFilename);
  if (typeof confirmed === 'boolean') return confirmed;
  return confirmed.then((value) => value === true);
}

export type DataFileProjectChangeOutcome = 'clean' | 'discarded' | 'reverted';

export interface DataFileProjectChangeGuardInput {
  prevPid: number;
  nextPid: number;
  isYamlDirty: boolean;
  confirmDiscard: (prevPid: number, nextPid: number) => boolean | Promise<boolean>;
  onDiscard: () => void;
  onRevert: (prevPid: number) => void;
}

/**
 * 项目切换脏态门禁：存在未应用 YAML 草稿时必须二次确认；
 * 取消则回切原项目并保留草稿，确认后才重置并加载新项目文件。
 */
export async function handleProjectChangeWithDirtyGuard(
  input: DataFileProjectChangeGuardInput,
): Promise<DataFileProjectChangeOutcome> {
  if (!input.isYamlDirty) {
    input.onDiscard();
    return 'clean';
  }
  const confirmed = await input.confirmDiscard(input.prevPid, input.nextPid);
  if (confirmed) {
    input.onDiscard();
    return 'discarded';
  }
  input.onRevert(input.prevPid);
  return 'reverted';
}

/** 删除确认文案：删除当前正在编辑且存在未应用 YAML 草稿的文件时明确提示草稿将丢失。 */
export function buildDataFileDeleteConfirmText(
  filename: string,
  selectedFilename: string | null,
  isYamlDirty: boolean,
): string {
  const base = `确定删除 data/${filename} 吗？`;
  if (filename === selectedFilename && isYamlDirty) {
    return `${base}当前存在未应用的 YAML 草稿，删除后将一并丢失。`;
  }
  return base;
}

export interface DataFileEditorNotify {
  warning?: (msg: string) => void;
  success?: (msg: string) => void;
  error?: (msg: string) => void;
}

export interface DataFileEditorControllerDeps {
  getPid: () => number;
  listDataFiles: (pid: number) => Promise<DataFileSummaryRecord[]>;
  getDataFile: (pid: number, filename: string) => Promise<DataFileRecord>;
  upsertDataFile: (pid: number, filename: string, payload: DataFileUpsert) => Promise<DataFileRecord>;
  notify?: DataFileEditorNotify;
  isYamlDirty?: () => boolean;
  confirmDiscardYamlDraft?: DataFileDirtyConfirmDiscard;
  setYamlDirty?: (dirty: boolean) => void;
}

/** 纯状态竞态守卫控制器：切换文件/项目与保存均按递增序号丢弃过期响应。 */
export function createDataFileEditorController(deps: DataFileEditorControllerDeps) {
  let filesLoadSeq = 0;
  let detailLoadSeq = 0;

  const files = vueRef<DataFileSummaryRecord[]>([]);
  const selectedFilename = vueRef<string | null>(null);
  const currentFile = vueRef<DataFileRecord | null>(null);
  const rowsData = vueRef<Array<Record<string, unknown>>>([]);
  const listLoading = vueRef(false);
  const detailLoading = vueRef(false);
  const saving = vueRef(false);

  const canSaveCurrentFile = vueComputed(() =>
    canSaveDataFileState({
      detailLoading: detailLoading.value,
      saving: saving.value,
      selectedFilename: selectedFilename.value,
      currentFile: currentFile.value,
    }),
  );

  function notifyError(error: unknown): void {
    deps.notify?.error?.(extractApiErrorMessage(error));
  }

  function readYamlDirty(): boolean {
    return deps.isYamlDirty?.() ?? false;
  }

  function markYamlClean(): void {
    deps.setYamlDirty?.(false);
  }

  function confirmDiscardYaml(currentFilename: string | null): boolean | Promise<boolean> {
    return deps.confirmDiscardYamlDraft
      ? deps.confirmDiscardYamlDraft(currentFilename)
      : false;
  }

  async function selectFileDirect(filename: string): Promise<void> {
    const reqPid = deps.getPid();
    const seq = ++detailLoadSeq;
    // 立即清空并锁定旧编辑器状态，避免旧文件 A 的 rowsData 挂在新选中文件 B 名下
    selectedFilename.value = filename;
    currentFile.value = null;
    rowsData.value = [];
    detailLoading.value = true;
    try {
      const detail = await deps.getDataFile(reqPid, filename);
      if (seq !== detailLoadSeq || deps.getPid() !== reqPid || selectedFilename.value !== filename) {
        return;
      }
      currentFile.value = detail;
      rowsData.value = detail.rows.map((row) => ({ ...row }));
    } catch (error) {
      if (seq === detailLoadSeq && deps.getPid() === reqPid) {
        selectedFilename.value = null;
        currentFile.value = null;
        rowsData.value = [];
        notifyError(error);
      }
    } finally {
      if (seq === detailLoadSeq) {
        detailLoading.value = false;
      }
    }
  }

  async function selectFile(filename: string): Promise<void> {
    if (selectedFilename.value === filename) return;
    const gate = confirmSwitchDataFileWhenDirty(
      selectedFilename.value,
      filename,
      readYamlDirty(),
      confirmDiscardYaml,
    );
    const allowed = typeof gate === 'boolean' ? gate : await gate;
    if (!allowed) return;
    markYamlClean();
    await selectFileDirect(filename);
  }

  async function loadFiles(): Promise<void> {
    const reqPid = deps.getPid();
    if (!Number.isInteger(reqPid) || reqPid <= 0) return;
    const seq = ++filesLoadSeq;
    listLoading.value = true;
    try {
      const list = await deps.listDataFiles(reqPid);
      if (seq !== filesLoadSeq || deps.getPid() !== reqPid) return;
      files.value = list;
      const selectedMissing =
        selectedFilename.value !== null &&
        !list.some((f) => f.filename === selectedFilename.value);
      if (selectedMissing && !readYamlDirty()) {
        selectedFilename.value = null;
        currentFile.value = null;
        rowsData.value = [];
        markYamlClean();
      }
      if (!selectedFilename.value && !readYamlDirty() && list.length > 0) {
        const allowed = await confirmSwitchDataFileWhenDirty(
          selectedFilename.value,
          list[0].filename,
          readYamlDirty(),
          confirmDiscardYaml,
        );
        if (allowed) {
          markYamlClean();
          await selectFileDirect(list[0].filename);
        }
      }
    } catch (error) {
      if (seq !== filesLoadSeq || deps.getPid() !== reqPid) return;
      notifyError(error);
    } finally {
      if (seq === filesLoadSeq) {
        listLoading.value = false;
      }
    }
  }

  async function handleSaveRows(): Promise<void> {
    if (!canSaveCurrentFile.value || !currentFile.value) return;
    if (rowsData.value.length === 0) {
      deps.notify?.warning?.('数据文件至少需要保留 1 行数据');
      return;
    }
    const targetPid = deps.getPid();
    const targetFilename = currentFile.value.filename;
    saving.value = true;
    try {
      const saved = await deps.upsertDataFile(targetPid, targetFilename, {
        rows: rowsData.value,
      });
      if (deps.getPid() !== targetPid || selectedFilename.value !== targetFilename) return;
      currentFile.value = saved;
      rowsData.value = saved.rows.map((row) => ({ ...row }));
      deps.notify?.success?.(`已保存 ${saved.data_file}（${saved.row_count} 行）`);
      await loadFiles();
    } catch (error) {
      if (deps.getPid() !== targetPid || selectedFilename.value !== targetFilename) return;
      notifyError(error);
    } finally {
      saving.value = false;
    }
  }

  function resetForProjectChange(): void {
    filesLoadSeq += 1;
    detailLoadSeq += 1;
    listLoading.value = false;
    detailLoading.value = false;
    selectedFilename.value = null;
    currentFile.value = null;
    rowsData.value = [];
  }

  return {
    files,
    selectedFilename,
    currentFile,
    rowsData,
    listLoading,
    detailLoading,
    saving,
    canSaveCurrentFile,
    loadFiles,
    selectFile,
    handleSaveRows,
    resetForProjectChange,
  };
}

export const createDataFileSelectionGuard = createDataFileEditorController;

/** 对照后端 normalize_ddt_target_filename 语义，将文件名统一为小写 `.yaml` 比较键。 */
export function normalizeDataFileNameForCompare(rawName: string): string {
  const raw = (rawName ?? '').trim().replace(/\\/g, '/');
  const base = raw.split('/').pop() ?? '';
  const stem = base.replace(/\.(yaml|yml|csv|xlsx)$/i, '');
  const cleanStem =
    stem.replace(/[^a-zA-Z0-9._-]+/g, '_').replace(/^[._-]+|[._-]+$/g, '') || 'dataset';
  return `${cleanStem.slice(0, 64).toLowerCase()}.yaml`;
}

/** 新建弹窗默认给出不与现有列表撞名的建议文件名。 */
export function suggestAvailableDataFileName(
  existingFilenames: ReadonlyArray<string>,
  baseStem = 'orders',
): string {
  const existing = new Set(existingFilenames.map(normalizeDataFileNameForCompare));
  const safeBase =
    normalizeDataFileNameForCompare(baseStem).replace(/\.yaml$/, '') || 'dataset';
  let candidate = `${safeBase}.yaml`;
  let index = 1;
  while (existing.has(candidate)) {
    index += 1;
    candidate = `${safeBase}_${index}.yaml`;
  }
  return candidate;
}

export interface DataFileWriteStrategy<T> {
  targetFilename: string;
  existingFilenames: ReadonlyArray<string>;
  write: (overwrite: boolean) => Promise<T>;
  confirmOverwrite: (normalizedFilename: string) => Promise<boolean>;
}

export type DataFileWriteOutcome<T> =
  | { status: 'saved'; overwrote: boolean; confirmTriggered: boolean; result: T }
  | { status: 'cancelled'; overwrote: false; confirmTriggered: boolean }
  | { status: 'error'; overwrote: boolean; confirmTriggered: boolean; error: unknown };

function isDataFileConflictError(error: unknown): boolean {
  if (error instanceof ApiClientError) return error.status === 409;
  if (typeof error === 'object' && error !== null && 'response' in error) {
    const response = (error as { response?: { status?: unknown } }).response;
    return response?.status === 409;
  }
  return false;
}

/**
 * 新建数据文件 / 导入表格共用的防误覆写策略：
 * 1. 默认以 overwrite=false 写入，命中已有同名（大小写与扩展名归一化）时不直接发请求；
 * 2. 命中前端查重或后端返回 409 时都必须经二次确认，取消则保留原文件；
 * 3. 仅确认后才以 overwrite=true 覆盖写入。
 */
export async function resolveCreateOrImportOverwrite<T>(
  strategy: DataFileWriteStrategy<T>,
): Promise<DataFileWriteOutcome<T>> {
  const targetKey = normalizeDataFileNameForCompare(strategy.targetFilename);
  const existingKeys = new Set(strategy.existingFilenames.map(normalizeDataFileNameForCompare));
  let confirmTriggered = false;

  const confirm = async (): Promise<boolean> => {
    confirmTriggered = true;
    return strategy.confirmOverwrite(targetKey);
  };

  if (existingKeys.has(targetKey)) {
    if (!(await confirm())) {
      return { status: 'cancelled', overwrote: false, confirmTriggered };
    }
    try {
      const result = await strategy.write(true);
      return { status: 'saved', overwrote: true, confirmTriggered, result };
    } catch (error) {
      return { status: 'error', overwrote: true, confirmTriggered, error };
    }
  }

  try {
    const result = await strategy.write(false);
    return { status: 'saved', overwrote: false, confirmTriggered, result };
  } catch (error) {
    if (!isDataFileConflictError(error)) {
      return { status: 'error', overwrote: false, confirmTriggered, error };
    }
    // 前端文件列表可能滞后：后端 409 同样进入二次确认，绝不静默覆盖
    if (!(await confirm())) {
      return { status: 'cancelled', overwrote: false, confirmTriggered };
    }
    try {
      const result = await strategy.write(true);
      return { status: 'saved', overwrote: true, confirmTriggered, result };
    } catch (retryError) {
      return { status: 'error', overwrote: true, confirmTriggered, error: retryError };
    }
  }
}
</script>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  NButton,
  NCard,
  NDropdown,
  NEmpty,
  NInput,
  NList,
  NListItem,
  NModal,
  NPopconfirm,
  NSpace,
  NSpin,
  NTag,
  NUpload,
  useDialog,
  useMessage,
  type DropdownOption,
  type UploadCustomRequestOptions,
} from 'naive-ui';
import { Download, Plus, RefreshCw, Save, Table2, Trash2, Upload } from 'lucide-vue-next';
import { useAsyncAction } from '@/composables/useAsyncAction';
import {
  deleteDataFile,
  exportDataFile,
  getDataFile,
  importDataFile,
  listDataFiles,
  upsertDataFile,
} from '@/api/dataFiles';
import DdtGridEditor from '@/components/common/DdtGridEditor.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import { downloadBlobFile } from '@/utils/format';

const route = useRoute();
const router = useRouter();
const message = useMessage();
const dialog = useDialog();
const { runAction } = useAsyncAction(message);
const pid = computed(() => Number(route.params.pid));

const ddtYamlDirty = ref(false);
let revertingPid: number | null = null;

const {
  files,
  selectedFilename,
  currentFile,
  rowsData,
  listLoading,
  detailLoading,
  saving,
  canSaveCurrentFile,
  loadFiles,
  selectFile,
  handleSaveRows,
  resetForProjectChange,
} = createDataFileEditorController({
  getPid: () => pid.value,
  listDataFiles,
  getDataFile,
  upsertDataFile,
  notify: {
    warning: (msg) => message.warning(msg),
    success: (msg) => message.success(msg),
    error: (msg) => message.error(msg),
  },
  isYamlDirty: () => ddtYamlDirty.value,
  confirmDiscardYamlDraft: () => confirmDiscardYamlDraft(),
  setYamlDirty: (dirty) => {
    ddtYamlDirty.value = dirty;
  },
});

const createModalVisible = ref(false);
const newFilename = ref('orders.yaml');

function confirmDiscardYamlDraft(): Promise<boolean> {
  return new Promise((resolve) => {
    dialog.warning({
      title: '放弃未应用的 YAML 草稿？',
      content: '当前数据文件有未应用的 YAML 草稿，切换文件将丢失未应用修改，是否继续？',
      positiveText: '继续切换',
      negativeText: '取消',
      onPositiveClick: () => resolve(true),
      onNegativeClick: () => resolve(false),
      onClose: () => resolve(false),
      onMaskClick: () => resolve(false),
    });
  });
}

function confirmDiscardYamlDraftForProjectChange(): Promise<boolean> {
  return new Promise((resolve) => {
    dialog.warning({
      title: '放弃未应用的 YAML 草稿？',
      content: '当前数据文件有未应用的 YAML 草稿，切换项目将丢弃这些未应用修改，是否继续？',
      positiveText: '继续切换',
      negativeText: '取消',
      onPositiveClick: () => resolve(true),
      onNegativeClick: () => resolve(false),
      onClose: () => resolve(false),
      onMaskClick: () => resolve(false),
    });
  });
}

function confirmDataFileOverwrite(normalizedFilename: string): Promise<boolean> {
  return new Promise((resolve) => {
    dialog.warning({
      title: '确认覆盖数据文件',
      content: `数据文件 \`data/${normalizedFilename}\` 已存在，覆盖将永久替换原有数据行，是否确认覆盖？`,
      positiveText: '确认覆盖',
      negativeText: '取消',
      onPositiveClick: () => resolve(true),
      onNegativeClick: () => resolve(false),
      onClose: () => resolve(false),
      onMaskClick: () => resolve(false),
    });
  });
}

function openCreateModal(): void {
  newFilename.value = suggestAvailableDataFileName(files.value.map((item) => item.filename));
  createModalVisible.value = true;
}

async function handleCreateFile(): Promise<void> {
  const cleanName = newFilename.value.trim();
  if (!cleanName || (!cleanName.endsWith('.yaml') && !cleanName.endsWith('.yml'))) {
    message.warning('文件名必须以 .yaml 或 .yml 结尾');
    return;
  }
  const targetPid = pid.value;
  const outcome = await runAction(async () => {
    const res = await resolveCreateOrImportOverwrite({
      targetFilename: cleanName,
      existingFilenames: files.value.map((item) => item.filename),
      write: (overwrite) =>
        upsertDataFile(
          targetPid,
          cleanName,
          { rows: [{ case_label: 'sample_row_1', value: 1 }] },
          { overwrite },
        ),
      confirmOverwrite: (name) => confirmDataFileOverwrite(name),
    });
    if (res.status === 'error') throw res.error;
    return res;
  });
  if (!outcome || outcome.status !== 'saved') return;
  if (pid.value !== targetPid) return;
  createModalVisible.value = false;
  await loadFiles();
  await selectFile(cleanName);
  message.success(`已创建 data/${cleanName}`);
}

async function handleDeleteFile(filename: string): Promise<void> {
  await runAction(async () => {
    await deleteDataFile(pid.value, filename);
    if (selectedFilename.value === filename) {
      selectedFilename.value = null;
      currentFile.value = null;
      rowsData.value = [];
      ddtYamlDirty.value = false;
    }
    await loadFiles();
  }, { successMessage: `已删除 data/${filename}` });
}

const exportFormatOptions: DropdownOption[] = [
  { label: '导出 YAML (.yaml)', key: 'yaml' },
  { label: '导出 CSV (.csv，防公式注入)', key: 'csv' },
  { label: '导出 Excel (.xlsx，防公式注入)', key: 'xlsx' },
];

async function handleImportTabular(options: UploadCustomRequestOptions): Promise<void> {
  const file = options.file.file;
  if (!file) {
    options.onError();
    return;
  }
  const targetPid = pid.value;
  const outcome = await runAction(async () => {
    const res = await resolveCreateOrImportOverwrite({
      targetFilename: file.name,
      existingFilenames: files.value.map((item) => item.filename),
      write: (overwrite) => importDataFile(targetPid, file, { overwrite }),
      confirmOverwrite: (name) => confirmDataFileOverwrite(name),
    });
    if (res.status === 'error') throw res.error;
    return res;
  });
  if (!outcome) {
    options.onError();
    return;
  }
  if (outcome.status !== 'saved') {
    // 用户取消覆盖：保留原文件，不视为上传失败
    options.onFinish();
    return;
  }
  if (pid.value !== targetPid) {
    options.onFinish();
    return;
  }
  const saved = outcome.result;
  message.success(`已导入 ${saved.data_file}（${saved.row_count} 行）`);
  await loadFiles();
  await selectFile(saved.filename);
  options.onFinish();
}

async function handleExportFormat(key: string): Promise<void> {
  if (!canSaveCurrentFile.value || !currentFile.value) return;
  const targetFilename = currentFile.value.filename;
  const fmt = key as 'yaml' | 'csv' | 'xlsx';
  await runAction(async () => {
    const blob = await exportDataFile(pid.value, targetFilename, fmt);
    const stem = targetFilename.replace(/\.(yaml|yml)$/i, '');
    downloadBlobFile(`${stem}.${fmt}`, blob);
    message.success(`已导出 ${stem}.${fmt}`);
  });
}

function handleRowsDataUpdate(value: Array<Record<string, unknown>>): void {
  rowsData.value = value;
}

function deleteDataFileConfirmText(filename: string): string {
  return buildDataFileDeleteConfirmText(
    filename,
    selectedFilename.value,
    ddtYamlDirty.value,
  );
}

async function handleSave(): Promise<void> {
  if (ddtYamlDirty.value) {
    message.warning('当前数据文件有未应用的 YAML 草稿，请先应用 YAML 改动或放弃改动后再保存');
    return;
  }
  await handleSaveRows();
}

watch(pid, (nextPid, oldPid) => {
  if (revertingPid !== null) {
    const targetPid = revertingPid;
    revertingPid = null;
    if (nextPid === targetPid) {
      // 回切原项目：保留当前草稿与脏态，不重置也不重新加载
      return;
    }
  }
  const prevPid = oldPid ?? nextPid;
  void handleProjectChangeWithDirtyGuard({
    prevPid,
    nextPid,
    isYamlDirty: ddtYamlDirty.value,
    confirmDiscard: () => confirmDiscardYamlDraftForProjectChange(),
    onDiscard: () => {
      resetForProjectChange();
      ddtYamlDirty.value = false;
      void loadFiles();
    },
    onRevert: (targetPid) => {
      ddtYamlDirty.value = true;
      revertingPid = targetPid;
      void router
        .replace({
          name: 'project-data-files',
          params: { pid: String(targetPid) },
        })
        .catch(() => {
          if (revertingPid === targetPid) revertingPid = null;
        });
    },
  });
});

watch(selectedFilename, () => {
  ddtYamlDirty.value = false;
});

onMounted(() => {
  void loadFiles();
});
</script>

<template>
  <div class="ap-page">
    <PageHeader
      title="DDT 数据文件"
      subtitle="维护参数化测试数据表（YAML / CSV / Excel），供用例运行期按行展开执行。"
    >
      <template #title-extra>
        <NTag size="small" :bordered="false" class="mono-text">{{ files.length }} 个文件</NTag>
      </template>
      <template #actions>
        <NUpload
          accept=".csv,.xlsx,.yaml,.yml"
          :show-file-list="false"
          :custom-request="handleImportTabular"
        >
          <NButton size="small" secondary>
            <template #icon><Upload :size="14" /></template>
            导入表格
          </NButton>
        </NUpload>
        <NButton
          size="small"
          quaternary
          :loading="listLoading"
          aria-label="刷新数据文件"
          title="刷新"
          @click="loadFiles"
        >
          <template #icon><RefreshCw :size="14" /></template>
        </NButton>
        <NButton size="small" type="primary" @click="openCreateModal">
          <template #icon><Plus :size="14" /></template>
          新建数据文件
        </NButton>
      </template>
    </PageHeader>

    <div class="split-layout">
      <NCard title="文件列表" size="small">
        <NSpin :show="listLoading">
          <EmptyState
            v-if="files.length === 0"
            compact
            :icon="Table2"
            title="暂无数据文件"
            description="新建或导入 CSV / Excel / YAML 文件以驱动参数化测试。"
          />
          <NList v-else bordered hoverable clickable>
            <NListItem
              v-for="item in files"
              :key="item.filename"
              :class="{ 'selected-item': item.filename === selectedFilename }"
              @click="selectFile(item.filename)"
            >
              <div class="file-row">
                <div>
                  <div class="mono-text" style="font-weight: 600">{{ item.filename }}</div>
                  <div style="font-size: 12px; color: var(--ap-text-3)">{{ item.row_count }} 行数据</div>
                </div>
                <NPopconfirm @positive-click="handleDeleteFile(item.filename)">
                  <template #trigger>
                    <NButton size="tiny" type="error" quaternary @click.stop>
                      <template #icon><Trash2 :size="12" /></template>
                    </NButton>
                  </template>
                  {{ deleteDataFileConfirmText(item.filename) }}
                </NPopconfirm>
              </div>
            </NListItem>
          </NList>
        </NSpin>
      </NCard>

      <NCard :title="currentFile ? `编辑 ${currentFile.data_file}` : '数据内容'" size="small">
        <template #header-extra>
          <NSpace v-if="currentFile" align="center" :size="8">
            <NTag size="small" :bordered="false" class="mono-text">{{ rowsData.length }} 行</NTag>
            <NDropdown :options="exportFormatOptions" @select="handleExportFormat">
              <NButton size="small" secondary :disabled="!canSaveCurrentFile">
                <template #icon><Download :size="14" /></template>
                导出
              </NButton>
            </NDropdown>
            <NButton size="small" type="primary" :loading="saving" :disabled="!canSaveCurrentFile" @click="handleSave">
              <template #icon><Save :size="14" /></template>
              保存数据文件
            </NButton>
          </NSpace>
        </template>

        <NSpin :show="detailLoading">
          <NEmpty v-if="!currentFile" description="请在左侧选择或新建一个 DDT 数据文件" />
          <DdtGridEditor
            v-else
            :model-value="rowsData"
            :allow-empty="false"
            @update:model-value="handleRowsDataUpdate"
            @update:dirty="ddtYamlDirty = $event"
          />
        </NSpin>
      </NCard>

      <NModal
        v-model:show="createModalVisible"
        preset="card"
        title="新建 DDT 数据文件"
        style="width: 420px; max-width: 95vw"
      >
        <NInput v-model:value="newFilename" placeholder="例如：orders_ddt.yaml" class="mono-text" />
        <div style="font-size: 12px; color: var(--ap-text-3); margin-top: 8px">
          文件名需以 .yaml / .yml 结尾；若目标文件已存在，将二次确认后再决定是否覆盖。
        </div>
        <template #footer>
          <NSpace justify="end">
            <NButton @click="createModalVisible = false">取消</NButton>
            <NButton type="primary" @click="handleCreateFile">创建</NButton>
          </NSpace>
        </template>
      </NModal>
    </div>
  </div>
</template>

<style scoped>
.split-layout {
  display: grid;
  grid-template-columns: 290px minmax(0, 1fr);
  gap: 16px;
  align-items: start;
}

.split-layout > * {
  min-width: 0;
}

.file-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.selected-item {
  background: var(--ap-accent-soft);
}

@media (max-width: 900px) {
  .split-layout {
    grid-template-columns: 1fr;
  }
}
</style>
