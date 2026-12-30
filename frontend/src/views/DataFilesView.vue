<script lang="ts">
import { computed as vueComputed, ref as vueRef } from 'vue';
import { extractApiErrorMessage } from '@/api/client';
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

  async function selectFile(filename: string): Promise<void> {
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

  async function loadFiles(): Promise<void> {
    const reqPid = deps.getPid();
    if (!Number.isInteger(reqPid) || reqPid <= 0) return;
    const seq = ++filesLoadSeq;
    listLoading.value = true;
    try {
      const list = await deps.listDataFiles(reqPid);
      if (seq !== filesLoadSeq || deps.getPid() !== reqPid) return;
      files.value = list;
      if (selectedFilename.value && !list.some((f) => f.filename === selectedFilename.value)) {
        selectedFilename.value = null;
        currentFile.value = null;
        rowsData.value = [];
      }
      if (!selectedFilename.value && list.length > 0) {
        await selectFile(list[0].filename);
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
</script>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import { useRoute } from 'vue-router';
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
const message = useMessage();
const { runAction } = useAsyncAction(message);
const pid = computed(() => Number(route.params.pid));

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
});

const createModalVisible = ref(false);
const newFilename = ref('orders.yaml');

async function handleCreateFile(): Promise<void> {
  const cleanName = newFilename.value.trim();
  if (!cleanName || (!cleanName.endsWith('.yaml') && !cleanName.endsWith('.yml'))) {
    message.warning('文件名必须以 .yaml 或 .yml 结尾');
    return;
  }
  await runAction(async () => {
    await upsertDataFile(pid.value, cleanName, { rows: [{ case_label: 'sample_row_1', value: 1 }] });
    createModalVisible.value = false;
    await loadFiles();
    await selectFile(cleanName);
  }, { successMessage: `已创建 data/${cleanName}` });
}

async function handleDeleteFile(filename: string): Promise<void> {
  await runAction(async () => {
    await deleteDataFile(pid.value, filename);
    if (selectedFilename.value === filename) {
      selectedFilename.value = null;
      currentFile.value = null;
      rowsData.value = [];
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
  const ok = await runAction(async () => {
    const saved = await importDataFile(pid.value, file);
    message.success(`已导入 ${saved.data_file}（${saved.row_count} 行）`);
    await loadFiles();
    await selectFile(saved.filename);
    options.onFinish();
    return true;
  });
  if (!ok) options.onError();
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

watch(pid, () => {
  resetForProjectChange();
  void loadFiles();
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
        <NButton size="small" type="primary" @click="createModalVisible = true">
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
                  确定删除 data/{{ item.filename }} 吗？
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
            <NButton size="small" type="primary" :loading="saving" :disabled="!canSaveCurrentFile" @click="handleSaveRows">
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
