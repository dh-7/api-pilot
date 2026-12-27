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
import type { DataFileRead, DataFileSummary } from '@/api/types';
import DdtGridEditor from '@/components/common/DdtGridEditor.vue';
import EmptyState from '@/components/common/EmptyState.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import { downloadBlobFile } from '@/utils/format';

const route = useRoute();
const message = useMessage();
const { runAction } = useAsyncAction(message);

const pid = computed(() => Number(route.params.pid));
const listLoading = ref(false);
const detailLoading = ref(false);
const saving = ref(false);

const files = ref<DataFileSummary[]>([]);
const selectedFilename = ref<string | null>(null);
const currentFile = ref<DataFileRead | null>(null);
const rowsData = ref<Array<Record<string, unknown>>>([]);

const createModalVisible = ref(false);
const newFilename = ref('orders.yaml');

async function loadFiles(): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) return;
  await runAction(
    async () => {
      files.value = await listDataFiles(pid.value);
      if (selectedFilename.value && !files.value.some((f) => f.filename === selectedFilename.value)) {
        selectedFilename.value = null;
        currentFile.value = null;
        rowsData.value = [];
      }
      if (!selectedFilename.value && files.value.length > 0) {
        await selectFile(files.value[0].filename);
      }
    },
    { loadingRef: listLoading },
  );
}

async function selectFile(filename: string): Promise<void> {
  selectedFilename.value = filename;
  await runAction(
    async () => {
      const detail = await getDataFile(pid.value, filename);
      currentFile.value = detail;
      rowsData.value = detail.rows.map((row) => ({ ...row }));
    },
    { loadingRef: detailLoading },
  );
}

async function handleSaveRows(): Promise<void> {
  if (!selectedFilename.value) return;
  if (rowsData.value.length === 0) {
    message.warning('数据文件至少需要保留 1 行数据');
    return;
  }
  await runAction(
    async () => {
      const saved = await upsertDataFile(pid.value, selectedFilename.value!, {
        rows: rowsData.value,
      });
      currentFile.value = saved;
      rowsData.value = saved.rows.map((row) => ({ ...row }));
      message.success(`已保存 ${saved.data_file}（${saved.row_count} 行）`);
      await loadFiles();
    },
    { loadingRef: saving },
  );
}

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
  if (!selectedFilename.value) return;
  const fmt = key as 'yaml' | 'csv' | 'xlsx';
  await runAction(async () => {
    const blob = await exportDataFile(pid.value, selectedFilename.value!, fmt);
    const stem = selectedFilename.value!.replace(/\.(yaml|yml)$/i, '');
    downloadBlobFile(`${stem}.${fmt}`, blob);
    message.success(`已导出 ${stem}.${fmt}`);
  });
}

watch(pid, () => {
  selectedFilename.value = null;
  currentFile.value = null;
  rowsData.value = [];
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
              <NButton size="small" secondary>
                <template #icon><Download :size="14" /></template>
                导出
              </NButton>
            </NDropdown>
            <NButton size="small" type="primary" :loading="saving" @click="handleSaveRows">
              <template #icon><Save :size="14" /></template>
              保存数据文件
            </NButton>
          </NSpace>
        </template>

        <NSpin :show="detailLoading">
          <NEmpty v-if="!currentFile" description="请在左侧选择或新建一个 DDT 数据文件" />
          <DdtGridEditor v-else v-model="rowsData" :allow-empty="false" />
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
