<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  NButton,
  NCard,
  NDataTable,
  NForm,
  NFormItem,
  NGi,
  NGrid,
  NInput,
  NModal,
  NAlert,
  NSpace,
  NSpin,
  NStatistic,
  NTag,
  useMessage,
  type DataTableColumns,
} from 'naive-ui';
import { Boxes, Download, FileCode2, Globe, ListChecks, Pencil, RefreshCw } from 'lucide-vue-next';
import { listCasesPaged } from '@/api/cases';
import { extractApiErrorMessage } from '@/api/client';
import { listEndpointsPaged } from '@/api/endpoints';
import { exportProjectBundle, getProject, updateProject } from '@/api/projects';
import { listProjectRunsPaged } from '@/api/runs';
import { listSuitesPaged } from '@/api/suites';
import type { ProjectRead, TestRunRead } from '@/api/types';
import { useProjectStore } from '@/stores/project';
import {
  downloadTextFile,
  formatDateTime,
  formatRunStatusLabel,
  getRunStatusTagType,
} from '@/utils/format';

const route = useRoute();
const router = useRouter();
const message = useMessage();
const projectStore = useProjectStore();

const pid = computed(() => Number(route.params.pid));
const loading = ref(false);
const project = ref<ProjectRead | null>(null);
const endpointCount = ref(0);
const caseCount = ref(0);
const suiteCount = ref(0);
const runs = ref<TestRunRead[]>([]);

const editModalVisible = ref(false);
const saving = ref(false);
const editForm = reactive({ name: '', description: '' });
const guideDismissed = ref(false);

const showQuickStartGuide = computed(
  () =>
    !loading.value &&
    !guideDismissed.value &&
    endpointCount.value === 0 &&
    caseCount.value === 0,
);

function dismissGuide(): void {
  guideDismissed.value = true;
}

const latestPassRate = computed(() => {
  const finished = runs.value.find((item) => item.status === 'completed' || item.status === 'failed');
  if (!finished || finished.total === 0) {
    return '-';
  }
  return `${Math.round((finished.passed / finished.total) * 100)}%`;
});

async function loadOverview(): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) {
    return;
  }
  loading.value = true;
  try {
    const [projRes, epRes, caseRes, suiteRes, runRes] = await Promise.all([
      getProject(pid.value),
      listEndpointsPaged(pid.value, { limit: 1, offset: 0 }),
      listCasesPaged(pid.value, { limit: 1, offset: 0, hydrateYaml: false }),
      listSuitesPaged(pid.value, { limit: 1, offset: 0 }),
      listProjectRunsPaged(pid.value, { limit: 10, offset: 0 }),
    ]);
    project.value = projRes;
    endpointCount.value = epRes.total;
    caseCount.value = caseRes.total;
    suiteCount.value = suiteRes.total;
    runs.value = runRes.items;
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    loading.value = false;
  }
}

function openEditModal(): void {
  if (!project.value) {
    return;
  }
  editForm.name = project.value.name;
  editForm.description = project.value.description ?? '';
  editModalVisible.value = true;
}

async function handleSaveProject(): Promise<void> {
  if (!editForm.name.trim()) {
    message.warning('项目名称不能为空');
    return;
  }
  saving.value = true;
  try {
    project.value = await updateProject(pid.value, {
      name: editForm.name.trim(),
      description: editForm.description.trim() || null,
    });
    message.success('项目信息已更新');
    editModalVisible.value = false;
    await projectStore.loadProjects();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    saving.value = false;
  }
}

async function handleExportBundle(): Promise<void> {
  try {
    const content = await exportProjectBundle(pid.value, true);
    downloadTextFile(`project_${pid.value}_bundle.yaml`, content);
    message.success('已导出脱敏项目 Bundle YAML');
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  }
}

const runColumns = computed<DataTableColumns<TestRunRead>>(() => [
  { title: 'Run ID', key: 'id', width: 80, render: (row) => `#${row.id}` },
  { title: 'Suite ID', key: 'suite_id', width: 90, render: (row) => `#${row.suite_id}` },
  {
    title: '状态',
    key: 'status',
    width: 110,
    render: (row) =>
      h(NTag, { type: getRunStatusTagType(row.status), size: 'small' }, () => formatRunStatusLabel(row.status)),
  },
  {
    title: '通过 / 总数',
    key: 'passed',
    width: 120,
    render: (row) => `${row.passed} / ${row.total} (失败 ${row.failed})`,
  },
  { title: '耗时', key: 'duration_ms', width: 100, render: (row) => `${row.duration_ms} ms` },
  {
    title: '开始时间',
    key: 'started_at',
    render: (row) => formatDateTime(row.started_at),
  },
  {
    title: '操作',
    key: 'actions',
    width: 100,
    render: (row) =>
      h(
        NButton,
        {
          size: 'tiny',
          type: 'primary',
          text: true,
          onClick: () => router.push(`/projects/${pid.value}/runs/${row.id}`),
        },
        () => '查看报告',
      ),
  },
]);

watch(pid, () => {
  void loadOverview();
});

onMounted(() => {
  void loadOverview();
});
</script>

<template>
  <NSpin :show="loading">
    <NSpace vertical :size="16">
      <NCard :title="project?.name ?? `项目 #${pid}`">
        <template #header-extra>
          <NSpace :size="8">
            <NButton size="small" @click="loadOverview">
              <template #icon><RefreshCw :size="14" /></template>
              刷新
            </NButton>
            <NButton size="small" @click="openEditModal">
              <template #icon><Pencil :size="14" /></template>
              编辑信息
            </NButton>
            <NButton size="small" @click="handleExportBundle">
              <template #icon><Download :size="14" /></template>
              导出脱敏 Bundle
            </NButton>
          </NSpace>
        </template>

        <p style="margin: 0 0 16px; opacity: 0.8">
          {{ project?.description || '暂无项目描述' }}
        </p>

        <NGrid cols="2 m:4" :x-gap="16" :y-gap="16" responsive="screen">
          <NGi>
            <NCard size="small" embedded>
              <NStatistic label="接口资产" :value="endpointCount" />
            </NCard>
          </NGi>
          <NGi>
            <NCard size="small" embedded>
              <NStatistic label="测试用例" :value="caseCount" />
            </NCard>
          </NGi>
          <NGi>
            <NCard size="small" embedded>
              <NStatistic label="测试集" :value="suiteCount" />
            </NCard>
          </NGi>
          <NGi>
            <NCard size="small" embedded>
              <NStatistic label="最近批次通过率" :value="latestPassRate" />
            </NCard>
          </NGi>
        </NGrid>
      </NCard>

      <NAlert
        v-if="showQuickStartGuide"
        type="info"
        closable
        title="3 步快速上手当前项目"
        @close="dismissGuide"
      >
        <NSpace vertical :size="8">
          <span>① <strong>配置目标环境</strong>（支持自动登录 `auth_config` 与加密密钥变量）→ ② <strong>导入 OpenAPI / Postman / HAR / cURL</strong> → ③ <strong>试跑或 AI 生成用例</strong></span>
          <NSpace :size="8" wrap>
            <NButton size="tiny" type="primary" secondary @click="router.push(`/projects/${pid}/environments`)">
              1. 去配置环境
            </NButton>
            <NButton size="tiny" type="primary" secondary @click="router.push(`/projects/${pid}/endpoints`)">
              2. 去导入接口
            </NButton>
            <NButton size="tiny" secondary @click="router.push(`/projects/${pid}/cases`)">
              3. 去新建/调试用例
            </NButton>
          </NSpace>
        </NSpace>
      </NAlert>

      <NGrid cols="2 m:4" :x-gap="12" :y-gap="12" responsive="screen">
        <NGi>
          <NButton block secondary type="primary" @click="router.push(`/projects/${pid}/endpoints`)">
            <template #icon><Boxes :size="15" /></template>
            导入 OpenAPI / AI 生成
          </NButton>
        </NGi>
        <NGi>
          <NButton block secondary @click="router.push(`/projects/${pid}/cases`)">
            <template #icon><FileCode2 :size="15" /></template>
            管理八大要素用例
          </NButton>
        </NGi>
        <NGi>
          <NButton block secondary @click="router.push(`/projects/${pid}/suites`)">
            <template #icon><ListChecks :size="15" /></template>
            测试集编排与运行
          </NButton>
        </NGi>
        <NGi>
          <NButton block secondary @click="router.push(`/projects/${pid}/environments`)">
            <template #icon><Globe :size="15" /></template>
            配置环境与变量
          </NButton>
        </NGi>
      </NGrid>

      <NCard title="最近执行批次">
        <template #header-extra>
          <NButton text type="primary" size="small" @click="router.push(`/projects/${pid}/runs`)">
            全部运行历史
          </NButton>
        </template>
        <NDataTable
          :columns="runColumns"
          :data="runs.slice(0, 5)"
          :row-key="(row: TestRunRead) => row.id"
          :scroll-x="720"
          size="small"
        />
      </NCard>

      <NModal
        v-model:show="editModalVisible"
        preset="card"
        title="编辑项目信息"
        style="width: 480px; max-width: 95vw"
      >
        <NForm label-placement="top">
          <NFormItem label="项目名称" required>
            <NInput v-model:value="editForm.name" />
          </NFormItem>
          <NFormItem label="项目描述">
            <NInput v-model:value="editForm.description" type="textarea" :rows="3" />
          </NFormItem>
        </NForm>
        <template #footer>
          <NSpace justify="end">
            <NButton @click="editModalVisible = false">取消</NButton>
            <NButton type="primary" :loading="saving" @click="handleSaveProject">保存</NButton>
          </NSpace>
        </template>
      </NModal>
    </NSpace>
  </NSpin>
</template>
