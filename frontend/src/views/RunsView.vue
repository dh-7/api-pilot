<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  NButton,
  NCard,
  NDataTable,
  NTag,
  useMessage,
  type DataTableColumns,
} from 'naive-ui';
import { RefreshCw } from 'lucide-vue-next';
import { extractApiErrorMessage } from '@/api/client';
import { listEnvironments } from '@/api/environments';
import { listProjectRunsPaged } from '@/api/runs';
import { listSuitesPaged } from '@/api/suites';
import type { EnvironmentRead, TestRunRead, TestSuiteRead } from '@/api/types';
import { formatDateTime, formatRunStatusLabel, getRunStatusTagType } from '@/utils/format';

const route = useRoute();
const router = useRouter();
const message = useMessage();

const pid = computed(() => Number(route.params.pid));
const loading = ref(false);
const runs = ref<TestRunRead[]>([]);
const suites = ref<TestSuiteRead[]>([]);
const environments = ref<EnvironmentRead[]>([]);

const pagination = reactive({
  page: 1,
  pageSize: 20,
  itemCount: 0,
  showSizePicker: true,
  pageSizes: [20, 50, 100],
  prefix: ({ itemCount }: { itemCount?: number }) => `共 ${itemCount ?? 0} 条`,
});

const suiteMap = computed<Record<number, string>>(() => {
  const map: Record<number, string> = {};
  for (const s of suites.value) map[s.id] = s.name;
  return map;
});

const envMap = computed<Record<number, string>>(() => {
  const map: Record<number, string> = {};
  for (const e of environments.value) map[e.id] = e.name;
  return map;
});

async function loadRuns(): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) {
    return;
  }
  loading.value = true;
  try {
    const [runRes, suiteRes, envRes] = await Promise.all([
      listProjectRunsPaged(pid.value, {
        limit: pagination.pageSize,
        offset: (pagination.page - 1) * pagination.pageSize,
      }),
      listSuitesPaged(pid.value, { limit: 500, offset: 0 }),
      listEnvironments(pid.value),
    ]);
    runs.value = runRes.items;
    pagination.itemCount = runRes.total;
    suites.value = suiteRes.items;
    environments.value = envRes;
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    loading.value = false;
  }
}

function handlePageChange(page: number): void {
  pagination.page = page;
  void loadRuns();
}

function handlePageSizeChange(pageSize: number): void {
  pagination.pageSize = pageSize;
  pagination.page = 1;
  void loadRuns();
}

const columns = computed<DataTableColumns<TestRunRead>>(() => [
  {
    title: 'Run ID',
    key: 'id',
    width: 85,
    render: (row) => h('span', { class: 'mono-text', style: { fontWeight: '600' } }, `#${row.id}`),
  },
  {
    title: '测试集',
    key: 'suite_id',
    render: (row) => suiteMap.value[row.suite_id] ?? `Suite #${row.suite_id}`,
  },
  {
    title: '目标环境',
    key: 'env_id',
    width: 170,
    render: (row) => (row.env_id ? (envMap.value[row.env_id] ?? `Env #${row.env_id}`) : '已删除环境'),
  },
  {
    title: '状态',
    key: 'status',
    width: 110,
    render: (row) =>
      h(NTag, { type: getRunStatusTagType(row.status), size: 'small' }, () => formatRunStatusLabel(row.status)),
  },
  {
    title: '结果 (通过/失败/总数)',
    key: 'total',
    width: 170,
    render: (row) => `${row.passed} / ${row.failed} / ${row.total}`,
  },
  {
    title: '耗时',
    key: 'duration_ms',
    width: 100,
    render: (row) => `${row.duration_ms} ms`,
  },
  {
    title: '开始时间',
    key: 'started_at',
    width: 175,
    render: (row) => formatDateTime(row.started_at),
  },
  {
    title: '操作',
    key: 'actions',
    width: 110,
    fixed: 'right',
    render: (row) =>
      h(
        NButton,
        {
          size: 'tiny',
          type: 'primary',
          secondary: true,
          onClick: () => router.push(`/projects/${pid.value}/runs/${row.id}`),
        },
        () => '查看详情',
      ),
  },
]);

watch(pid, () => {
  pagination.page = 1;
  void loadRuns();
});

onMounted(() => {
  void loadRuns();
});
</script>

<template>
  <NCard title="运行历史">
    <template #header-extra>
      <NButton size="small" :loading="loading" @click="loadRuns">
        <template #icon><RefreshCw :size="14" /></template>
        刷新
      </NButton>
    </template>

    <NDataTable
      remote
      :columns="columns"
      :data="runs"
      :loading="loading"
      :pagination="pagination"
      :row-key="(row: TestRunRead) => row.id"
      :scroll-x="960"
      @update:page="handlePageChange"
      @update:page-size="handlePageSizeChange"
    />
  </NCard>
</template>
