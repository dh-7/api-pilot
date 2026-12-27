<script setup lang="ts">
import { computed, h, onMounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { NButton, NDataTable, NTag, useMessage, type DataTableColumns } from 'naive-ui';
import { Activity, RefreshCw } from 'lucide-vue-next';
import { listEnvironments } from '@/api/environments';
import { listProjectRunsPaged } from '@/api/runs';
import { listSuitesPaged } from '@/api/suites';
import type { EnvironmentRead, TestRunRead, TestSuiteRead } from '@/api/types';
import EmptyState from '@/components/common/EmptyState.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import { useAsyncAction } from '@/composables/useAsyncAction';
import { useTablePage } from '@/composables/useTablePage';
import { useWindowWidth } from '@/composables/useWindowWidth';
import { formatDateTime, formatRunStatusLabel, getRunStatusTagType } from '@/utils/format';

const route = useRoute();
const router = useRouter();
const message = useMessage();

const pid = computed(() => Number(route.params.pid));
const runs = ref<TestRunRead[]>([]);
const suites = ref<TestSuiteRead[]>([]);
const environments = ref<EnvironmentRead[]>([]);

const { pagination, loading, offset, clampPageIfOutOfRange, bindHandlers } = useTablePage();
const { runAction } = useAsyncAction(message);
const loadError = ref(false);
let runsLoadSeq = 0;
const windowWidth = useWindowWidth();
const isActionsFixed = computed(() => windowWidth.value >= 768);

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

async function _fetchRuns(allowFallback: boolean): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) return;
  const seq = ++runsLoadSeq;
  const targetPid = pid.value;
  let needRefetch = false;
  const ok = await runAction(
    async () => {
      const [runRes, suiteRes, envRes] = await Promise.all([
        listProjectRunsPaged(targetPid, { limit: pagination.pageSize, offset: offset() }),
        listSuitesPaged(targetPid, { limit: 500, offset: 0 }),
        listEnvironments(targetPid),
      ]);
      if (seq !== runsLoadSeq || pid.value !== targetPid) {
        return true;
      }
      if (allowFallback && clampPageIfOutOfRange(runRes.total, runRes.items.length)) {
        needRefetch = true;
        return true;
      }
      runs.value = runRes.items;
      pagination.itemCount = runRes.total;
      suites.value = suiteRes.items;
      environments.value = envRes;
      return true;
    },
    { loadingRef: loading },
  );
  if (seq !== runsLoadSeq || pid.value !== targetPid) {
    return;
  }
  loadError.value = ok === undefined;
  if (needRefetch) {
    await _fetchRuns(false);
  }
}

async function loadRuns(): Promise<void> {
  await _fetchRuns(true);
}

const { handlePageChange, handlePageSizeChange } = bindHandlers(loadRuns);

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
      h(
        NTag,
        { type: getRunStatusTagType(row.status), size: 'small', bordered: false },
        () => formatRunStatusLabel(row.status),
      ),
  },
  {
    title: '结果（通过 / 失败 / 总数）',
    key: 'total',
    width: 185,
    render: (row) =>
      h('span', { class: 'mono-text' }, [
        h('span', { style: { color: 'var(--ap-success)', fontWeight: '600' } }, String(row.passed)),
        ' / ',
        h(
          'span',
          { style: { color: row.failed > 0 ? 'var(--ap-error)' : 'var(--ap-text-3)', fontWeight: row.failed > 0 ? '600' : '400' } },
          String(row.failed),
        ),
        ` / ${row.total}`,
      ]),
  },
  {
    title: '耗时',
    key: 'duration_ms',
    width: 100,
    render: (row) => h('span', { class: 'mono-text' }, `${row.duration_ms} ms`),
  },
  {
    title: '开始时间',
    key: 'started_at',
    width: 175,
    render: (row) => h('span', { class: 'mono-text' }, formatDateTime(row.started_at)),
  },
  {
    title: '操作',
    key: 'actions',
    width: 110,
    fixed: isActionsFixed.value ? 'right' : undefined,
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
  <div class="ap-page">
    <PageHeader
      title="运行历史与诊断"
      subtitle="查看项目历史测试集执行批次，进入报告详情追踪断言快照、AI 根因诊断与受控自愈。"
    >
      <template #title-extra>
        <NTag size="small" :bordered="false" class="mono-text">
          共 {{ pagination.itemCount }} 批次
        </NTag>
      </template>
      <template #actions>
        <NButton size="small" :loading="loading" @click="loadRuns">
          <template #icon><RefreshCw :size="14" /></template>
          刷新
        </NButton>
      </template>
    </PageHeader>

    <div class="ap-surface">
      <EmptyState
        v-if="!loading && !loadError && runs.length === 0 && pagination.itemCount === 0"
        :icon="Activity"
        title="尚无执行记录"
        description="前往测试集编排页选择环境并触发执行，批次结果将实时记录在此。"
      >
        <template #actions>
          <NButton size="small" type="primary" @click="router.push(`/projects/${pid}/suites`)">
            前往测试集编排
          </NButton>
        </template>
      </EmptyState>

      <NDataTable
        v-else
        remote
        :columns="columns"
        :data="runs"
        :loading="loading"
        :pagination="pagination"
        :row-key="(row: TestRunRead) => row.id"
        :scroll-x="960"
        size="small"
        @update:page="handlePageChange"
        @update:page-size="handlePageSizeChange"
      />
    </div>
  </div>
</template>
