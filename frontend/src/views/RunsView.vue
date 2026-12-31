<script lang="ts">
import { ref as vueRef, type Ref } from 'vue';
import type {
  EnvironmentRead as EnvironmentReadRecord,
  PaginatedResult as PaginatedResultRecord,
  TestRunRead as TestRunReadRecord,
  TestSuiteRead as TestSuiteReadRecord,
} from '@/api/types';

export interface RunsLoadControllerDeps {
  getPid: () => number;
  listRuns: (
    pid: number,
    params: { limit: number; offset: number },
  ) => Promise<PaginatedResultRecord<TestRunReadRecord>>;
  listSuites: (
    pid: number,
    params: { limit: number; offset: number },
  ) => Promise<PaginatedResultRecord<TestSuiteReadRecord>>;
  listEnvironments: (pid: number) => Promise<EnvironmentReadRecord[]>;
  getPageSize: () => number;
  getOffset: () => number;
  clampPageIfOutOfRange: (total: number, returnedLength: number) => boolean;
  onTotalChange?: (total: number) => void;
  onError?: (error: unknown) => void;
}

export interface RunsLoadController {
  loading: Ref<boolean>;
  loadError: Ref<boolean>;
  runs: Ref<TestRunReadRecord[]>;
  suites: Ref<TestSuiteReadRecord[]>;
  environments: Ref<EnvironmentReadRecord[]>;
  total: Ref<number>;
  loadRuns: () => Promise<void>;
  resetForProjectChange: () => void;
}

/**
 * 运行历史加载控制器：loading、loadError、runs、total 全部按递增序号 + 目标项目 ID 守卫，
 * 过期请求的成功/失败均静默丢弃，既不熄灭新项目 loading 也不弹出过期错误提示。
 */
export function createRunsLoadController(deps: RunsLoadControllerDeps): RunsLoadController {
  const loading = vueRef(false);
  const loadError = vueRef(false);
  const runs = vueRef<TestRunReadRecord[]>([]);
  const suites = vueRef<TestSuiteReadRecord[]>([]);
  const environments = vueRef<EnvironmentReadRecord[]>([]);
  const total = vueRef(0);
  let runsLoadSeq = 0;
  let targetPid: number | null = null;

  function isCurrent(seq: number, pid: number): boolean {
    return seq === runsLoadSeq && targetPid === pid && deps.getPid() === pid;
  }

  async function fetchRuns(allowFallback: boolean): Promise<void> {
    const pid = deps.getPid();
    if (!Number.isInteger(pid) || pid <= 0) return;
    const seq = ++runsLoadSeq;
    targetPid = pid;
    loading.value = true;
    let needRefetch = false;
    try {
      const [runRes, suiteRes, envRes] = await Promise.all([
        deps.listRuns(pid, { limit: deps.getPageSize(), offset: deps.getOffset() }),
        deps.listSuites(pid, { limit: 500, offset: 0 }),
        deps.listEnvironments(pid),
      ]);
      if (!isCurrent(seq, pid)) return;
      if (allowFallback && deps.clampPageIfOutOfRange(runRes.total, runRes.items.length)) {
        needRefetch = true;
      } else {
        runs.value = runRes.items;
        total.value = runRes.total;
        deps.onTotalChange?.(runRes.total);
        suites.value = suiteRes.items;
        environments.value = envRes;
      }
      loadError.value = false;
    } catch (error) {
      if (!isCurrent(seq, pid)) return;
      loadError.value = true;
      deps.onError?.(error);
    } finally {
      if (isCurrent(seq, pid)) {
        loading.value = false;
      }
    }
    if (!isCurrent(seq, pid) || !needRefetch) return;
    await fetchRuns(false);
  }

  async function loadRuns(): Promise<void> {
    await fetchRuns(true);
  }

  function resetForProjectChange(): void {
    runsLoadSeq += 1;
    targetPid = null;
    loading.value = false;
    loadError.value = false;
    runs.value = [];
    suites.value = [];
    environments.value = [];
    total.value = 0;
    deps.onTotalChange?.(0);
  }

  return {
    loading,
    loadError,
    runs,
    suites,
    environments,
    total,
    loadRuns,
    resetForProjectChange,
  };
}
</script>

<script setup lang="ts">
import { computed, h, onMounted, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { NAlert, NButton, NDataTable, NTag, useMessage, type DataTableColumns } from 'naive-ui';
import { Activity, RefreshCw } from 'lucide-vue-next';
import { extractApiErrorMessage } from '@/api/client';
import { listEnvironments } from '@/api/environments';
import { listProjectRunsPaged } from '@/api/runs';
import { listSuitesPaged } from '@/api/suites';
import type { TestRunRead } from '@/api/types';
import EmptyState from '@/components/common/EmptyState.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import { useTablePage } from '@/composables/useTablePage';
import { useWindowWidth } from '@/composables/useWindowWidth';
import { formatDateTime, formatRunStatusLabel, getRunStatusTagType } from '@/utils/format';

const route = useRoute();
const router = useRouter();
const message = useMessage();

const pid = computed(() => Number(route.params.pid));
const { pagination, offset, clampPageIfOutOfRange, bindHandlers } = useTablePage();
const {
  loading,
  loadError,
  runs,
  suites,
  environments,
  loadRuns,
  resetForProjectChange: resetRunsLoadController,
} = createRunsLoadController({
  getPid: () => pid.value,
  listRuns: listProjectRunsPaged,
  listSuites: listSuitesPaged,
  listEnvironments,
  getPageSize: () => pagination.pageSize,
  getOffset: offset,
  clampPageIfOutOfRange,
  onTotalChange: (total) => {
    pagination.itemCount = total;
  },
  onError: (error) => message.error(extractApiErrorMessage(error)),
});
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
  resetRunsLoadController();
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
      <NAlert v-if="loadError" type="error" style="margin-bottom: 12px">
        <div style="display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap">
          <span>运行历史加载失败，请检查网络或后端服务状态后重试。</span>
          <NButton size="tiny" secondary :loading="loading" @click="loadRuns">重新加载</NButton>
        </div>
      </NAlert>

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
