<script setup lang="ts">
import { computed, h, onMounted, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { useQueryClient } from '@tanstack/vue-query';
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NDrawer,
  NDrawerContent,
  NGi,
  NGrid,
  NProgress,
  NRadioButton,
  NRadioGroup,
  NSelect,
  NSpace,
  NSpin,
  NStatistic,
  NTag,
  useMessage,
  type DataTableColumns,
  type SelectOption,
} from 'naive-ui';
import { ArrowLeft, RefreshCw } from 'lucide-vue-next';
import { extractApiErrorMessage } from '@/api/client';
import { listLlmConfigs } from '@/api/llmConfigs';
import { diagnoseCaseResult } from '@/api/runs';
import type {
  AssertionResultItem,
  CaseResultRead,
  LLMConfigRead,
} from '@/api/types';
import CodeEditor from '@/components/common/CodeEditor.vue';
import DiagnosisCard from '@/components/runs/DiagnosisCard.vue';
import { useRunPolling } from '@/composables/useRunPolling';
import { formatDateTime, formatJsonPretty, getRunStatusTagType } from '@/utils/format';

const route = useRoute();
const router = useRouter();
const message = useMessage();
const queryClient = useQueryClient();

const pid = computed(() => Number(route.params.pid));
const rid = computed(() => Number(route.params.rid));

const { data: runDetail, isLoading, isFetching, isPolling, error, refetch } = useRunPolling(rid);

const llmConfigs = ref<LLMConfigRead[]>([]);
const selectedLlmConfigId = ref<number | null>(null);
const diagnosingId = ref<number | null>(null);
const statusFilter = ref<'all' | 'failed'>('all');

const drawerVisible = ref(false);
const selectedResultId = ref<number | null>(null);

const filteredResults = computed<CaseResultRead[]>(() => {
  const list = runDetail.value?.case_results ?? [];
  if (statusFilter.value === 'failed') {
    return list.filter((item) => item.status !== 'passed');
  }
  return list;
});

const selectedResult = computed<CaseResultRead | null>(() => {
  if (!runDetail.value || selectedResultId.value === null) {
    return null;
  }
  return runDetail.value.case_results.find((item) => item.id === selectedResultId.value) ?? null;
});

const unresolvedVars = computed<string[]>(() => {
  const raw = selectedResult.value?.actual_request?.unresolved_vars;
  return Array.isArray(raw) ? raw.map(String) : [];
});

const llmOptions = computed<SelectOption[]>(() =>
  llmConfigs.value.map((cfg) => ({
    label: `${cfg.name} (${cfg.model})${cfg.is_default ? ' [默认]' : ''}`,
    value: cfg.id,
  })),
);

const passRatePercent = computed(() => {
  if (!runDetail.value || runDetail.value.total === 0) {
    return 0;
  }
  return Math.round((runDetail.value.passed / runDetail.value.total) * 100);
});

const passRateText = computed(() => {
  if (!runDetail.value || runDetail.value.total === 0) {
    return '-';
  }
  return `${passRatePercent.value}%`;
});

async function handleDiagnose(cr: CaseResultRead): Promise<void> {
  diagnosingId.value = cr.id;
  try {
    const updated = await diagnoseCaseResult(cr.id, {
      llm_config_id: selectedLlmConfigId.value,
    });
    queryClient.setQueryData(['run-detail', rid.value], (prev: typeof runDetail.value) => {
      if (!prev) return prev;
      return {
        ...prev,
        case_results: prev.case_results.map((item) => (item.id === cr.id ? updated : item)),
      };
    });
    message.success('AI 根因诊断已完成并持久化');
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    diagnosingId.value = null;
  }
}

function openResultDrawer(row: CaseResultRead): void {
  selectedResultId.value = row.id;
  drawerVisible.value = true;
}

const resultColumns = computed<DataTableColumns<CaseResultRead>>(() => [
  { title: 'ID', key: 'id', width: 64 },
  {
    title: '用例名称',
    key: 'case_name',
    ellipsis: { tooltip: true },
    render: (row) => h('span', { style: { fontWeight: '600' } }, row.case_name),
  },
  {
    title: '状态',
    key: 'status',
    width: 96,
    render: (row) => h(NTag, { type: getRunStatusTagType(row.status), size: 'small' }, () => row.status),
  },
  {
    title: '耗时',
    key: 'duration_ms',
    width: 95,
    render: (row) => `${row.duration_ms} ms`,
  },
  {
    title: '错误摘要',
    key: 'error_msg',
    ellipsis: { tooltip: true },
    render: (row) => row.error_msg || '-',
  },
  {
    title: 'AI 诊断',
    key: 'ai_diagnosis',
    width: 95,
    render: (row) =>
      row.ai_diagnosis
        ? h(NTag, { type: 'info', size: 'tiny', bordered: false }, () => '已诊断')
        : h('span', { style: { opacity: '0.5' } }, '-'),
  },
  {
    title: '操作',
    key: 'actions',
    width: 175,
    fixed: 'right',
    render: (row) =>
      h(NSpace, { size: 6 }, () => [
        h(NButton, { size: 'tiny', secondary: true, onClick: () => openResultDrawer(row) }, () => '快照'),
        row.status !== 'passed'
          ? h(
              NButton,
              {
                size: 'tiny',
                type: 'primary',
                secondary: true,
                loading: diagnosingId.value === row.id,
                onClick: () => handleDiagnose(row),
              },
              () => 'AI 诊断',
            )
          : null,
      ]),
  },
]);

const assertionColumns: DataTableColumns<AssertionResultItem> = [
  { title: '类型', key: 'type', width: 145 },
  { title: 'Target', key: 'target', render: (row) => h('span', { class: 'mono-text' }, row.target || '-') },
  {
    title: 'Expected',
    key: 'expected',
    render: (row) => h('span', { class: 'mono-text' }, JSON.stringify(row.expected)),
  },
  {
    title: 'Actual',
    key: 'actual',
    render: (row) => h('span', { class: 'mono-text' }, JSON.stringify(row.actual)),
  },
  {
    title: '结果',
    key: 'passed',
    width: 80,
    render: (row) =>
      h(NTag, { type: row.passed ? 'success' : 'error', size: 'tiny' }, () => (row.passed ? 'PASS' : 'FAIL')),
  },
];

onMounted(async () => {
  try {
    llmConfigs.value = await listLlmConfigs();
  } catch {
    llmConfigs.value = [];
  }
});
</script>

<template>
  <NSpin :show="isLoading && !runDetail">
    <NSpace vertical :size="16">
      <NAlert v-if="error" type="error">
        {{ extractApiErrorMessage(error) }}
      </NAlert>

      <NCard :title="`执行报告 · Run #${rid}`">
        <template #header-extra>
          <NSpace align="center" :size="8">
            <NTag v-if="runDetail" :type="getRunStatusTagType(runDetail.status)" size="small">
              {{ runDetail.status }}
            </NTag>
            <NButton size="small" @click="router.push(`/projects/${pid}/runs`)">
              <template #icon><ArrowLeft :size="14" /></template>
              返回列表
            </NButton>
            <NButton size="small" :loading="isFetching" @click="() => refetch()">
              <template #icon><RefreshCw :size="14" /></template>
              刷新
            </NButton>
          </NSpace>
        </template>

        <NAlert v-if="isPolling" type="info" style="margin-bottom: 16px">
          测试集正在后台 Pytest 子进程隔离执行中，页面每 1.5 秒自动轮询刷新状态...
        </NAlert>

        <NGrid v-if="runDetail" cols="2 m:5" :x-gap="12" :y-gap="12" responsive="screen">
          <NGi>
            <NCard size="small" embedded><NStatistic label="总用例数" :value="runDetail.total" /></NCard>
          </NGi>
          <NGi>
            <NCard size="small" embedded><NStatistic label="通过" :value="runDetail.passed" /></NCard>
          </NGi>
          <NGi>
            <NCard size="small" embedded><NStatistic label="失败 / 异常" :value="runDetail.failed" /></NCard>
          </NGi>
          <NGi>
            <NCard size="small" embedded><NStatistic label="通过率" :value="passRateText" /></NCard>
          </NGi>
          <NGi>
            <NCard size="small" embedded>
              <NStatistic label="总耗时" :value="`${runDetail.duration_ms} ms`" />
            </NCard>
          </NGi>
        </NGrid>

        <div v-if="runDetail" style="margin-top: 14px">
          <NProgress
            type="line"
            :percentage="passRatePercent"
            :status="runDetail.failed > 0 ? 'error' : 'success'"
            :height="8"
            :show-indicator="false"
          />
          <div class="run-meta">
            <span>Suite #{{ runDetail.suite_id }}</span>
            <span>Env {{ runDetail.env_id ? `#${runDetail.env_id}` : '-' }}</span>
            <span>开始: {{ formatDateTime(runDetail.started_at) }}</span>
            <span>结束: {{ formatDateTime(runDetail.finished_at) }}</span>
          </div>
        </div>
      </NCard>

      <NCard title="逐条用例执行结果">
        <template #header-extra>
          <NSpace align="center" :size="10">
            <NRadioGroup v-model:value="statusFilter" size="small">
              <NRadioButton value="all">全部 ({{ runDetail?.case_results.length ?? 0 }})</NRadioButton>
              <NRadioButton value="failed">
                仅失败/异常 ({{ (runDetail?.case_results ?? []).filter((r) => r.status !== 'passed').length }})
              </NRadioButton>
            </NRadioGroup>
            <NSelect
              v-model:value="selectedLlmConfigId"
              :options="llmOptions"
              clearable
              size="small"
              placeholder="诊断默认 LLM"
              style="width: 220px"
            />
          </NSpace>
        </template>

        <NDataTable
          :columns="resultColumns"
          :data="filteredResults"
          :row-key="(row: CaseResultRead) => row.id"
          :scroll-x="960"
        />
      </NCard>
    </NSpace>

    <NDrawer v-model:show="drawerVisible" width="960" style="max-width: 96vw">
      <NDrawerContent :title="selectedResult ? `${selectedResult.case_name} · 快照与诊断` : '执行快照'">
        <NSpace v-if="selectedResult" vertical :size="16">
          <NAlert v-if="unresolvedVars.length > 0" type="error" title="检测到未解析模板变量">
            以下变量在执行时未能替换，可能来自上游提取失败或环境未定义：
            <span class="mono-text">{{ unresolvedVars.join(', ') }}</span>
          </NAlert>

          <NAlert v-if="selectedResult.error_msg" type="warning" title="失败原因">
            {{ selectedResult.error_msg }}
          </NAlert>

          <DiagnosisCard
            :diagnosis="selectedResult.ai_diagnosis"
            :status="selectedResult.status"
            :loading="diagnosingId === selectedResult.id"
            @trigger="handleDiagnose(selectedResult)"
          />

          <NCard size="small" title="断言明细">
            <NDataTable
              :columns="assertionColumns"
              :data="selectedResult.assertion_results"
              :scroll-x="560"
              size="small"
            />
          </NCard>

          <div class="snapshot-grid">
            <NCard size="small" title="实际发送请求 (actual_request)">
              <CodeEditor
                :model-value="formatJsonPretty(selectedResult.actual_request)"
                language="json"
                readonly
                min-height="160px"
                max-height="340px"
              />
            </NCard>

            <NCard size="small" title="实际返回响应 (actual_response)">
              <CodeEditor
                :model-value="formatJsonPretty(selectedResult.actual_response)"
                language="json"
                readonly
                min-height="160px"
                max-height="340px"
              />
            </NCard>
          </div>
        </NSpace>
      </NDrawerContent>
    </NDrawer>
  </NSpin>
</template>

<style scoped>
.run-meta {
  margin-top: 10px;
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  font-size: 12px;
  opacity: 0.72;
}

.snapshot-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
}

@media (max-width: 960px) {
  .snapshot-grid {
    grid-template-columns: 1fr;
  }
}
</style>
