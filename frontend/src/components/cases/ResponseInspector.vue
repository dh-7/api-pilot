<script setup lang="ts">
import { computed, h, ref, watch } from 'vue';
import {
  NAlert,
  NButton,
  NDataTable,
  NDescriptions,
  NDescriptionsItem,
  NEmpty,
  NRadioButton,
  NRadioGroup,
  NSpace,
  NSpin,
  NTabPane,
  NTabs,
  NTag,
  useMessage,
  type DataTableColumns,
} from 'naive-ui';
import { CheckCircle2, Copy, Lock, Plus, Terminal, XCircle } from 'lucide-vue-next';
import type {
  AssertionResultItem,
  AssertionType,
  CaseDebugResponse,
  ExtractedVarPreview,
  PrerequisiteDebugSummary,
  SseResponseSnapshot,
  WebSocketResponseSnapshot,
} from '@/api/types';
import SseTimelineViewer from '@/components/cases/SseTimelineViewer.vue';
import WsTimelineViewer from '@/components/cases/WsTimelineViewer.vue';
import CodeEditor from '@/components/common/CodeEditor.vue';
import JsonTreePicker from '@/components/common/JsonTreePicker.vue';
import { formatJsonPretty } from '@/utils/format';
import { appendSsrfGuidance } from '@/utils/ssrfHint';

interface Props {
  result: CaseDebugResponse | null;
  loading?: boolean;
}

const props = withDefaults(defineProps<Props>(), {
  loading: false,
});

const emit = defineEmits<{
  'pick-extract': [payload: { path: string; value: unknown }];
  'pick-assertion': [payload: { path: string; value: unknown }];
  'pick-header-extract': [headerName: string];
  'pick-header-assertion': [payload: { name: string; value: string }];
  'pick-binary-sha256': [sha256: string];
  'pick-binary-size': [byteLength: number];
  'pick-sse-assertion': [payload: { type: AssertionType; target: string; expectedRaw: string }];
}>();

const message = useMessage();
const bodyViewMode = ref<'tree' | 'json' | 'text'>('tree');

const actualResp = computed<Record<string, unknown>>(
  () => props.result?.actual_response ?? {},
);
const actualReq = computed<Record<string, unknown>>(
  () => props.result?.actual_request ?? {},
);

const httpStatusCode = computed<number | null>(() => {
  const sc = actualResp.value.status_code;
  return typeof sc === 'number' ? sc : null;
});

const statusTagType = computed<'success' | 'warning' | 'error' | 'default'>(() => {
  const sc = httpStatusCode.value;
  if (sc === null) return props.result?.status === 'skipped' ? 'warning' : 'error';
  if (sc >= 200 && sc < 300) return 'success';
  if (sc >= 300 && sc < 500) return 'warning';
  return 'error';
});

const outcomeTagType = computed<'success' | 'warning' | 'error'>(() => {
  if (props.result?.status === 'passed') return 'success';
  if (props.result?.status === 'skipped') return 'warning';
  return 'error';
});

const outcomeLabel = computed(() => {
  switch (props.result?.status) {
    case 'passed':
      return '通过';
    case 'failed':
      return '失败';
    case 'skipped':
      return '已跳过';
    case 'error':
      return '执行异常';
    default:
      return props.result?.status ?? '-';
  }
});

const isTruncatedJson = computed(() => {
  const js = actualResp.value.json;
  return (
    typeof js === 'object' &&
    js !== null &&
    !Array.isArray(js) &&
    (js as Record<string, unknown>)._truncated === true
  );
});

const hasStructuredJson = computed(() => {
  const js = actualResp.value.json;
  return js !== null && js !== undefined && !isTruncatedJson.value;
});

watch(
  () => [props.result, hasStructuredJson.value] as const,
  ([, hasJson]) => {
    if (!hasJson) {
      bodyViewMode.value = 'text';
    } else if (bodyViewMode.value === 'text') {
      bodyViewMode.value = 'tree';
    }
  },
  { immediate: true },
);

const prettyBodyJson = computed(() => formatJsonPretty(actualResp.value.json));
const rawBodyText = computed(() => {
  if (isTruncatedJson.value) {
    return String((actualResp.value.json as Record<string, unknown>).preview ?? '');
  }
  return String(actualResp.value.text ?? '');
});

const binaryByteLength = computed<number | null>(() =>
  typeof actualResp.value.byte_length === 'number' ? actualResp.value.byte_length : null,
);
const binarySha256 = computed<string>(() =>
  typeof actualResp.value.sha256 === 'string' ? actualResp.value.sha256 : '',
);

const unresolvedVars = computed<string[]>(() => {
  const raw = actualReq.value.unresolved_vars;
  return Array.isArray(raw) ? raw.map((x) => String(x)) : [];
});

const repeatStatuses = computed<number[]>(() => {
  const raw = actualResp.value.repeat_statuses;
  return Array.isArray(raw) ? raw.map((x) => Number(x)) : [];
});

const forEachIterations = computed<Array<Record<string, unknown>>>(() => {
  const raw = actualResp.value.for_each_iterations;
  return Array.isArray(raw) ? (raw as Array<Record<string, unknown>>) : [];
});

const sseSnapshot = computed<SseResponseSnapshot | null>(() => {
  const raw = actualResp.value.sse;
  return raw && typeof raw === 'object' && !Array.isArray(raw)
    ? (raw as SseResponseSnapshot)
    : null;
});

const wsSnapshot = computed<WebSocketResponseSnapshot | null>(() => {
  const raw = actualResp.value.websocket;
  return raw && typeof raw === 'object' && !Array.isArray(raw)
    ? (raw as WebSocketResponseSnapshot)
    : null;
});

const wsTtfbMs = computed<number | null>(() =>
  typeof actualResp.value.ttfb_ms === 'number' ? actualResp.value.ttfb_ms : null,
);

const wsFrameCount = computed<number>(() => {
  const ws = wsSnapshot.value;
  if (!ws) return 0;
  return typeof ws.message_count === 'number'
    ? ws.message_count
    : (ws.messages?.length ?? 0);
});

const assertionPassedCount = computed(
  () => (props.result?.assertion_results ?? []).filter((a) => a.passed).length,
);

const extractedList = computed(() =>
  Object.entries(props.result?.extracted_vars ?? {}).map(([name, info]) => ({
    name,
    ...(info as ExtractedVarPreview),
  })),
);

const responseHeaderRows = computed(() => {
  const headers = actualResp.value.headers;
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) {
    return [];
  }
  return Object.entries(headers as Record<string, unknown>).map(([name, value]) => ({
    name,
    value: typeof value === 'string' ? value : JSON.stringify(value),
  }));
});

const assertionColumns: DataTableColumns<AssertionResultItem> = [
  {
    title: '结果',
    key: 'passed',
    width: 68,
    render: (row) =>
      row.passed
        ? h(CheckCircle2, { size: 16, style: { color: '#10b981' } })
        : h(XCircle, { size: 16, style: { color: '#ef4444' } }),
  },
  {
    title: '类型',
    key: 'type',
    width: 150,
    render: (row) => h('span', { class: 'mono-text' }, row.type),
  },
  {
    title: '目标 (target)',
    key: 'target',
    width: 160,
    ellipsis: { tooltip: true },
    render: (row) => h('span', { class: 'mono-text' }, row.target || '-'),
  },
  {
    title: '期望 / 实际',
    key: 'compare',
    render: (row) =>
      h('div', { class: 'mono-text', style: { fontSize: '11px' } }, [
        h('div', {}, `期望: ${JSON.stringify(row.expected)}`),
        h('div', { style: { opacity: '0.8' } }, `实际: ${JSON.stringify(row.actual)}`),
        row.error ? h('div', { style: { color: '#ef4444' } }, row.error) : null,
      ]),
  },
];

const extractedColumns: DataTableColumns<{
  name: string;
  value: unknown;
  masked: boolean;
  source: string;
  length: number;
}> = [
  {
    title: '变量名',
    key: 'name',
    width: 150,
    render: (row) => h('span', { class: 'mono-text', style: { fontWeight: '600' } }, row.name),
  },
  {
    title: '提取值预览',
    key: 'value',
    ellipsis: { tooltip: true },
    render: (row) =>
      h(NSpace, { size: 6, align: 'center' }, () => [
        row.masked
          ? h(NTag, { size: 'tiny', type: 'warning', bordered: false }, () => [
              h(Lock, { size: 10, style: { marginRight: '4px' } }),
              `已脱敏 (len=${row.length})`,
            ])
          : h('span', { class: 'mono-text' }, String(row.value ?? '')),
      ]),
  },
  {
    title: '来源',
    key: 'source',
    width: 96,
    render: (row) => {
      const labelMap: Record<string, string> = {
        pre_var: '预处理',
        helper_hook: 'Helper',
        data_check: '数据校验',
      };
      const tagType =
        row.source === 'pre_var'
          ? 'primary'
          : row.source === 'helper_hook'
            ? 'info'
            : 'default';
      return h(NTag, { size: 'tiny', type: tagType, bordered: false }, () => labelMap[row.source] ?? row.source);
    },
  },
  {
    title: '操作',
    key: 'actions',
    width: 90,
    render: (row) =>
      h(
        NButton,
        {
          size: 'tiny',
          quaternary: true,
          onClick: () => copyText(`{{${row.name}}}`),
        },
        () => '复制 {{}}',
      ),
  },
];

const headerColumns: DataTableColumns<{ name: string; value: string }> = [
  {
    title: 'Header',
    key: 'name',
    width: 180,
    render: (row) => h('span', { class: 'mono-text', style: { fontWeight: '600' } }, row.name),
  },
  {
    title: '值',
    key: 'value',
    ellipsis: { tooltip: true },
    render: (row) => h('span', { class: 'mono-text' }, row.value),
  },
  {
    title: '快捷规则',
    key: 'actions',
    width: 145,
    render: (row) =>
      h(NSpace, { size: 4 }, () => [
        h(
          NButton,
          { size: 'tiny', quaternary: true, type: 'info', onClick: () => emit('pick-header-extract', row.name) },
          () => '+ 提取',
        ),
        h(
          NButton,
          {
            size: 'tiny',
            quaternary: true,
            type: 'success',
            onClick: () => emit('pick-header-assertion', { name: row.name, value: row.value }),
          },
          () => '+ 断言',
        ),
      ]),
  },
];

const forEachColumns: DataTableColumns<Record<string, unknown>> = [
  { title: '迭代 #', key: 'index', width: 68 },
  {
    title: '元素',
    key: 'item',
    width: 150,
    ellipsis: { tooltip: true },
    render: (row) => {
      const val = row.item;
      if (val === null || val === undefined) return '-';
      const text = typeof val === 'object' ? JSON.stringify(val) : String(val);
      return h('span', { class: 'mono-text' }, text);
    },
  },
  { title: '状态', key: 'status', width: 82 },
  { title: 'HTTP', key: 'status_code', width: 72 },
  { title: '耗时 ms', key: 'duration_ms', width: 80 },
  {
    title: '错误详情',
    key: 'error_msg',
    width: 160,
    ellipsis: { tooltip: true },
    render: (row) =>
      row.error_msg
        ? h('span', { style: { color: '#ef4444' } }, String(row.error_msg))
        : '-',
  },
];

const prereqColumns: DataTableColumns<PrerequisiteDebugSummary> = [
  { title: '前置用例', key: 'case_name', ellipsis: { tooltip: true } },
  {
    title: '状态',
    key: 'status',
    width: 85,
    render: (row) =>
      h(
        NTag,
        { size: 'tiny', type: row.status === 'passed' ? 'success' : 'error' },
        () => row.status,
      ),
  },
  {
    title: '耗时',
    key: 'duration_ms',
    width: 80,
    render: (row) => `${row.duration_ms} ms`,
  },
  { title: '报错信息', key: 'error_msg', ellipsis: { tooltip: true } },
];

async function copyText(text: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    message.success('已复制到剪贴板');
  } catch {
    message.error('复制失败，请检查剪贴板权限');
  }
}

function formatByteSize(bytes: number | null): string {
  if (bytes === null) return '-';
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}
</script>

<template>
  <NSpin :show="loading" style="height: 100%">
    <div v-if="!result" class="inspector-empty">
      <NEmpty description="点击「⚡ 立即试跑」实时发起请求，并支持悬停响应节点一键添加提取或断言" />
    </div>

    <div v-else class="inspector-root">
      <div class="status-bar">
        <NSpace :size="6" align="center" wrap>
          <NTag :type="outcomeTagType" size="small" strong>{{ outcomeLabel }}</NTag>
          <NTag v-if="result.status !== 'skipped'" :type="statusTagType" size="small" class="mono-text">
            HTTP {{ httpStatusCode ?? 'ERR' }}
          </NTag>
          <NTag size="small" :bordered="false" class="mono-text">{{ result.duration_ms }} ms</NTag>
          <NTag v-if="sseSnapshot" size="small" type="info" :bordered="false" class="mono-text">
            TTFB {{ sseSnapshot.ttfb_ms }}ms · {{ sseSnapshot.event_count }} 帧
          </NTag>
          <NTag v-if="wsSnapshot" size="small" type="info" :bordered="false" class="mono-text">
            WS close_code {{ wsSnapshot.close_code ?? '-' }} · {{ wsFrameCount }} 帧
          </NTag>
          <NTag v-if="binaryByteLength !== null" size="small" :bordered="false" class="mono-text">
            {{ formatByteSize(binaryByteLength) }}
          </NTag>
          <NTag v-if="result.attempts > 1" size="small" type="info" :bordered="false">
            尝试 {{ result.attempts }} 次
          </NTag>
          <NTag v-if="result.dataset_total_rows > 0" size="small" type="info" :bordered="false">
            DDT 行 #{{ (result.executed_row_index ?? 0) + 1 }} / {{ result.dataset_total_rows }}
          </NTag>
        </NSpace>

        <NButton
          v-if="result.curl_command"
          size="tiny"
          secondary
          @click="copyText(result.curl_command)"
        >
          <template #icon><Terminal :size="12" /></template>
          复制 cURL
        </NButton>
      </div>

      <NAlert
        v-if="result.status === 'skipped'"
        type="warning"
        size="small"
        style="margin-bottom: 10px"
      >
        用例已触发条件跳过：{{ result.error_msg || 'skip_if 条件命中' }}
      </NAlert>
      <NAlert
        v-else-if="result.error_msg"
        type="error"
        size="small"
        style="margin-bottom: 10px; white-space: pre-line"
      >
        {{ appendSsrfGuidance(result.error_msg) }}
      </NAlert>

      <NAlert
        v-if="actualResp.poll_attempts"
        :type="actualResp.poll_timed_out ? 'warning' : 'info'"
        size="small"
        style="margin-bottom: 10px"
      >
        异步状态轮询：共执行 {{ actualResp.poll_attempts }} 次
        {{ actualResp.poll_timed_out ? '（等待条件超时）' : '（已达到预期终态）' }}
      </NAlert>

      <NAlert
        v-if="repeatStatuses.length > 0"
        type="info"
        size="small"
        style="margin-bottom: 10px"
      >
        重放状态码序列：[{{ repeatStatuses.join(', ') }}]
      </NAlert>

      <NAlert
        v-if="unresolvedVars.length > 0"
        type="warning"
        size="small"
        style="margin-bottom: 10px"
      >
        发现未解析变量占位符：<span class="mono-text">{{ unresolvedVars.join(', ') }}</span>
        （可通过顶部环境或调试上下文 Override 补充）
      </NAlert>

      <NTabs type="line" size="small" animated>
        <NTabPane
          v-if="sseSnapshot"
          name="sse"
          :tab="`SSE 时间线 (${sseSnapshot.event_count})`"
        >
          <SseTimelineViewer
            :sse="sseSnapshot"
            interactive
            @pick-sse-assertion="emit('pick-sse-assertion', $event)"
          />
        </NTabPane>
        <NTabPane
          v-if="wsSnapshot"
          name="websocket"
          :tab="`WebSocket 时间线 (${wsFrameCount})`"
        >
          <WsTimelineViewer
            :websocket="wsSnapshot"
            :status-code="httpStatusCode"
            :ttfb-ms="wsTtfbMs"
          />
        </NTabPane>
        <NTabPane name="body" tab="响应体">
          <NSpace vertical :size="8">
            <div class="body-toolbar">
              <NRadioGroup v-model:value="bodyViewMode" size="small">
                <NRadioButton value="tree" :disabled="!hasStructuredJson">点选树</NRadioButton>
                <NRadioButton value="json" :disabled="!hasStructuredJson">JSON</NRadioButton>
                <NRadioButton value="text">原始文本</NRadioButton>
              </NRadioGroup>

              <NSpace v-if="binarySha256" :size="4">
                <NButton
                  size="tiny"
                  secondary
                  type="success"
                  @click="emit('pick-binary-sha256', binarySha256)"
                >
                  <template #icon><Plus :size="11" /></template>
                  SHA-256 断言
                </NButton>
                <NButton
                  v-if="binaryByteLength !== null"
                  size="tiny"
                  secondary
                  @click="emit('pick-binary-size', binaryByteLength)"
                >
                  <template #icon><Plus :size="11" /></template>
                  大小断言
                </NButton>
              </NSpace>
            </div>

            <NAlert v-if="isTruncatedJson" type="info" size="small">
              响应体体积超过 512 KiB 已安全截断为预览文本，当前展示前 4096 字符。
            </NAlert>

            <div
              v-if="bodyViewMode === 'tree' && hasStructuredJson"
              class="tree-container"
            >
              <JsonTreePicker
                :data="actualResp.json"
                @pick-extract="emit('pick-extract', $event)"
                @pick-assertion="emit('pick-assertion', $event)"
              />
            </div>

            <CodeEditor
              v-else-if="bodyViewMode === 'json' && hasStructuredJson"
              :model-value="prettyBodyJson"
              language="json"
              readonly
              min-height="240px"
              max-height="460px"
            />

            <pre v-else class="raw-preview mono-text">{{ rawBodyText || '（空响应体）' }}</pre>

            <div v-if="binarySha256" class="binary-meta mono-text">
              SHA-256: {{ binarySha256 }}
              <NButton size="tiny" quaternary @click="copyText(binarySha256)">
                <template #icon><Copy :size="11" /></template>
              </NButton>
            </div>

            <NDataTable
              v-if="forEachIterations.length > 0"
              size="small"
              :columns="forEachColumns"
              :data="forEachIterations"
              :scroll-x="560"
              :max-height="200"
            />
          </NSpace>
        </NTabPane>

        <NTabPane
          name="assertions"
          :tab="`断言结果 (${assertionPassedCount}/${result.assertion_results.length})`"
        >
          <NDataTable
            v-if="result.assertion_results.length > 0"
            size="small"
            :columns="assertionColumns"
            :data="result.assertion_results"
          />
          <NEmpty v-else size="small" description="当前用例未配置断言规则" />
        </NTabPane>

        <NTabPane name="extracted" :tab="`提取变量 (${extractedList.length})`">
          <NDataTable
            v-if="extractedList.length > 0"
            size="small"
            :columns="extractedColumns"
            :data="extractedList"
          />
          <NEmpty v-else size="small" description="本次试跑未提取到变量（可切到响应体点选字段 + 提取）" />
        </NTabPane>

        <NTabPane name="request" tab="实际请求">
          <NDescriptions v-if="result.status !== 'skipped'" bordered :column="1" size="small" label-placement="top">
            <NDescriptionsItem label="请求行">
              <span class="mono-text">{{ actualReq.method }} {{ actualReq.url }}</span>
            </NDescriptionsItem>
            <NDescriptionsItem label="请求快照 JSON">
              <CodeEditor
                :model-value="formatJsonPretty(actualReq)"
                language="json"
                readonly
                min-height="200px"
                max-height="380px"
              />
            </NDescriptionsItem>
          </NDescriptions>
          <NEmpty v-else size="small" description="跳过用例未发送实际 HTTP 请求" />
        </NTabPane>

        <NTabPane
          name="meta"
          :tab="`响应头 & 前置 (${responseHeaderRows.length}/${result.prerequisite_results.length})`"
        >
          <NSpace vertical :size="12">
            <NDataTable
              v-if="result.prerequisite_results.length > 0"
              size="small"
              :columns="prereqColumns"
              :data="result.prerequisite_results"
            />
            <NDataTable
              v-if="responseHeaderRows.length > 0"
              size="small"
              :columns="headerColumns"
              :data="responseHeaderRows"
            />
            <NEmpty
              v-if="result.prerequisite_results.length === 0 && responseHeaderRows.length === 0"
              size="small"
              description="无响应头及前置用例记录"
            />
          </NSpace>
        </NTabPane>
      </NTabs>
    </div>
  </NSpin>
</template>

<style scoped>
.inspector-empty {
  height: 100%;
  min-height: 360px;
  display: flex;
  align-items: center;
  justify-content: center;
  border: 1px dashed var(--ap-border-subtle);
  border-radius: 8px;
  padding: 24px;
}

.inspector-root {
  display: flex;
  flex-direction: column;
}

.status-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 10px;
  border-radius: 8px;
  background-color: rgba(128, 128, 128, 0.08);
  margin-bottom: 10px;
}

.body-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.tree-container {
  max-height: 440px;
  overflow: auto;
  border: 1px solid var(--ap-border-subtle);
  border-radius: 6px;
  padding: 8px;
}

.raw-preview {
  margin: 0;
  padding: 10px;
  border-radius: 6px;
  border: 1px solid var(--ap-border-subtle);
  max-height: 420px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
  font-size: 12px;
}

.binary-meta {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 11px;
  opacity: 0.78;
}
</style>
