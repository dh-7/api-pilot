<script setup lang="ts">
import { computed } from 'vue';
import { NAlert, NButton, NCard, NEmpty, NSpace, NTag, useMessage } from 'naive-ui';
import { Copy, Plus } from 'lucide-vue-next';
import type { AssertionType, SseEventFrameSnapshot, SseResponseSnapshot } from '@/api/types';
import { formatJsonPretty } from '@/utils/format';

interface Props {
  sse: SseResponseSnapshot;
  interactive?: boolean;
}

const props = withDefaults(defineProps<Props>(), {
  interactive: false,
});

const emit = defineEmits<{
  'pick-sse-assertion': [payload: { type: AssertionType; target: string; expectedRaw: string }];
}>();

const message = useMessage();

const stopReasonLabel = computed(() => {
  if (props.sse.stopped_by_sentinel) return '命中哨兵提前终止';
  if (props.sse.truncated_reason === 'max_events') return '达到 max_events 上限';
  if (props.sse.truncated_reason === 'timeout') return '流读取超时截断';
  return '流正常结束';
});

const stopReasonType = computed<'success' | 'warning' | 'info'>(() => {
  if (props.sse.truncated_reason === 'timeout') return 'warning';
  if (props.sse.stopped_by_sentinel) return 'success';
  return 'info';
});

const events = computed<SseEventFrameSnapshot[]>(() =>
  Array.isArray(props.sse.events) ? props.sse.events : [],
);

async function copyText(text: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    message.success('已复制到剪贴板');
  } catch {
    message.error('复制失败，请检查剪贴板权限');
  }
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

function pickFrameContains(ev: SseEventFrameSnapshot): void {
  const sample = ev.data.slice(0, 60).trim();
  if (!sample) return;
  emit('pick-sse-assertion', {
    type: 'sse_any_data_contains',
    target: ev.event && ev.event !== 'message' ? ev.event : '',
    expectedRaw: sample,
  });
}
</script>

<template>
  <NSpace vertical :size="10">
    <div class="sse-metrics-bar">
      <NSpace :size="6" wrap align="center">
        <NTag size="small" type="info" class="mono-text">TTFB {{ sse.ttfb_ms }} ms</NTag>
        <NTag
          v-if="sse.first_event_ms !== null && sse.first_event_ms !== undefined"
          size="small"
          :bordered="false"
          class="mono-text"
        >
          首事件 {{ sse.first_event_ms }} ms
        </NTag>
        <NTag size="small" type="success" :bordered="false" class="mono-text">
          有效事件 {{ sse.event_count }}
        </NTag>
        <NTag size="small" :bordered="false" class="mono-text">
          {{ formatBytes(sse.bytes_read) }}
        </NTag>
        <NTag size="small" :type="stopReasonType" :bordered="false">
          {{ stopReasonLabel }}
        </NTag>
      </NSpace>

      <NSpace v-if="interactive" :size="4">
        <NButton
          size="tiny"
          secondary
          type="info"
          @click="
            emit('pick-sse-assertion', {
              type: 'ttfb_lt',
              target: '',
              expectedRaw: String(Math.max(200, Math.ceil((sse.ttfb_ms + 100) / 100) * 100)),
            })
          "
        >
          <template #icon><Plus :size="11" /></template>
          TTFB 断言
        </NButton>
        <NButton
          size="tiny"
          secondary
          type="success"
          @click="
            emit('pick-sse-assertion', {
              type: 'sse_event_count_gte',
              target: '',
              expectedRaw: String(Math.max(1, sse.event_count)),
            })
          "
        >
          <template #icon><Plus :size="11" /></template>
          事件数断言
        </NButton>
      </NSpace>
    </div>

    <NAlert
      v-if="sse.event_count > sse.events_stored"
      type="info"
      size="small"
    >
      共收到 {{ sse.event_count }} 条有效事件，快照已安全截断仅保留前 {{ sse.events_stored }} 条样本（断言基于完整流计算）。
    </NAlert>

    <NCard v-if="sse.concat_text" size="small" embedded title="聚合文本 (concat_text)">
      <template #header-extra>
        <NSpace :size="4">
          <NButton
            v-if="interactive"
            size="tiny"
            quaternary
            type="success"
            @click="
              emit('pick-sse-assertion', {
                type: 'sse_concat_contains',
                target: '',
                expectedRaw: sse.concat_text.slice(0, 40),
              })
            "
          >
            <template #icon><Plus :size="11" /></template>
            聚合断言
          </NButton>
          <NButton size="tiny" quaternary @click="copyText(sse.concat_text)">
            <template #icon><Copy :size="11" /></template>
            复制
          </NButton>
        </NSpace>
      </template>
      <pre class="sse-code-block mono-text">{{ sse.concat_text }}</pre>
    </NCard>

    <NEmpty v-if="events.length === 0" size="small" description="未捕获到 SSE 事件帧" />
    <div v-else class="sse-timeline">
      <div
        v-for="ev in events"
        :key="ev.index"
        class="sse-frame-card"
        :class="{ 'is-sentinel': ev.is_sentinel }"
      >
        <div class="sse-frame-head">
          <NSpace :size="6" align="center" wrap>
            <NTag size="tiny" :bordered="false" class="mono-text">#{{ ev.index + 1 }}</NTag>
            <NTag
              size="tiny"
              :type="ev.is_sentinel ? 'warning' : 'info'"
              :bordered="false"
              class="mono-text"
            >
              {{ ev.event || 'message' }}
            </NTag>
            <NTag v-if="ev.id" size="tiny" :bordered="false" class="mono-text">
              id={{ ev.id }}
            </NTag>
            <NTag v-if="ev.is_sentinel" size="tiny" type="warning">终止哨兵</NTag>
            <span class="sse-offset mono-text">+{{ ev.offset_ms }} ms</span>
          </NSpace>
          <NButton
            v-if="interactive && !ev.is_sentinel && ev.data"
            size="tiny"
            quaternary
            type="success"
            @click="pickFrameContains(ev)"
          >
            <template #icon><Plus :size="11" /></template>
            帧断言
          </NButton>
        </div>
        <pre class="sse-frame-data mono-text">{{
          ev.json !== null && ev.json !== undefined ? formatJsonPretty(ev.json) : ev.data
        }}</pre>
      </div>
    </div>
  </NSpace>
</template>

<style scoped>
.sse-metrics-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.sse-code-block {
  margin: 0;
  max-height: 140px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
  font-size: 12px;
}

.sse-timeline {
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-height: 360px;
  overflow-y: auto;
  padding-right: 2px;
}

.sse-frame-card {
  border: 1px solid var(--ap-border-subtle);
  border-left: 3px solid #3b82f6;
  border-radius: 6px;
  padding: 8px 10px;
}

.sse-frame-card.is-sentinel {
  border-left-color: #f59e0b;
  opacity: 0.85;
}

.sse-frame-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  margin-bottom: 4px;
}

.sse-offset {
  font-size: 11px;
  opacity: 0.72;
}

.sse-frame-data {
  margin: 0;
  max-height: 150px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
  font-size: 11px;
}
</style>
