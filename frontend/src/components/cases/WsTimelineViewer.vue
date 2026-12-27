<script setup lang="ts">
import { computed, ref } from 'vue';
import {
  NAlert,
  NButton,
  NCard,
  NEmpty,
  NInput,
  NSpace,
  NTag,
} from 'naive-ui';
import { Copy } from 'lucide-vue-next';
import type {
  WebSocketMessageFrameSnapshot,
  WebSocketResponseSnapshot,
} from '@/api/types';
import { formatJsonPretty } from '@/utils/format';

interface Props {
  websocket: WebSocketResponseSnapshot;
  statusCode?: number | null;
  ttfbMs?: number | null;
}

const props = withDefaults(defineProps<Props>(), {
  statusCode: null,
  ttfbMs: null,
});

const frames = computed<WebSocketMessageFrameSnapshot[]>(() =>
  Array.isArray(props.websocket.messages) ? props.websocket.messages : [],
);

const orderedFrames = computed<WebSocketMessageFrameSnapshot[]>(() =>
  [...frames.value].sort((a, b) => {
    const offsetA = typeof a.offset_ms === 'number' ? a.offset_ms : null;
    const offsetB = typeof b.offset_ms === 'number' ? b.offset_ms : null;
    if (offsetA !== null && offsetB !== null && offsetA !== offsetB) {
      return offsetA - offsetB;
    }
    return (
      (typeof a.index === 'number' ? a.index : 0) -
      (typeof b.index === 'number' ? b.index : 0)
    );
  }),
);

const messageCount = computed<number>(() =>
  typeof props.websocket.message_count === 'number'
    ? props.websocket.message_count
    : frames.value.length,
);

const closeCode = computed<number | null>(() =>
  typeof props.websocket.close_code === 'number' ? props.websocket.close_code : null,
);

const truncated = computed<boolean>(() => Boolean(props.websocket.truncated));
const isTruncated = computed<boolean>(
  () => truncated.value || messageCount.value > frames.value.length,
);
const subprotocol = computed<string>(() =>
  typeof props.websocket.subprotocol === 'string' ? props.websocket.subprotocol : '',
);
const handshakeStatus = computed<number | null>(() => {
  if (typeof props.statusCode === 'number') return props.statusCode;
  return typeof props.websocket.status_code === 'number'
    ? props.websocket.status_code
    : null;
});
const ttfbMs = computed<number | null>(() => {
  if (typeof props.ttfbMs === 'number') return props.ttfbMs;
  return typeof props.websocket.ttfb_ms === 'number'
    ? props.websocket.ttfb_ms
    : null;
});

const handshakeTagType = computed<'success' | 'warning' | 'error' | 'default'>(() => {
  const code = handshakeStatus.value;
  if (code === null) return 'default';
  if (code === 101 || (code >= 200 && code < 300)) return 'success';
  if (code >= 300 && code < 500) return 'warning';
  return 'error';
});

const lastJson = computed<unknown>(() =>
  props.websocket.last_json === undefined ? null : props.websocket.last_json,
);
const lastJsonPath = ref('$');

const copyFeedback = ref('');
const expandedFrames = ref<Record<number, boolean>>({});

function frameKey(frame: WebSocketMessageFrameSnapshot, idx: number): number {
  return typeof frame.index === 'number' ? frame.index : idx;
}

function frameText(frame: WebSocketMessageFrameSnapshot): string {
  if (frame.json !== null && frame.json !== undefined) {
    return formatJsonPretty(frame.json);
  }
  return typeof frame.data === 'string' ? frame.data : '';
}

function framePreview(frame: WebSocketMessageFrameSnapshot): string {
  const normalized = frameText(frame).replace(/\s+/g, ' ').trim();
  if (!normalized) return '（空帧）';
  if (normalized.length <= 140) return normalized;
  return `${normalized.slice(0, 140)}…`;
}

function toggleFrame(key: number): void {
  expandedFrames.value = {
    ...expandedFrames.value,
    [key]: !expandedFrames.value[key],
  };
}

function collectJsonPaths(
  value: unknown,
  prefix = '$',
  depth = 0,
  out: string[] = [],
): string[] {
  if (out.length >= 24 || depth > 4) return out;
  if (Array.isArray(value)) {
    if (value.length === 0) {
      out.push(prefix);
      return out;
    }
    value.slice(0, 5).forEach((item, idx) => {
      collectJsonPaths(item, `${prefix}[${idx}]`, depth + 1, out);
    });
    return out;
  }
  if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length === 0) {
      out.push(prefix);
      return out;
    }
    for (const [key, val] of entries) {
      if (out.length >= 24) break;
      const segment = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(key)
        ? `.${key}`
        : `['${key.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}']`;
      collectJsonPaths(val, `${prefix}${segment}`, depth + 1, out);
    }
    return out;
  }
  out.push(prefix);
  return out;
}

const lastJsonPaths = computed<string[]>(() => {
  if (lastJson.value === null || lastJson.value === undefined) return [];
  return collectJsonPaths(lastJson.value);
});

async function copyText(text: string, label: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    copyFeedback.value = label;
    globalThis.setTimeout(() => {
      if (copyFeedback.value === label) copyFeedback.value = '';
    }, 1500);
  } catch {
    copyFeedback.value = '';
  }
}

function pickLastJsonPath(path: string): void {
  lastJsonPath.value = path;
  void copyText(path, `path:${path}`);
}
</script>

<template>
  <NSpace vertical :size="10">
    <div class="ws-metrics-bar">
      <NSpace :size="6" wrap align="center">
        <NTag size="small" :type="handshakeTagType" class="mono-text">
          握手状态码 HTTP {{ handshakeStatus ?? '-' }}
        </NTag>
        <NTag
          v-if="closeCode !== null"
          size="small"
          :type="closeCode === 1000 ? 'success' : 'warning'"
          :bordered="false"
          class="mono-text"
        >
          close_code {{ closeCode }}
        </NTag>
        <NTag size="small" :bordered="false" class="mono-text">
          {{ subprotocol ? `协商子协议 ${subprotocol}` : '未协商子协议' }}
        </NTag>
        <NTag size="small" type="success" :bordered="false" class="mono-text">
          帧数 {{ messageCount }}
        </NTag>
        <NTag size="small" :type="isTruncated ? 'warning' : 'success'" :bordered="false">
          {{ isTruncated ? '已截断' : '未截断' }}
        </NTag>
        <NTag size="small" type="info" :bordered="false" class="mono-text">
          TTFB {{ ttfbMs !== null ? `${ttfbMs} ms` : '-' }}
        </NTag>
      </NSpace>
    </div>

    <NAlert
      v-if="isTruncated"
      type="warning"
      size="small"
    >
      <span>{{ truncated ? '会话帧已截断：' : '会话帧快照已截断：' }}</span>
      共接收 {{ messageCount }} 帧，快照仅保留 {{ frames.length }} 帧用于展示（超出 max_messages 或
      max_message_bytes 限制的内容未完整保留，断言基于完整会话计算）。
    </NAlert>

    <NCard
      v-if="lastJson !== null"
      size="small"
      embedded
      title="末帧 JSON (last_json)"
    >
      <template #header-extra>
        <NSpace :size="6" align="center" wrap>
          <NInput
            v-model:value="lastJsonPath"
            size="tiny"
            class="mono-text"
            placeholder="JSONPath，如 $.type"
            style="width: 170px"
          />
          <NButton
            size="tiny"
            secondary
            type="info"
            @click="copyText(lastJsonPath, 'last-json-path')"
          >
            <template #icon><Copy :size="11" /></template>
            {{ copyFeedback === 'last-json-path' ? '已复制 JSONPath' : '复制末帧 JSONPath' }}
          </NButton>
        </NSpace>
      </template>
      <NSpace vertical :size="6">
        <NSpace :size="4" wrap>
          <NButton
            v-for="path in lastJsonPaths"
            :key="path"
            size="tiny"
            secondary
            class="mono-text"
            @click="pickLastJsonPath(path)"
          >
            {{ copyFeedback === `path:${path}` ? '已复制' : path }}
          </NButton>
        </NSpace>
        <pre class="ws-code-block mono-text">{{ formatJsonPretty(lastJson) }}</pre>
      </NSpace>
    </NCard>

    <NEmpty v-if="orderedFrames.length === 0" size="small" description="未捕获到 WebSocket 消息帧" />
    <div v-else class="ws-timeline">
      <div
        v-for="(frame, idx) in orderedFrames"
        :key="`${frame.index}-${idx}`"
        class="ws-frame-card"
        :class="{ 'is-binary': frame.type === 'binary' }"
      >
        <div class="ws-frame-head">
          <NSpace :size="6" align="center" wrap>
            <NTag size="tiny" :bordered="false" class="mono-text">
              #{{ frameKey(frame, idx) + 1 }}
            </NTag>
            <NTag
              size="tiny"
              :type="frame.type === 'binary' ? 'warning' : 'info'"
              :bordered="false"
            >
              {{ frame.type === 'binary' ? '二进制' : '文本' }}
            </NTag>
            <span class="ws-offset mono-text">+{{ frame.offset_ms }} ms</span>
          </NSpace>
          <NSpace :size="4" align="center">
            <NButton
              size="tiny"
              quaternary
              @click="toggleFrame(frameKey(frame, idx))"
            >
              {{ expandedFrames[frameKey(frame, idx)] ? '收起' : '展开' }}
            </NButton>
            <NButton
              size="tiny"
              quaternary
              @click="copyText(frameText(frame), `frame:${frameKey(frame, idx)}`)"
            >
              <template #icon><Copy :size="11" /></template>
              {{ copyFeedback === `frame:${frameKey(frame, idx)}` ? '已复制' : '复制' }}
            </NButton>
          </NSpace>
        </div>
        <pre
          v-if="expandedFrames[frameKey(frame, idx)]"
          class="ws-frame-data mono-text"
        >{{ frameText(frame) }}</pre>
        <div v-else class="ws-frame-preview mono-text">{{ framePreview(frame) }}</div>
      </div>
    </div>
  </NSpace>
</template>

<style scoped>
.ws-metrics-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.ws-code-block {
  margin: 0;
  max-height: 180px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
  font-size: 12px;
}

.ws-timeline {
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-height: 360px;
  overflow-y: auto;
  padding-right: 2px;
}

.ws-frame-card {
  border: 1px solid var(--ap-border-subtle);
  border-left: 3px solid #3b82f6;
  border-radius: 6px;
  padding: 8px 10px;
}

.ws-frame-card.is-binary {
  border-left-color: #f59e0b;
}

.ws-frame-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  margin-bottom: 4px;
}

.ws-offset {
  font-size: 11px;
  opacity: 0.72;
}

.ws-frame-preview {
  font-size: 11px;
  opacity: 0.85;
  word-break: break-all;
}

.ws-frame-data {
  margin: 0;
  max-height: 150px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-all;
  font-size: 11px;
}
</style>
