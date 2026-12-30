<script lang="ts">
const FRAME_PREVIEW_ELLIPSIS = '…';
const BOUNDED_TEXT_TRUNCATION_MARKER = '\n…（内容已截断）';

export interface BoundedPrettyResult {
  text: string;
  truncated: boolean;
}

interface BoundedJsonState {
  chunks: string[];
  length: number;
  limit: number;
  truncated: boolean;
  nodeCount: number;
  maxNodes: number;
  seen: WeakSet<object>;
}

function appendBounded(state: BoundedJsonState, token: string): boolean {
  if (state.truncated) return false;
  const remaining = state.limit - state.length;
  if (token.length <= remaining) {
    state.chunks.push(token);
    state.length += token.length;
    return true;
  }
  if (remaining > 0) {
    state.chunks.push(token.slice(0, remaining));
    state.length += remaining;
  }
  state.truncated = true;
  return false;
}

function appendBoundedJsonString(state: BoundedJsonState, raw: string): void {
  if (!appendBounded(state, '"')) return;
  for (let i = 0; i < raw.length; i += 1) {
    if (state.truncated) break;
    const code = raw.charCodeAt(i);
    let token: string;
    if (code === 0x22) token = '\\"';
    else if (code === 0x5c) token = '\\\\';
    else if (code === 0x0a) token = '\\n';
    else if (code === 0x0d) token = '\\r';
    else if (code === 0x09) token = '\\t';
    else if (code === 0x08) token = '\\b';
    else if (code === 0x0c) token = '\\f';
    else if (code < 0x20) token = `\\u${code.toString(16).padStart(4, '0')}`;
    else token = raw.charAt(i);
    if (!appendBounded(state, token)) break;
  }
  if (!state.truncated) appendBounded(state, '"');
}

/** 轻量有界 pretty 序列化：按字符预算与节点上限早停，绝不遍历超大子树。 */
function serializeBoundedJson(value: unknown, maxChars: number): BoundedPrettyResult {
  const limit = Math.max(1, Math.floor(maxChars));
  const state: BoundedJsonState = {
    chunks: [],
    length: 0,
    limit,
    truncated: false,
    nodeCount: 0,
    maxNodes: Math.max(64, Math.min(4096, limit)),
    seen: new WeakSet<object>(),
  };

  const writeValue = (val: unknown, depth: number, indent: string): void => {
    if (state.truncated) return;
    state.nodeCount += 1;
    if (state.nodeCount > state.maxNodes || depth > 64) {
      state.truncated = true;
      return;
    }
    if (val === null) {
      appendBounded(state, 'null');
      return;
    }
    const valueType = typeof val;
    if (valueType === 'string') {
      appendBoundedJsonString(state, val as string);
      return;
    }
    if (valueType === 'number') {
      const num = val as number;
      appendBounded(state, Number.isFinite(num) ? String(num) : 'null');
      return;
    }
    if (valueType === 'boolean') {
      appendBounded(state, val ? 'true' : 'false');
      return;
    }
    if (valueType === 'bigint') {
      appendBoundedJsonString(state, String(val));
      return;
    }
    if (valueType !== 'object') {
      appendBounded(state, 'null');
      return;
    }
    const obj = val as object;
    if (state.seen.has(obj)) {
      appendBounded(state, '"[Circular]"');
      return;
    }
    state.seen.add(obj);
    const nextIndent = `${indent}  `;
    if (Array.isArray(val)) {
      if (val.length === 0) {
        appendBounded(state, '[]');
        state.seen.delete(obj);
        return;
      }
      if (!appendBounded(state, '[\n')) {
        state.seen.delete(obj);
        return;
      }
      for (let i = 0; i < val.length; i += 1) {
        if (state.truncated) break;
        if (i > 0 && !appendBounded(state, ',\n')) break;
        if (!appendBounded(state, nextIndent)) break;
        writeValue(val[i], depth + 1, nextIndent);
      }
      if (!state.truncated) appendBounded(state, `\n${indent}]`);
    } else {
      const record = val as Record<string, unknown>;
      let hasEntry = false;
      for (const key in record) {
        if (state.truncated) break;
        if (!Object.prototype.hasOwnProperty.call(record, key)) continue;
        if (!hasEntry) {
          if (!appendBounded(state, '{\n')) break;
          hasEntry = true;
        } else if (!appendBounded(state, ',\n')) {
          break;
        }
        if (!appendBounded(state, nextIndent)) break;
        appendBoundedJsonString(state, key);
        if (state.truncated) break;
        if (!appendBounded(state, ': ')) break;
        writeValue(record[key], depth + 1, nextIndent);
      }
      if (!state.truncated) {
        appendBounded(state, hasEntry ? `\n${indent}}` : '{}');
      }
    }
    state.seen.delete(obj);
  };

  writeValue(value, 0, '');
  return { text: state.chunks.join(''), truncated: state.truncated };
}

function clipNormalizedText(raw: string, maxChars: number): string {
  const limit = Math.max(1, Math.floor(maxChars));
  if (raw.length === 0) return '';
  const head = raw.length > limit + 1 ? raw.slice(0, limit + 1) : raw;
  const collapsed = head.replace(/\s+/g, ' ').trim();
  if (!collapsed) return raw.length > limit ? FRAME_PREVIEW_ELLIPSIS : '';
  if (raw.length <= limit) return collapsed;
  const base = collapsed.length > limit ? collapsed.slice(0, limit) : collapsed;
  return base.endsWith(FRAME_PREVIEW_ELLIPSIS)
    ? base
    : `${base}${FRAME_PREVIEW_ELLIPSIS}`;
}

function finalizeTruncatedText(raw: string, limit: number): BoundedPrettyResult {
  const marker = BOUNDED_TEXT_TRUNCATION_MARKER;
  if (limit <= marker.length) {
    return { text: marker.slice(0, limit), truncated: true };
  }
  const keep = limit - marker.length;
  const head = raw.length > keep ? raw.slice(0, keep) : raw;
  return { text: `${head}${marker}`, truncated: true };
}

export function buildBoundedFramePreview(
  data: unknown,
  json: unknown,
  maxChars = 140,
): string {
  const limit = Math.max(1, Math.floor(maxChars));
  if (typeof data === 'string' && data.length > 0) {
    const preview = clipNormalizedText(data, limit);
    if (preview) return preview;
  }
  if (json !== null && json !== undefined) {
    const budget = Math.min(400, limit + 1);
    const serialized = serializeBoundedJson(json, budget);
    const preview = clipNormalizedText(serialized.text, limit);
    if (preview) return preview;
  }
  if (data !== null && data !== undefined && typeof data !== 'string') {
    const budget = Math.min(400, limit + 1);
    const serialized = serializeBoundedJson(data, budget);
    return clipNormalizedText(serialized.text, limit);
  }
  return '';
}

export function resolveBoundedPretty(
  data: unknown,
  json: unknown,
  maxChars = 16_384,
): BoundedPrettyResult {
  const limit = Math.max(1, Math.floor(maxChars));
  if (json !== null && json !== undefined) {
    const serialized = serializeBoundedJson(json, limit);
    if (serialized.truncated || serialized.text.length > limit) {
      return finalizeTruncatedText(serialized.text, limit);
    }
    return { text: serialized.text, truncated: false };
  }
  if (typeof data === 'string') {
    if (data.length <= limit) return { text: data, truncated: false };
    return finalizeTruncatedText(data, limit);
  }
  if (data !== null && data !== undefined) {
    const serialized = serializeBoundedJson(data, limit);
    if (serialized.truncated || serialized.text.length > limit) {
      return finalizeTruncatedText(serialized.text, limit);
    }
    return { text: serialized.text, truncated: false };
  }
  return { text: '', truncated: false };
}

export function buildBoundedPrettyText(
  data: unknown,
  json: unknown,
  maxChars = 16_384,
): string {
  return resolveBoundedPretty(data, json, maxChars).text;
}

export function probeFrameIsLarge(
  data: unknown,
  json: unknown,
  threshold = 240,
): boolean {
  const limit = Math.max(1, Math.floor(threshold));
  if (typeof data === 'string' && data.length > 0) {
    return data.length > limit;
  }
  if (json !== null && json !== undefined) {
    const probe = serializeBoundedJson(json, limit + 1);
    return probe.truncated || probe.text.length > limit;
  }
  if (data !== null && data !== undefined && typeof data !== 'string') {
    const probe = serializeBoundedJson(data, limit + 1);
    return probe.truncated || probe.text.length > limit;
  }
  return false;
}
</script>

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
const showAllFrames = ref<Record<number, boolean>>({});
const fullFrameTexts = ref<Record<number, string>>({});
const lastJsonExpanded = ref(false);
const lastJsonShowAll = ref(false);

interface WsFrameView {
  key: number;
  frame: WebSocketMessageFrameSnapshot;
  preview: string;
}

const framePreviewCache = new WeakMap<object, string>();
const frameExpandedCache = new WeakMap<object, BoundedPrettyResult>();

function frameKey(frame: WebSocketMessageFrameSnapshot, idx: number): number {
  return typeof frame.index === 'number' ? frame.index : idx;
}

function previewForFrame(frame: WebSocketMessageFrameSnapshot): string {
  const cached = framePreviewCache.get(frame);
  if (cached !== undefined) return cached;
  const rawPreview = buildBoundedFramePreview(frame.data, frame.json, 140);
  const preview = rawPreview || '（空帧）';
  framePreviewCache.set(frame, preview);
  return preview;
}

function expandedForFrame(frame: WebSocketMessageFrameSnapshot): BoundedPrettyResult {
  const cached = frameExpandedCache.get(frame);
  if (cached !== undefined) return cached;
  const result = resolveBoundedPretty(frame.data, frame.json, 16_384);
  frameExpandedCache.set(frame, result);
  return result;
}

function expandedTextFor(frame: WebSocketMessageFrameSnapshot): string {
  return expandedForFrame(frame).text;
}

function isExpandedTruncated(frame: WebSocketMessageFrameSnapshot): boolean {
  return expandedForFrame(frame).truncated;
}

function fullFrameText(frame: WebSocketMessageFrameSnapshot): string {
  if (typeof frame.data === 'string' && frame.data.length > 0) return frame.data;
  if (frame.json !== null && frame.json !== undefined) return formatJsonPretty(frame.json);
  return '';
}

const frameViews = computed<WsFrameView[]>(() =>
  orderedFrames.value.map((frame, idx) => ({
    key: frameKey(frame, idx),
    frame,
    preview: previewForFrame(frame),
  })),
);

const lastJsonLarge = computed<boolean>(() =>
  lastJson.value !== null && probeFrameIsLarge(undefined, lastJson.value, 16_384),
);
const lastJsonPreview = computed<string>(() =>
  lastJson.value === null ? '' : buildBoundedFramePreview(undefined, lastJson.value, 280),
);
const lastJsonSmallText = computed<string>(() =>
  lastJson.value === null || lastJsonLarge.value
    ? ''
    : resolveBoundedPretty(undefined, lastJson.value, 16_384).text,
);
const lastJsonExpandedResult = computed<BoundedPrettyResult>(() =>
  resolveBoundedPretty(undefined, lastJson.value, 16_384),
);
const lastJsonFullText = computed<string>(() =>
  lastJson.value === null ? '' : formatJsonPretty(lastJson.value),
);

function toggleFrame(key: number): void {
  expandedFrames.value = {
    ...expandedFrames.value,
    [key]: !expandedFrames.value[key],
  };
}

function toggleShowAllFrame(key: number, frame: WebSocketMessageFrameSnapshot): void {
  if (showAllFrames.value[key]) {
    showAllFrames.value = { ...showAllFrames.value, [key]: false };
    return;
  }
  if (fullFrameTexts.value[key] === undefined) {
    fullFrameTexts.value = { ...fullFrameTexts.value, [key]: fullFrameText(frame) };
  }
  showAllFrames.value = { ...showAllFrames.value, [key]: true };
}

function toggleLastJsonShowAll(): void {
  lastJsonShowAll.value = !lastJsonShowAll.value;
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
    const record = value as Record<string, unknown>;
    let hasKey = false;
    for (const key in record) {
      if (out.length >= 24) break;
      if (!Object.prototype.hasOwnProperty.call(record, key)) continue;
      hasKey = true;
      const segment = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(key)
        ? `.${key}`
        : `['${key.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}']`;
      collectJsonPaths(record[key], `${prefix}${segment}`, depth + 1, out);
    }
    if (!hasKey) {
      out.push(prefix);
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

function copyFrameFull(key: number, frame: WebSocketMessageFrameSnapshot): void {
  void copyText(fullFrameText(frame), `frame:${key}`);
}

function copyLastJsonFull(): void {
  if (lastJson.value === null) return;
  void copyText(formatJsonPretty(lastJson.value), 'last-json-full');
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
          <NButton
            v-if="lastJsonLarge"
            size="tiny"
            secondary
            @click="lastJsonExpanded = !lastJsonExpanded"
          >
            {{ lastJsonExpanded ? '收起' : '展开' }}
          </NButton>
          <template v-if="lastJsonLarge && lastJsonExpanded">
            <NButton size="tiny" secondary @click="copyLastJsonFull">
              <template #icon><Copy :size="11" /></template>
              {{ copyFeedback === 'last-json-full' ? '已复制' : '复制完整内容' }}
            </NButton>
            <NButton
              v-if="lastJsonExpandedResult.truncated"
              size="tiny"
              quaternary
              @click="toggleLastJsonShowAll"
            >
              {{ lastJsonShowAll ? '仅显示前 16KB' : '显示全部' }}
            </NButton>
          </template>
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
        <pre
          v-if="lastJsonLarge && lastJsonExpanded"
          class="ws-code-block mono-text"
        >{{
          lastJsonShowAll ? lastJsonFullText : lastJsonExpandedResult.text
        }}</pre>
        <div v-else-if="lastJsonLarge" class="ws-json-preview mono-text">
          {{ lastJsonPreview }}
        </div>
        <pre v-else class="ws-code-block mono-text">{{ lastJsonSmallText }}</pre>
      </NSpace>
    </NCard>

    <NEmpty v-if="frameViews.length === 0" size="small" description="未捕获到 WebSocket 消息帧" />
    <div v-else class="ws-timeline">
      <div
        v-for="view in frameViews"
        :key="`${view.frame.index}-${view.key}`"
        class="ws-frame-card"
        :class="{ 'is-binary': view.frame.type === 'binary' }"
      >
        <div class="ws-frame-head">
          <NSpace :size="6" align="center" wrap>
            <NTag size="tiny" :bordered="false" class="mono-text">
              #{{ view.key + 1 }}
            </NTag>
            <NTag
              size="tiny"
              :type="view.frame.type === 'binary' ? 'warning' : 'info'"
              :bordered="false"
            >
              {{ view.frame.type === 'binary' ? '二进制' : '文本' }}
            </NTag>
            <span class="ws-offset mono-text">+{{ view.frame.offset_ms }} ms</span>
          </NSpace>
          <NSpace :size="4" align="center">
            <NButton
              size="tiny"
              quaternary
              @click="toggleFrame(view.key)"
            >
              {{ expandedFrames[view.key] ? '收起' : '展开' }}
            </NButton>
            <NButton
              size="tiny"
              quaternary
              @click="copyFrameFull(view.key, view.frame)"
            >
              <template #icon><Copy :size="11" /></template>
              {{
                copyFeedback === `frame:${view.key}`
                  ? '已复制'
                  : expandedFrames[view.key]
                    ? '复制完整内容'
                    : '复制'
              }}
            </NButton>
            <NButton
              v-if="expandedFrames[view.key] && isExpandedTruncated(view.frame)"
              size="tiny"
              quaternary
              @click="toggleShowAllFrame(view.key, view.frame)"
            >
              {{ showAllFrames[view.key] ? '仅显示前 16KB' : '显示全部' }}
            </NButton>
          </NSpace>
        </div>
        <pre
          v-if="expandedFrames[view.key]"
          class="ws-frame-data mono-text"
        >{{
          showAllFrames[view.key]
            ? fullFrameTexts[view.key]
            : expandedTextFor(view.frame)
        }}</pre>
        <div v-else class="ws-frame-preview mono-text">{{ view.preview }}</div>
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

.ws-json-preview {
  font-size: 12px;
  opacity: 0.85;
  word-break: break-all;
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
