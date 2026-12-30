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
import { NAlert, NButton, NCard, NEmpty, NSpace, NTag, useMessage } from 'naive-ui';
import { Copy, Plus } from 'lucide-vue-next';
import type { AssertionType, SseEventFrameSnapshot, SseResponseSnapshot } from '@/api/types';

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

interface SseFrameView {
  key: number;
  ev: SseEventFrameSnapshot;
  preview: string;
  large: boolean;
  smallText: string;
}

const expandedFrames = ref<Record<number, boolean>>({});
const showAllFrames = ref<Record<number, boolean>>({});
const fullFrameTexts = ref<Record<number, string>>({});
const framePreviewCache = new WeakMap<object, string>();
const frameExpandedCache = new WeakMap<object, BoundedPrettyResult>();

function previewForFrame(ev: SseEventFrameSnapshot): string {
  const cached = framePreviewCache.get(ev);
  if (cached !== undefined) return cached;
  const preview = buildBoundedFramePreview(ev.data, ev.json, 140);
  framePreviewCache.set(ev, preview);
  return preview;
}

function expandedForFrame(ev: SseEventFrameSnapshot): BoundedPrettyResult {
  const cached = frameExpandedCache.get(ev);
  if (cached !== undefined) return cached;
  const result = resolveBoundedPretty(ev.data, ev.json, 16_384);
  frameExpandedCache.set(ev, result);
  return result;
}

const frameViews = computed<SseFrameView[]>(() =>
  events.value.map((ev, idx) => {
    const large = probeFrameIsLarge(ev.data, ev.json, 240);
    return {
      key: idx,
      ev,
      large,
      preview: large ? previewForFrame(ev) : '',
      smallText: large ? '' : expandedForFrame(ev).text,
    };
  }),
);

function fullFrameText(ev: SseEventFrameSnapshot): string {
  if (ev.json !== null && ev.json !== undefined) {
    try {
      return JSON.stringify(ev.json, null, 2);
    } catch {
      return typeof ev.data === 'string' ? ev.data : '';
    }
  }
  return typeof ev.data === 'string' ? ev.data : '';
}

function expandedTextFor(ev: SseEventFrameSnapshot): string {
  return expandedForFrame(ev).text;
}

function isExpandedTruncated(ev: SseEventFrameSnapshot): boolean {
  return expandedForFrame(ev).truncated;
}

function toggleFrame(key: number): void {
  expandedFrames.value = {
    ...expandedFrames.value,
    [key]: !expandedFrames.value[key],
  };
}

function toggleShowAllFrame(key: number, ev: SseEventFrameSnapshot): void {
  if (showAllFrames.value[key]) {
    showAllFrames.value = { ...showAllFrames.value, [key]: false };
    return;
  }
  if (fullFrameTexts.value[key] === undefined) {
    fullFrameTexts.value = { ...fullFrameTexts.value, [key]: fullFrameText(ev) };
  }
  showAllFrames.value = { ...showAllFrames.value, [key]: true };
}

function copyFrameFull(ev: SseEventFrameSnapshot): void {
  const fullText =
    typeof ev.data === 'string' && ev.data.length > 0 ? ev.data : fullFrameText(ev);
  void copyText(fullText);
}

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

    <NEmpty v-if="frameViews.length === 0" size="small" description="未捕获到 SSE 事件帧" />
    <div v-else class="sse-timeline">
      <div
        v-for="view in frameViews"
        :key="view.key"
        class="sse-frame-card"
        :class="{ 'is-sentinel': view.ev.is_sentinel }"
      >
        <div class="sse-frame-head">
          <NSpace :size="6" align="center" wrap>
            <NTag size="tiny" :bordered="false" class="mono-text">#{{ view.ev.index + 1 }}</NTag>
            <NTag
              size="tiny"
              :type="view.ev.is_sentinel ? 'warning' : 'info'"
              :bordered="false"
              class="mono-text"
            >
              {{ view.ev.event || 'message' }}
            </NTag>
            <NTag v-if="view.ev.id" size="tiny" :bordered="false" class="mono-text">
              id={{ view.ev.id }}
            </NTag>
            <NTag v-if="view.ev.is_sentinel" size="tiny" type="warning">终止哨兵</NTag>
            <span class="sse-offset mono-text">+{{ view.ev.offset_ms }} ms</span>
          </NSpace>
          <NSpace :size="4" align="center" wrap>
            <NButton
              v-if="interactive && !view.ev.is_sentinel && view.ev.data"
              size="tiny"
              quaternary
              type="success"
              @click="pickFrameContains(view.ev)"
            >
              <template #icon><Plus :size="11" /></template>
              帧断言
            </NButton>
            <NButton
              v-if="view.large"
              size="tiny"
              quaternary
              @click="toggleFrame(view.key)"
            >
              {{ expandedFrames[view.key] ? '收起' : '展开' }}
            </NButton>
            <template v-if="view.large && expandedFrames[view.key]">
              <NButton size="tiny" quaternary @click="copyFrameFull(view.ev)">
                <template #icon><Copy :size="11" /></template>
                复制完整内容
              </NButton>
              <NButton
                v-if="isExpandedTruncated(view.ev)"
                size="tiny"
                quaternary
                @click="toggleShowAllFrame(view.key, view.ev)"
              >
                {{ showAllFrames[view.key] ? '仅显示前 16KB' : '显示全部' }}
              </NButton>
            </template>
          </NSpace>
        </div>
        <pre
          v-if="view.large && expandedFrames[view.key]"
          class="sse-frame-data mono-text"
        >{{
          showAllFrames[view.key]
            ? fullFrameTexts[view.key]
            : expandedTextFor(view.ev)
        }}</pre>
        <pre v-else-if="!view.large" class="sse-frame-data mono-text">{{
          view.smallText
        }}</pre>
        <div v-else class="sse-frame-preview mono-text">
          {{ view.preview || '（空帧）' }}
        </div>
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

.sse-frame-preview {
  font-size: 11px;
  opacity: 0.85;
  word-break: break-all;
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
