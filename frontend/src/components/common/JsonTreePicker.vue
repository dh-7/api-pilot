<script setup lang="ts">
import { computed, ref } from 'vue';
import { NButton, NSpace, useMessage } from 'naive-ui';
import { ChevronDown, ChevronRight, Copy, Plus } from 'lucide-vue-next';
import { buildJsonPathFromSegments } from '@/utils/responsePicker';

defineOptions({ name: 'JsonTreePicker' });

interface Props {
  data: unknown;
  segments?: Array<string | number>;
  label?: string;
  depth?: number;
}

const props = withDefaults(defineProps<Props>(), {
  segments: () => [],
  label: '$',
  depth: 0,
});

const emit = defineEmits<{
  'pick-extract': [payload: { path: string; value: unknown }];
  'pick-assertion': [payload: { path: string; value: unknown }];
}>();

const message = useMessage();

const isArray = computed(() => Array.isArray(props.data));
const isObject = computed(
  () => typeof props.data === 'object' && props.data !== null && !Array.isArray(props.data),
);
const isExpandable = computed(() => isArray.value || isObject.value);

const entries = computed<Array<{ key: string | number; value: unknown }>>(() => {
  if (isArray.value) {
    return (props.data as unknown[]).map((val, idx) => ({ key: idx, value: val }));
  }
  if (isObject.value) {
    return Object.entries(props.data as Record<string, unknown>).map(([k, val]) => ({
      key: k,
      value: val,
    }));
  }
  return [];
});

// 默认展开前 2 层且子节点数 <= 30，避免大 JSON 首次渲染卡顿
const expanded = ref(props.depth < 2 && entries.value.length <= 30);

const currentPath = computed(() => buildJsonPathFromSegments(props.segments));
const canPick = computed(() => props.segments.length > 0);

const valueTypeClass = computed(() => {
  if (props.data === null) return 'val-null';
  if (typeof props.data === 'string') return 'val-str';
  if (typeof props.data === 'number') return 'val-num';
  if (typeof props.data === 'boolean') return 'val-bool';
  return 'val-meta';
});

const formattedLeaf = computed(() => {
  if (props.data === null) return 'null';
  if (typeof props.data === 'string') {
    const text = props.data.length > 160 ? `${props.data.slice(0, 157)}...` : props.data;
    return JSON.stringify(text);
  }
  if (typeof props.data === 'number' || typeof props.data === 'boolean') {
    return String(props.data);
  }
  if (isArray.value) {
    return `Array[${entries.value.length}]`;
  }
  return `Object{${entries.value.length}}`;
});

async function copyPath(): Promise<void> {
  try {
    await navigator.clipboard.writeText(currentPath.value);
    message.success(`已复制路径 ${currentPath.value}`);
  } catch {
    message.error('复制失败');
  }
}
</script>

<template>
  <div class="json-node" :style="{ paddingLeft: depth > 0 ? '14px' : '0' }">
    <div class="json-line" :title="currentPath">
      <span
        v-if="isExpandable && entries.length > 0"
        class="toggle-btn"
        @click="expanded = !expanded"
      >
        <ChevronDown v-if="expanded" :size="13" />
        <ChevronRight v-else :size="13" />
      </span>
      <span v-else class="toggle-placeholder" />

      <span class="node-key mono-text">{{ label }}</span>
      <span class="colon">:</span>
      <span class="node-val mono-text" :class="valueTypeClass">
        {{ formattedLeaf }}
      </span>

      <NSpace class="node-actions" :size="4">
        <NButton size="tiny" quaternary title="复制 JSONPath" @click="copyPath">
          <template #icon><Copy :size="11" /></template>
        </NButton>
        <NButton
          v-if="canPick"
          size="tiny"
          quaternary
          type="info"
          title="点选提取此字段为上下文变量"
          @click="emit('pick-extract', { path: currentPath, value: data })"
        >
          <template #icon><Plus :size="11" /></template>
          提取
        </NButton>
        <NButton
          v-if="canPick"
          size="tiny"
          quaternary
          type="success"
          title="点选生成响应断言"
          @click="emit('pick-assertion', { path: currentPath, value: data })"
        >
          <template #icon><Plus :size="11" /></template>
          断言
        </NButton>
      </NSpace>
    </div>

    <template v-if="isExpandable && expanded && entries.length > 0">
      <JsonTreePicker
        v-for="entry in entries"
        :key="String(entry.key)"
        :data="entry.value"
        :segments="[...segments, entry.key]"
        :label="typeof entry.key === 'number' ? `[${entry.key}]` : String(entry.key)"
        :depth="depth + 1"
        @pick-extract="emit('pick-extract', $event)"
        @pick-assertion="emit('pick-assertion', $event)"
      />
    </template>
  </div>
</template>

<style scoped>
.json-node {
  font-size: 12px;
  line-height: 1.55;
}

.json-line {
  display: flex;
  align-items: center;
  gap: 5px;
  padding: 2px 6px;
  border-radius: 4px;
  min-height: 24px;
}

.json-line:hover {
  background-color: rgba(59, 130, 246, 0.08);
}

.toggle-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 14px;
  cursor: pointer;
  opacity: 0.72;
  flex-shrink: 0;
}

.toggle-placeholder {
  display: inline-block;
  width: 14px;
  flex-shrink: 0;
}

.node-key {
  font-weight: 600;
  color: #60a5fa;
  flex-shrink: 0;
}

.colon {
  opacity: 0.55;
}

.node-val {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.val-str {
  color: #10b981;
}

.val-num {
  color: #f59e0b;
}

.val-bool {
  color: #c084fc;
}

.val-null,
.val-meta {
  opacity: 0.72;
}

.node-actions {
  margin-left: auto;
  opacity: 0.15;
  transition: opacity 0.12s ease;
  flex-shrink: 0;
}

.json-line:hover .node-actions {
  opacity: 1;
}
</style>
