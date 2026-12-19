<script setup lang="ts">
import { h } from 'vue';
import { NInput, NSpace, NTag, NTree, type TreeOption } from 'naive-ui';
import { FolderTree } from 'lucide-vue-next';
import type { ModuleTreeOption } from '@/utils/moduleTree';

interface Props {
  moduleSearch: string;
  filterModule: string | null;
  totalProjectCasesCount: number;
  nodes: ModuleTreeOption[];
}

defineProps<Props>();

const emit = defineEmits<{
  'update:moduleSearch': [value: string];
  select: [fullPath: string | null, hasChildren: boolean];
}>();

function renderLabel({ option }: { option: TreeOption }) {
  const node = option as unknown as ModuleTreeOption;
  return h('span', { class: 'module-tree-row', title: node.fullPath }, [
    h('span', { class: 'module-name' }, node.displaySegment),
    h(
      NSpace,
      { size: 4, wrap: false },
      () => [
        node.draftCount > 0
          ? h(NTag, { size: 'tiny', type: 'warning', bordered: false }, () => `${node.draftCount} 草稿`)
          : null,
        h(NTag, { size: 'tiny', bordered: false }, () => node.count),
      ],
    ),
  ]);
}

function handleTreeSelect(keys: Array<string | number>, options: Array<TreeOption | null>): void {
  const firstKey = keys[0];
  const opt = options[0] as unknown as ModuleTreeOption | null | undefined;
  if (firstKey === undefined || firstKey === null || !opt) {
    emit('select', null, false);
    return;
  }
  emit('select', opt.fullPath, opt.hasChildren);
}
</script>

<template>
  <aside class="module-tree-panel">
    <div class="module-tree-head">
      <NSpace :size="6" align="center">
        <FolderTree :size="14" />
        <span>模块目录</span>
      </NSpace>
    </div>
    <NInput
      :value="moduleSearch"
      size="tiny"
      clearable
      placeholder="筛选模块"
      style="margin-bottom: 8px"
      @update:value="(v) => emit('update:moduleSearch', v)"
    />
    <div class="module-tree-list">
      <div
        class="module-node"
        :class="{ active: filterModule === null }"
        @click="emit('select', null, false)"
      >
        <span class="module-name">全部用例</span>
        <NTag size="tiny" :bordered="false">{{ totalProjectCasesCount }}</NTag>
      </div>
      <NTree
        v-if="nodes.length > 0"
        block-line
        default-expand-all
        :data="nodes as unknown as TreeOption[]"
        :selected-keys="filterModule ? [filterModule] : []"
        :render-label="renderLabel"
        key-field="key"
        children-field="children"
        @update:selected-keys="handleTreeSelect"
      />
    </div>
  </aside>
</template>

<style scoped>
.module-tree-panel {
  border: 1px solid var(--ap-border-subtle);
  border-radius: 8px;
  padding: 10px;
}

.module-tree-head {
  font-size: 13px;
  font-weight: 600;
  margin-bottom: 8px;
}

.module-tree-list {
  display: flex;
  flex-direction: column;
  gap: 2px;
  max-height: calc(100vh - 280px);
  overflow-y: auto;
}

.module-node {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  padding: 5px 8px;
  border-radius: 6px;
  cursor: pointer;
  font-size: 13px;
}

.module-node.active {
  background: rgba(24, 160, 88, 0.12);
  font-weight: 600;
}

:deep(.module-tree-row) {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  width: 100%;
  min-width: 0;
}

.module-name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
