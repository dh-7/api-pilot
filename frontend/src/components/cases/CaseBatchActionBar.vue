<script setup lang="ts">
import { NButton, NPopconfirm, NSpace, NTag } from 'naive-ui';
import { Download, Edit3, FolderPlus, Trash2 } from 'lucide-vue-next';

interface Props {
  selectedCount: number;
  reviewing?: boolean;
  deleting?: boolean;
  exporting?: boolean;
}

withDefaults(defineProps<Props>(), {
  reviewing: false,
  deleting: false,
  exporting: false,
});

const emit = defineEmits<{
  'add-to-suite': [];
  'batch-edit': [];
  'batch-delete': [];
  'export-pytest': [];
  'approve-selected': [];
  'reject-selected': [];
}>();
</script>

<template>
  <NSpace v-if="selectedCount > 0" :size="6" align="center" wrap class="batch-action-bar">
    <NTag size="small" type="info" :bordered="false">已选 {{ selectedCount }} 条</NTag>
    <NButton size="tiny" type="primary" secondary @click="emit('add-to-suite')">
      <template #icon><FolderPlus :size="12" /></template>
      加入测试集
    </NButton>
    <NButton size="tiny" secondary @click="emit('batch-edit')">
      <template #icon><Edit3 :size="12" /></template>
      批量编辑
    </NButton>
    <NButton size="tiny" secondary :loading="exporting" @click="emit('export-pytest')">
      <template #icon><Download :size="12" /></template>
      导出 Pytest
    </NButton>
    <NButton size="tiny" type="success" secondary :loading="reviewing" @click="emit('approve-selected')">
      批量通过
    </NButton>
    <NButton size="tiny" type="warning" secondary :loading="reviewing" @click="emit('reject-selected')">
      批量驳回
    </NButton>
    <NPopconfirm @positive-click="emit('batch-delete')">
      <template #trigger>
        <NButton size="tiny" type="error" secondary :loading="deleting">
          <template #icon><Trash2 :size="12" /></template>
          批量删除
        </NButton>
      </template>
      确定删除选中的 {{ selectedCount }} 条用例吗？关联套件引用将自动清理。
    </NPopconfirm>
  </NSpace>
</template>

<style scoped>
.batch-action-bar {
  padding: 6px 10px;
  border-radius: 8px;
  background: rgba(32, 128, 240, 0.06);
  border: 1px solid var(--ap-border-subtle);
}
</style>
