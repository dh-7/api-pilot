<script setup lang="ts">
import { NButton, NPopconfirm, NSpace, NTag } from 'naive-ui';
import { Download, Edit3, FolderPlus, ShieldCheck, Trash2 } from 'lucide-vue-next';

interface Props {
  selectedCount: number;
  reviewing?: boolean;
  triaging?: boolean;
  deleting?: boolean;
  exporting?: boolean;
}

withDefaults(defineProps<Props>(), {
  reviewing: false,
  triaging: false,
  deleting: false,
  exporting: false,
});

const emit = defineEmits<{
  'add-to-suite': [];
  'batch-edit': [];
  'batch-delete': [];
  'export-pytest': [];
  'triage-selected': [];
  'approve-selected': [];
  'reject-selected': [];
}>();
</script>

<template>
  <NSpace v-if="selectedCount > 0" :size="6" align="center" wrap class="ap-context-bar batch-action-bar">
    <NTag size="small" type="primary" :bordered="false" class="mono-text">
      已选 {{ selectedCount }} 条
    </NTag>
    <NButton size="tiny" type="info" secondary :loading="triaging" @click="emit('triage-selected')">
      <template #icon><ShieldCheck :size="12" /></template>
      安全试跑分流
    </NButton>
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
  width: 100%;
  margin-bottom: 12px;
  justify-content: flex-start;
}
</style>
