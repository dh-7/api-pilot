<script setup lang="ts">
import type { Component } from 'vue';
import { Inbox } from 'lucide-vue-next';

interface Props {
  title: string;
  description?: string;
  icon?: Component;
  compact?: boolean;
}

withDefaults(defineProps<Props>(), {
  description: '',
  icon: undefined,
  compact: false,
});
</script>

<template>
  <div class="ap-empty-state" :class="{ 'is-compact': compact }">
    <div class="ap-empty-icon">
      <component :is="icon ?? Inbox" :size="compact ? 18 : 22" />
    </div>
    <div class="ap-empty-title">{{ title }}</div>
    <p v-if="description" class="ap-empty-desc">{{ description }}</p>
    <div v-if="$slots.actions" class="ap-empty-actions">
      <slot name="actions" />
    </div>
  </div>
</template>

<style scoped>
.ap-empty-state {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
  padding: 40px 20px;
  gap: 8px;
}

.ap-empty-state.is-compact {
  padding: 24px 16px;
}

.ap-empty-icon {
  width: 44px;
  height: 44px;
  border-radius: var(--ap-radius-lg);
  display: flex;
  align-items: center;
  justify-content: center;
  background: var(--ap-bg-subtle);
  border: 1px solid var(--ap-border);
  color: var(--ap-text-2);
  margin-bottom: 4px;
}

.ap-empty-state.is-compact .ap-empty-icon {
  width: 36px;
  height: 36px;
}

.ap-empty-title {
  font-size: 14px;
  font-weight: 600;
  color: var(--ap-text-1);
}

.ap-empty-desc {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.55;
  color: var(--ap-text-2);
  max-width: 420px;
}

.ap-empty-actions {
  margin-top: 8px;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  flex-wrap: wrap;
}

.ap-empty-actions :deep(.n-upload) {
  width: auto;
}
</style>
