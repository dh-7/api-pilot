<script setup lang="ts">
import { computed } from 'vue';

interface Props {
  method: string;
  size?: 'xs' | 'sm';
}

const props = withDefaults(defineProps<Props>(), {
  size: 'sm',
});

const normalized = computed(() => (props.method || 'GET').toUpperCase());

const variantClass = computed(() => {
  switch (normalized.value) {
    case 'GET':
      return 'is-get';
    case 'POST':
      return 'is-post';
    case 'PUT':
      return 'is-put';
    case 'PATCH':
      return 'is-patch';
    case 'DELETE':
      return 'is-delete';
    default:
      return 'is-other';
  }
});
</script>

<template>
  <span class="ap-method-badge mono-text" :class="[variantClass, `is-${size}`]">
    {{ normalized }}
  </span>
</template>

<style scoped>
.ap-method-badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--ap-radius-sm);
  font-weight: 700;
  letter-spacing: 0.02em;
  line-height: 1;
  border: 1px solid transparent;
  user-select: none;
  flex-shrink: 0;
}

.ap-method-badge.is-sm {
  min-width: 54px;
  padding: 4px 6px;
  font-size: 11px;
}

.ap-method-badge.is-xs {
  min-width: 44px;
  padding: 3px 5px;
  font-size: 10px;
}

.ap-method-badge.is-get {
  color: var(--ap-method-get-fg);
  background: var(--ap-method-get-bg);
  border-color: var(--ap-method-get-bd);
}

.ap-method-badge.is-post {
  color: var(--ap-method-post-fg);
  background: var(--ap-method-post-bg);
  border-color: var(--ap-method-post-bd);
}

.ap-method-badge.is-put {
  color: var(--ap-method-put-fg);
  background: var(--ap-method-put-bg);
  border-color: var(--ap-method-put-bd);
}

.ap-method-badge.is-patch {
  color: var(--ap-method-patch-fg);
  background: var(--ap-method-patch-bg);
  border-color: var(--ap-method-patch-bd);
}

.ap-method-badge.is-delete {
  color: var(--ap-method-delete-fg);
  background: var(--ap-method-delete-bg);
  border-color: var(--ap-method-delete-bd);
}

.ap-method-badge.is-other {
  color: var(--ap-method-other-fg);
  background: var(--ap-method-other-bg);
  border-color: var(--ap-method-other-bd);
}
</style>
