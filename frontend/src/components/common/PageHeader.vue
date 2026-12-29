<script setup lang="ts">
import { computed } from 'vue';
import { useI18n } from 'vue-i18n';
import { useRouter } from 'vue-router';
import { NButton } from 'naive-ui';
import { ArrowLeft } from 'lucide-vue-next';

interface Props {
  title: string;
  subtitle?: string;
  backTo?: string;
  backLabel?: string;
}

const props = withDefaults(defineProps<Props>(), {
  subtitle: '',
  backTo: '',
  backLabel: '',
});

const router = useRouter();
const { t } = useI18n();
const resolvedBackLabel = computed(() => props.backLabel || t('common.back'));

function handleBack(): void {
  if (props.backTo) {
    void router.push(props.backTo);
  }
}
</script>

<template>
  <header class="ap-page-header">
    <div class="ap-page-header-main">
      <div class="ap-page-title-row">
        <NButton
          v-if="backTo"
          size="tiny"
          quaternary
          class="ap-page-back-btn"
          :aria-label="resolvedBackLabel"
          :title="resolvedBackLabel"
          @click="handleBack"
        >
          <template #icon><ArrowLeft :size="15" /></template>
        </NButton>
        <h1 class="ap-page-title">{{ title }}</h1>
        <div v-if="$slots['title-extra']" class="ap-page-title-extra">
          <slot name="title-extra" />
        </div>
      </div>
      <p v-if="subtitle" class="ap-page-subtitle">{{ subtitle }}</p>
    </div>

    <div v-if="$slots.actions" class="ap-page-header-actions">
      <slot name="actions" />
    </div>
  </header>
</template>

<style scoped>
.ap-page-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px 20px;
  flex-wrap: wrap;
}

.ap-page-header-main {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
  flex: 1 1 260px;
}

.ap-page-title-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  min-width: 0;
}

.ap-page-back-btn {
  margin-left: -4px;
  color: var(--ap-text-2);
}

.ap-page-title {
  margin: 0;
  font-size: 20px;
  font-weight: 600;
  line-height: 1.3;
  letter-spacing: -0.02em;
  color: var(--ap-text-1);
}

.ap-page-title-extra {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.ap-page-subtitle {
  margin: 0;
  font-size: 13px;
  line-height: 1.5;
  color: var(--ap-text-2);
  max-width: 72ch;
}

.ap-page-header-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  flex-shrink: 0;
}

.ap-page-header-actions :deep(.n-upload),
.ap-page-header-actions :deep(.n-upload-trigger) {
  width: auto;
  display: inline-flex;
}

@media (max-width: 640px) {
  .ap-page-title {
    font-size: 18px;
  }

  .ap-page-header-actions {
    width: 100%;
  }
}
</style>
