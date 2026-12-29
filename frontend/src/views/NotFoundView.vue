<script setup lang="ts">
import { useI18n } from 'vue-i18n';
import { useRouter } from 'vue-router';
import { NButton, NSpace } from 'naive-ui';
import { ArrowLeft, Compass, FolderKanban } from 'lucide-vue-next';

const router = useRouter();
const { t } = useI18n();
</script>

<template>
  <div class="ap-not-found">
    <div class="ap-not-found-card">
      <div class="ap-not-found-badge mono-text">
        <Compass :size="15" />
        <span>404</span>
      </div>
      <h1 class="ap-not-found-title">{{ t('notFound.title') }}</h1>
      <p class="ap-not-found-desc">
        {{ t('notFound.description') }}
      </p>
      <NSpace justify="center" :size="10">
        <NButton @click="router.back()">
          <template #icon><ArrowLeft :size="14" /></template>
          {{ t('notFound.backPrev') }}
        </NButton>
        <NButton type="primary" @click="router.push('/projects')">
          <template #icon><FolderKanban :size="14" /></template>
          {{ t('notFound.goProjects') }}
        </NButton>
      </NSpace>
    </div>
  </div>
</template>

<style scoped>
.ap-not-found {
  min-height: 60vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
}

.ap-not-found-card {
  width: 100%;
  max-width: 440px;
  padding: 36px 28px;
  text-align: center;
  border-radius: var(--ap-radius-lg);
  background: var(--ap-bg-surface);
  border: 1px solid var(--ap-border);
  box-shadow: var(--ap-shadow-sm);
}

.ap-not-found-badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: var(--ap-radius-sm);
  background: var(--ap-accent-soft);
  color: var(--ap-accent);
  font-size: 12px;
  font-weight: 600;
  margin-bottom: 14px;
}

.ap-not-found-title {
  margin: 0 0 8px;
  font-size: 20px;
  font-weight: 600;
  color: var(--ap-text-1);
}

.ap-not-found-desc {
  margin: 0 0 22px;
  font-size: 13px;
  line-height: 1.6;
  color: var(--ap-text-2);
}
</style>
