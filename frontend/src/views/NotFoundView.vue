<script setup lang="ts">
import { useRouter } from 'vue-router';
import { NButton, NSpace } from 'naive-ui';
import { ArrowLeft, Compass, FolderKanban } from 'lucide-vue-next';

const router = useRouter();
</script>

<template>
  <div class="ap-not-found">
    <div class="ap-not-found-card">
      <div class="ap-not-found-badge mono-text">
        <Compass :size="15" />
        <span>404</span>
      </div>
      <h1 class="ap-not-found-title">页面不存在</h1>
      <p class="ap-not-found-desc">
        你访问的路由地址无效或对应资源已被移除，可返回上一页或回到项目广场继续操作。
      </p>
      <NSpace justify="center" :size="10">
        <NButton @click="router.back()">
          <template #icon><ArrowLeft :size="14" /></template>
          返回上一页
        </NButton>
        <NButton type="primary" @click="router.push('/projects')">
          <template #icon><FolderKanban :size="14" /></template>
          返回项目广场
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
