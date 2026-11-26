<script setup lang="ts">
import { useRouter } from 'vue-router';
import { NButton, NResult } from 'naive-ui';

const router = useRouter();
</script>

<template>
  <NResult
    status="404"
    title="404 · 页面不存在"
    description="你访问的路由地址不存在，请返回项目广场继续操作。"
    style="padding: 48px 0"
  >
    <template #footer>
      <NButton type="primary" @click="router.push('/projects')">返回项目广场</NButton>
    </template>
  </NResult>
</template>
