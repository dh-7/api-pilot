<script setup lang="ts">
import { NCard, NList, NListItem, NSpace, NTag } from 'naive-ui';

interface Props {
  title: string;
  description: string;
  stageLabel?: string;
  endpoints: string[];
  plannedFeatures: string[];
}

withDefaults(defineProps<Props>(), {
  stageLabel: '第二阶段核心页面待实现',
});
</script>

<template>
  <NSpace vertical :size="16">
    <NCard :title="title">
      <template #header-extra>
        <NTag type="info" size="small" :bordered="false">{{ stageLabel }}</NTag>
      </template>
      <p class="desc-text">{{ description }}</p>

      <div class="section-block">
        <div class="section-title">关联后端 REST 接口</div>
        <NSpace :size="8" wrap>
          <NTag v-for="ep in endpoints" :key="ep" size="small" class="mono-text">
            {{ ep }}
          </NTag>
        </NSpace>
      </div>

      <div class="section-block">
        <div class="section-title">下一阶段交付清单</div>
        <NList bordered size="small">
          <NListItem v-for="item in plannedFeatures" :key="item">
            {{ item }}
          </NListItem>
        </NList>
      </div>
    </NCard>

    <slot />
  </NSpace>
</template>

<style scoped>
.desc-text {
  margin-top: 0;
  opacity: 0.85;
  line-height: 1.6;
}

.section-block {
  margin-top: 16px;
}

.section-title {
  font-size: 13px;
  font-weight: 600;
  margin-bottom: 8px;
  opacity: 0.78;
}
</style>
