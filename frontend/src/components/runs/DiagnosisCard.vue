<script setup lang="ts">
import { computed, toRef } from 'vue';
import { NAlert, NButton, NCard, NSpace, NTag } from 'naive-ui';
import { Sparkles } from 'lucide-vue-next';
import {
  formatDiagnosisCategoryLabel,
  getDiagnosisCategoryTagType,
  useDiagnosisParser,
} from '@/composables/useDiagnosisParser';

interface Props {
  diagnosis: string | null;
  diagnosisCategory?: string | null;
  status: string;
  loading?: boolean;
}

const props = withDefaults(defineProps<Props>(), {
  diagnosisCategory: null,
  loading: false,
});

const emit = defineEmits<{
  trigger: [];
}>();

const parsed = useDiagnosisParser(toRef(props, 'diagnosis'));
const activeCategory = computed(() => props.diagnosisCategory || parsed.value?.category || null);
const canDiagnose = computed(() => props.status === 'failed' || props.status === 'error');
</script>

<template>
  <NCard size="small" title="AI 根因诊断">
    <template #header-extra>
      <NSpace align="center" :size="8">
        <NTag
          v-if="activeCategory"
          size="tiny"
          :type="getDiagnosisCategoryTagType(activeCategory)"
        >
          {{ formatDiagnosisCategoryLabel(activeCategory) }}
        </NTag>
        <NTag v-if="parsed?.confidence !== null && parsed?.confidence !== undefined" size="tiny" :bordered="false">
          置信度 {{ Math.round(parsed.confidence * 100) }}%
        </NTag>
        <NButton
          v-if="canDiagnose"
          size="tiny"
          type="primary"
          :loading="loading"
          @click="emit('trigger')"
        >
          <template #icon><Sparkles :size="12" /></template>
          {{ diagnosis ? '重新诊断' : '生成 AI 诊断' }}
        </NButton>
      </NSpace>
    </template>

    <div v-if="!parsed" style="opacity: 0.68">
      {{
        !canDiagnose
          ? '仅失败或异常用例支持 AI 根因诊断。'
          : '暂无诊断结果，点击右上角按钮调用 AI 分析契约、历史记录与断言偏差。'
      }}
    </div>

    <NSpace v-else-if="parsed.isStructured" vertical :size="10">
      <NAlert v-if="activeCategory === 'real_bug'" type="error" title="安全护栏：疑似服务端真实缺陷">
        已锁定禁止自动修改用例或放宽断言，请优先定位并修复后端接口代码。
      </NAlert>

      <NAlert type="error" :show-icon="false">
        <template #header>
          <NTag size="tiny" type="error" :bordered="false">根因分析</NTag>
        </template>
        <div class="diagnosis-text">{{ parsed.rootCause || '-' }}</div>
      </NAlert>

      <NAlert type="warning" :show-icon="false">
        <template #header>
          <NTag size="tiny" type="warning" :bordered="false">关键证据</NTag>
        </template>
        <div class="diagnosis-text">{{ parsed.evidence || '-' }}</div>
      </NAlert>

      <NAlert type="info" :show-icon="false">
        <template #header>
          <NTag size="tiny" type="info" :bordered="false">修复建议</NTag>
        </template>
        <div class="diagnosis-text">{{ parsed.suggestion || '-' }}</div>
      </NAlert>
    </NSpace>

    <pre v-else class="raw-diagnosis">{{ parsed.rawText }}</pre>
  </NCard>
</template>

<style scoped>
.diagnosis-text {
  white-space: pre-wrap;
  line-height: 1.6;
}

.raw-diagnosis {
  margin: 0;
  padding: 12px;
  border-radius: 6px;
  background: rgba(128, 128, 128, 0.1);
  white-space: pre-wrap;
  font-size: 12px;
  line-height: 1.6;
}
</style>
