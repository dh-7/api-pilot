<script setup lang="ts">
import { computed, toRef } from 'vue';
import { NAlert, NButton, NCard, NSpace, NTag } from 'naive-ui';
import { AlertCircle, FileSearch, Lightbulb, Sparkles } from 'lucide-vue-next';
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
          :bordered="false"
          :type="getDiagnosisCategoryTagType(activeCategory)"
        >
          {{ formatDiagnosisCategoryLabel(activeCategory) }}
        </NTag>
        <NTag
          v-if="parsed?.confidence !== null && parsed?.confidence !== undefined"
          size="tiny"
          :bordered="false"
          class="mono-text"
        >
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

    <div v-if="!parsed" class="diag-empty">
      {{
        !canDiagnose
          ? '仅失败或异常用例支持 AI 根因诊断。'
          : '暂无诊断结果，点击右上角按钮调用 AI 分析契约、历史记录与断言偏差。'
      }}
    </div>

    <div v-else-if="parsed.isStructured" class="diag-sections">
      <NAlert v-if="activeCategory === 'real_bug'" type="error" title="安全护栏：疑似服务端真实缺陷">
        已锁定禁止自动修改用例或放宽断言，请优先定位并修复后端接口代码。
      </NAlert>

      <section class="diag-block is-cause">
        <div class="diag-block-head">
          <AlertCircle :size="14" />
          <span>根因分析</span>
        </div>
        <div class="diag-block-text">{{ parsed.rootCause || '-' }}</div>
      </section>

      <section class="diag-block is-evidence">
        <div class="diag-block-head">
          <FileSearch :size="14" />
          <span>关键证据</span>
        </div>
        <div class="diag-block-text mono-text">{{ parsed.evidence || '-' }}</div>
      </section>

      <section class="diag-block is-suggestion">
        <div class="diag-block-head">
          <Lightbulb :size="14" />
          <span>修复建议</span>
        </div>
        <div class="diag-block-text">{{ parsed.suggestion || '-' }}</div>
      </section>
    </div>

    <pre v-else class="raw-diagnosis mono-text">{{ parsed.rawText }}</pre>
  </NCard>
</template>

<style scoped>
.diag-empty {
  font-size: 13px;
  color: var(--ap-text-3);
}

.diag-sections {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.diag-block {
  padding: 10px 12px;
  border-radius: var(--ap-radius-md);
  background: var(--ap-bg-subtle);
  border: 1px solid var(--ap-border);
  border-left-width: 3px;
}

.diag-block.is-cause {
  border-left-color: var(--ap-error);
}

.diag-block.is-evidence {
  border-left-color: var(--ap-warning);
}

.diag-block.is-suggestion {
  border-left-color: var(--ap-accent);
}

.diag-block-head {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  font-weight: 600;
  margin-bottom: 6px;
}

.diag-block.is-cause .diag-block-head {
  color: var(--ap-error);
}

.diag-block.is-evidence .diag-block-head {
  color: var(--ap-warning);
}

.diag-block.is-suggestion .diag-block-head {
  color: var(--ap-accent);
}

.diag-block-text {
  white-space: pre-wrap;
  font-size: 13px;
  line-height: 1.6;
  color: var(--ap-text-1);
}

.raw-diagnosis {
  margin: 0;
  padding: 12px;
  border-radius: var(--ap-radius-md);
  background: var(--ap-bg-subtle);
  border: 1px solid var(--ap-border);
  white-space: pre-wrap;
  font-size: 12px;
  line-height: 1.6;
  color: var(--ap-text-1);
}
</style>
