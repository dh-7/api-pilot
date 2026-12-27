<script setup lang="ts">
import { computed, ref } from 'vue';
import {
  NAlert,
  NButton,
  NCard,
  NEmpty,
  NRadioButton,
  NRadioGroup,
  NSpace,
  NTag,
} from 'naive-ui';
import { AlertTriangle, CheckCircle2, Play, ShieldAlert, X } from 'lucide-vue-next';
import type { DraftTriageItem, DraftTriageResponse } from '@/api/types';
import {
  collectApprovableSafeCaseIds,
  filterTriageItems,
  getTriageBucketLabel,
  getTriageBucketTagType,
  getTrialStatusLabel,
  getTrialStatusTagType,
  type TriageBucketFilter,
} from '@/utils/draftTriage';

interface Props {
  result: DraftTriageResponse;
  approving?: boolean;
}

const props = withDefaults(defineProps<Props>(), {
  approving: false,
});

const emit = defineEmits<{
  'approve-safe': [caseIds: number[]];
  'approve-high-risk': [caseIds: number[]];
  'inspect-case': [caseId: number, mode: 'debug' | 'edit'];
  close: [];
}>();

const bucketFilter = ref<TriageBucketFilter>('all');

const filteredItems = computed<DraftTriageItem[]>(() =>
  filterTriageItems(props.result.items, bucketFilter.value),
);

const approvableSafeIds = computed<number[]>(() => collectApprovableSafeCaseIds(props.result));
</script>

<template>
  <NCard size="small" class="triage-panel">
    <template #header>
      <NSpace align="center" :size="8" wrap>
        <span style="font-weight: 600">安全草稿试跑分流报告</span>
        <NTag size="tiny" type="info" :bordered="false" class="mono-text">
          环境: {{ result.env_name }}
        </NTag>
        <NTag size="tiny" :bordered="false" class="mono-text">
          已试跑 {{ result.executed_count }} / 评估 {{ result.total_evaluated }} 条 · {{ result.duration_ms }}ms
        </NTag>
        <NTag
          v-if="result.skipped_high_risk_count > 0"
          size="tiny"
          type="error"
          :bordered="false"
        >
          已安全跳过 {{ result.skipped_high_risk_count }} 条 R1~R3 高危写操作
        </NTag>
      </NSpace>
    </template>
    <template #header-extra>
      <NSpace align="center" :size="8">
        <NButton
          v-if="approvableSafeIds.length > 0"
          size="tiny"
          type="success"
          :loading="approving"
          @click="emit('approve-safe', approvableSafeIds)"
        >
          <template #icon><CheckCircle2 :size="13" /></template>
          一键批准全部安全通过草稿 ({{ approvableSafeIds.length }})
        </NButton>
        <NButton size="tiny" quaternary aria-label="关闭分流结果" @click="emit('close')">
          <template #icon><X :size="14" /></template>
        </NButton>
      </NSpace>
    </template>

    <NSpace vertical :size="10">
      <NSpace align="center" justify="space-between" wrap>
        <NRadioGroup v-model:value="bucketFilter" size="small">
          <NRadioButton value="all">全部 ({{ result.total_evaluated }})</NRadioButton>
          <NRadioButton value="ready_to_approve">
            安全可批准 ({{ result.summary.ready_to_approve }})
          </NRadioButton>
          <NRadioButton value="needs_review">
            需重点核查 ({{ result.summary.needs_review }})
          </NRadioButton>
          <NRadioButton value="high_risk_manual">
            高危人工确认 ({{ result.summary.high_risk_manual }})
          </NRadioButton>
        </NRadioGroup>
        <span style="font-size: 12px; color: var(--ap-text-3)">
          试跑严格通过隔离子进程执行，高危写操作（R1~R3）默认零发包并强制人工二次确认
        </span>
      </NSpace>

      <NEmpty
        v-if="filteredItems.length === 0"
        size="small"
        description="当前分流桶下暂无用例"
        style="padding: 16px 0"
      />

      <div v-else class="triage-list">
        <div
          v-for="item in filteredItems"
          :key="item.case_id"
          class="triage-item"
          :class="`is-${item.bucket}`"
        >
          <div class="triage-item-head">
            <NSpace align="center" :size="6" wrap>
              <NTag size="tiny" :type="getTriageBucketTagType(item.bucket)" :bordered="false">
                {{ getTriageBucketLabel(item.bucket) }}
              </NTag>
              <NTag size="tiny" :type="getTrialStatusTagType(item.trial_status)" :bordered="false">
                {{ getTrialStatusLabel(item.trial_status) }}
              </NTag>
              <NTag v-if="item.http_status" size="tiny" :bordered="false" class="mono-text">
                HTTP {{ item.http_status }}
              </NTag>
              <span class="mono-text" style="font-size: 12px; opacity: 0.72">
                {{ item.case_code || `#${item.case_id}` }}
              </span>
              <strong style="font-size: 13px">{{ item.name }}</strong>
              <span v-if="item.duration_ms > 0" class="mono-text" style="font-size: 11.5px; opacity: 0.65">
                {{ item.duration_ms }}ms
              </span>
            </NSpace>

            <NSpace :size="6">
              <NButton
                size="tiny"
                secondary
                @click="emit('inspect-case', item.case_id, 'debug')"
              >
                <template #icon><Play :size="11" /></template>
                单条调试
              </NButton>
              <NButton
                size="tiny"
                quaternary
                @click="emit('inspect-case', item.case_id, 'edit')"
              >
                编辑
              </NButton>
              <NButton
                v-if="item.bucket === 'high_risk_manual' && item.review_status !== 'approved'"
                size="tiny"
                type="error"
                secondary
                :loading="approving"
                @click="emit('approve-high-risk', [item.case_id])"
              >
                <template #icon><ShieldAlert :size="12" /></template>
                人工确认审批
              </NButton>
            </NSpace>
          </div>

          <div v-if="item.triage_reasons.length > 0" class="triage-reasons">
            {{ item.triage_reasons.join('；') }}
          </div>

          <NAlert
            v-if="item.bucket === 'high_risk_manual' && item.risk_reasons.length > 0"
            type="error"
            :bordered="false"
            style="margin-top: 6px; font-size: 12px"
          >
            <strong>高危拦截原因（未发包）：</strong>{{ item.risk_reasons.join('；') }}
          </NAlert>

          <NAlert
            v-if="item.error_msg"
            type="warning"
            :bordered="false"
            style="margin-top: 6px; font-size: 12px"
          >
            <strong>试跑报错：</strong>{{ item.error_msg }}
          </NAlert>

          <div v-if="item.failed_assertions.length > 0" class="triage-meta-block">
            <div style="font-size: 12px; font-weight: 600; color: var(--ap-error)">
              未通过断言 ({{ item.failed_assertions.length }})：
            </div>
            <div
              v-for="(fa, fIdx) in item.failed_assertions.slice(0, 3)"
              :key="`fa-${item.case_id}-${fIdx}`"
              class="mono-text"
              style="font-size: 11.5px; opacity: 0.88"
            >
              [{{ String(fa.type ?? '') }}] {{ String(fa.target ?? '-') }} · 期望
              {{ JSON.stringify(fa.expected) }} / 实际 {{ JSON.stringify(fa.actual) }}
            </div>
          </div>

          <NSpace
            v-if="item.quality_warnings.length > 0"
            :size="6"
            wrap
            style="margin-top: 6px"
          >
            <NTag
              v-for="(w, wIdx) in item.quality_warnings"
              :key="`tw-${item.case_id}-${wIdx}`"
              size="tiny"
              :type="w.severity === 'severe' ? 'warning' : 'default'"
              :bordered="false"
            >
              <template v-if="w.severity === 'severe'" #icon>
                <AlertTriangle :size="11" />
              </template>
              {{ w.rule }}: {{ w.message }}
            </NTag>
          </NSpace>
        </div>
      </div>
    </NSpace>
  </NCard>
</template>

<style scoped>
.triage-panel {
  margin-bottom: 14px;
  border-color: rgba(13, 148, 136, 0.35);
}

.triage-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-height: 360px;
  overflow-y: auto;
  padding-right: 4px;
}

.triage-item {
  padding: 10px 12px;
  border-radius: var(--ap-radius-md);
  border: 1px solid var(--ap-border);
  background: var(--ap-bg-subtle);
}

.triage-item.is-ready_to_approve {
  border-left: 3px solid var(--ap-success);
}

.triage-item.is-needs_review {
  border-left: 3px solid var(--ap-warning);
}

.triage-item.is-high_risk_manual {
  border-left: 3px solid var(--ap-error);
}

.triage-item-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.triage-reasons {
  margin-top: 4px;
  font-size: 12px;
  color: var(--ap-text-2);
}

.triage-meta-block {
  margin-top: 6px;
  padding: 6px 8px;
  border-radius: 6px;
  background: var(--ap-bg-surface);
  border: 1px solid var(--ap-border);
}
</style>
