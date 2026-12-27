<script setup lang="ts">
import { ref, watch } from 'vue';
import { NButton, NInput, NInputNumber, NSelect, NSpace, NTag } from 'naive-ui';
import { Trash2 } from 'lucide-vue-next';
import type { WebSocketStepAction, WebSocketStepSpec } from '@/api/types';
import { WS_STEP_ACTIONS } from '@/utils/caseFormHelpers';

interface Props {
  step: WebSocketStepSpec;
  index: number;
  removable: boolean;
}

const props = defineProps<Props>();

const emit = defineEmits<{
  'update:step': [payload: WebSocketStepSpec];
  remove: [];
}>();

const dataText = ref('');
const jsonError = ref('');

function formatDataAsJson(data: unknown): string {
  if (data === undefined) return '{}';
  try {
    return JSON.stringify(data, null, 2);
  } catch {
    return '{}';
  }
}

function isSameJsonText(text: string, data: unknown): boolean {
  try {
    const parsed = JSON.parse(text) as unknown;
    return JSON.stringify(parsed) === JSON.stringify(data);
  } catch {
    return false;
  }
}

watch(
  () => [props.step.action, props.step.data] as const,
  ([action, data]) => {
    if (action === 'send_text') {
      const next = typeof data === 'string' ? data : '';
      if (dataText.value !== next) dataText.value = next;
      jsonError.value = '';
    } else if (action === 'send_json') {
      if (!isSameJsonText(dataText.value, data)) {
        dataText.value = formatDataAsJson(data);
      }
      jsonError.value = '';
    } else if (action === 'wait_ms') {
      dataText.value = typeof data === 'number' ? String(data) : '';
      jsonError.value = '';
    } else {
      dataText.value = '';
      jsonError.value = '';
    }
  },
  { immediate: true },
);

function cloneCurrentStep(): WebSocketStepSpec {
  return {
    action: props.step.action,
    ...(props.step.action !== 'recv' && props.step.data !== undefined
      ? { data: props.step.data }
      : {}),
    ...(typeof props.step.timeout_ms === 'number'
      ? { timeout_ms: props.step.timeout_ms }
      : {}),
    ...(typeof props.step.expect_contains === 'string' && props.step.expect_contains !== ''
      ? { expect_contains: props.step.expect_contains }
      : {}),
  };
}

function emitCleanStep(next: WebSocketStepSpec): void {
  const clean: WebSocketStepSpec = { action: next.action };
  if (next.action !== 'recv' && next.data !== undefined) {
    clean.data = next.data;
  }
  if (typeof next.timeout_ms === 'number') {
    clean.timeout_ms = next.timeout_ms;
  }
  if (typeof next.expect_contains === 'string' && next.expect_contains !== '') {
    clean.expect_contains = next.expect_contains;
  }
  emit('update:step', clean);
}

function handleActionChange(nextAction: WebSocketStepAction): void {
  if (nextAction === props.step.action) return;
  const timeoutPart =
    typeof props.step.timeout_ms === 'number' ? { timeout_ms: props.step.timeout_ms } : {};
  if (nextAction === 'recv') {
    emitCleanStep({
      action: 'recv',
      ...timeoutPart,
      ...(props.step.expect_contains ? { expect_contains: props.step.expect_contains } : {}),
    });
    return;
  }
  if (nextAction === 'wait_ms') {
    emitCleanStep({ action: 'wait_ms', data: 500, ...timeoutPart });
    return;
  }
  if (nextAction === 'send_text') {
    emitCleanStep({
      action: 'send_text',
      data: typeof props.step.data === 'string' ? props.step.data : '',
      ...timeoutPart,
    });
    return;
  }
  const jsonData =
    props.step.data !== undefined &&
    props.step.data !== null &&
    typeof props.step.data === 'object'
      ? props.step.data
      : {};
  emitCleanStep({ action: 'send_json', data: jsonData, ...timeoutPart });
}

function handleTextInput(val: string): void {
  dataText.value = val;
  const next = cloneCurrentStep();
  next.action = 'send_text';
  next.data = val;
  emitCleanStep(next);
}

function handleJsonInput(val: string): void {
  dataText.value = val;
  const trimmed = val.trim();
  if (!trimmed) {
    jsonError.value = '请输入合法 JSON';
    return;
  }
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    jsonError.value = '';
    const next = cloneCurrentStep();
    next.action = 'send_json';
    next.data = parsed;
    emitCleanStep(next);
  } catch {
    jsonError.value = 'JSON 语法错误，请修正后继续';
  }
}

function handleWaitInput(val: number | null): void {
  if (typeof val !== 'number' || !Number.isInteger(val)) return;
  const next = cloneCurrentStep();
  next.action = 'wait_ms';
  next.data = val;
  emitCleanStep(next);
}

function handleTimeoutInput(val: number | null): void {
  const next = cloneCurrentStep();
  if (typeof val === 'number' && Number.isInteger(val)) {
    next.timeout_ms = val;
  } else {
    delete next.timeout_ms;
  }
  emitCleanStep(next);
}

function handleExpectInput(val: string): void {
  const next = cloneCurrentStep();
  if (val) {
    next.expect_contains = val;
  } else {
    delete next.expect_contains;
  }
  emitCleanStep(next);
}
</script>

<template>
  <div class="ws-step-card">
    <div class="ws-step-head">
      <NTag size="tiny" :bordered="false" class="mono-text">步骤 #{{ index + 1 }}</NTag>
      <NSelect
        :value="step.action"
        :options="[...WS_STEP_ACTIONS]"
        size="small"
        style="width: 185px"
        @update:value="(val) => handleActionChange(val as WebSocketStepAction)"
      />
      <NInputNumber
        :value="step.timeout_ms ?? null"
        :min="100"
        :max="60000"
        :step="500"
        clearable
        size="small"
        placeholder="单步超时 ms (可选)"
        style="width: 165px"
        @update:value="handleTimeoutInput"
      />
      <NButton
        size="small"
        type="error"
        quaternary
        :disabled="!removable"
        @click="emit('remove')"
      >
        <template #icon><Trash2 :size="14" /></template>
      </NButton>
    </div>

    <div v-if="step.action === 'send_text'" class="ws-step-body">
      <NInput
        :value="dataText"
        type="textarea"
        :rows="2"
        class="mono-text"
        placeholder="发送文本内容，支持 {{var}} 模板"
        @update:value="handleTextInput"
      />
    </div>

    <div v-else-if="step.action === 'send_json'" class="ws-step-body">
      <NInput
        :value="dataText"
        type="textarea"
        :rows="3"
        class="mono-text"
        placeholder='{"type":"ping"}'
        @update:value="handleJsonInput"
      />
      <div v-if="jsonError" class="ws-step-error">{{ jsonError }}</div>
    </div>

    <div v-else-if="step.action === 'wait_ms'" class="ws-step-body">
      <NSpace :size="8" align="center" wrap>
        <NInputNumber
          :value="typeof step.data === 'number' ? step.data : 500"
          :min="1"
          :max="60000"
          :step="100"
          size="small"
          style="width: 170px"
          @update:value="handleWaitInput"
        />
        <span class="ws-step-hint">等待毫秒数 (data，1~60000)</span>
      </NSpace>
    </div>

    <div v-else class="ws-step-body">
      <NInput
        :value="step.expect_contains ?? ''"
        size="small"
        class="mono-text"
        placeholder="期望消息包含的关键字 (expect_contains，可选)"
        @update:value="handleExpectInput"
      />
    </div>
  </div>
</template>

<style scoped>
.ws-step-card {
  border: 1px solid var(--ap-border-subtle);
  border-radius: 6px;
  padding: 8px 10px;
}

.ws-step-head {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.ws-step-body {
  margin-top: 8px;
}

.ws-step-hint {
  font-size: 12px;
  color: var(--ap-text-3);
}

.ws-step-error {
  margin-top: 4px;
  font-size: 12px;
  color: var(--ap-error, #ef4444);
}
</style>
