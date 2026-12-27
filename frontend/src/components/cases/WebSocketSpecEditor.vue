<script setup lang="ts">
import { ref, watch } from 'vue';
import {
  NAlert,
  NButton,
  NDynamicTags,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NRadioButton,
  NRadioGroup,
  NSpace,
} from 'naive-ui';
import { Plus } from 'lucide-vue-next';
import type { WebSocketSpec, WebSocketStepSpec } from '@/api/types';
import WebSocketStepRow from '@/components/cases/WebSocketStepRow.vue';
import { parseWebSocketStepsJson } from '@/utils/caseFormHelpers';

interface Props {
  modelValue: WebSocketSpec;
}

const props = defineProps<Props>();

const emit = defineEmits<{
  'update:modelValue': [value: WebSocketSpec];
}>();

const editorMode = ref<'form' | 'json'>('form');
const jsonText = ref('[]');
const jsonError = ref('');

function formatStepsJson(steps: WebSocketStepSpec[]): string {
  try {
    return JSON.stringify(steps, null, 2);
  } catch {
    return '[]';
  }
}

function currentSpec(): WebSocketSpec {
  return {
    steps: Array.isArray(props.modelValue.steps) ? [...props.modelValue.steps] : [],
    subprotocols: [...(props.modelValue.subprotocols ?? [])],
    connect_timeout_ms: props.modelValue.connect_timeout_ms ?? 5000,
    max_messages: props.modelValue.max_messages ?? 100,
    max_message_bytes: props.modelValue.max_message_bytes ?? 262144,
  };
}

function patch(updates: Partial<WebSocketSpec>): void {
  emit('update:modelValue', {
    ...currentSpec(),
    ...updates,
  });
}

watch(
  () => props.modelValue.steps,
  (steps) => {
    if (editorMode.value === 'form') {
      jsonText.value = formatStepsJson(Array.isArray(steps) ? steps : []);
    }
  },
  { immediate: true, deep: true },
);

function updateSubprotocols(values: string[]): void {
  const cleaned: string[] = [];
  for (const raw of values) {
    const token = raw.trim();
    if (token && !cleaned.includes(token)) cleaned.push(token);
  }
  patch({ subprotocols: cleaned });
}

function updateBoundedNumber(
  field: 'connect_timeout_ms' | 'max_messages' | 'max_message_bytes',
  value: number | null,
  fallback: number,
): void {
  const next = typeof value === 'number' ? value : fallback;
  if (field === 'connect_timeout_ms') {
    patch({ connect_timeout_ms: next });
  } else if (field === 'max_messages') {
    patch({ max_messages: next });
  } else {
    patch({ max_message_bytes: next });
  }
}

function updateStep(idx: number, step: WebSocketStepSpec): void {
  const steps = [...(props.modelValue.steps ?? [])];
  if (!steps[idx]) return;
  steps[idx] = step;
  patch({ steps });
}

function removeStep(idx: number): void {
  const steps = [...(props.modelValue.steps ?? [])];
  steps.splice(idx, 1);
  patch({ steps });
}

function addStep(): void {
  const steps = [...(props.modelValue.steps ?? [])];
  if (steps.length >= 50) return;
  steps.push({ action: 'recv', timeout_ms: 5000 });
  patch({ steps });
}

function applyJsonSteps(raw: string): boolean {
  try {
    const steps = parseWebSocketStepsJson(raw);
    jsonError.value = '';
    patch({ steps });
    return true;
  } catch (err) {
    jsonError.value = err instanceof Error ? err.message : 'WebSocket steps JSON 校验失败';
    return false;
  }
}

function switchMode(nextMode: 'form' | 'json'): void {
  if (nextMode === editorMode.value) return;
  if (nextMode === 'json') {
    jsonText.value = formatStepsJson(props.modelValue.steps ?? []);
    jsonError.value = '';
    editorMode.value = 'json';
    return;
  }
  if (applyJsonSteps(jsonText.value)) {
    editorMode.value = 'form';
  }
}

function handleJsonInput(val: string): void {
  jsonText.value = val;
  applyJsonSteps(val);
}
</script>

<template>
  <NSpace vertical :size="10" style="width: 100%">
    <NForm label-placement="top" size="small">
      <div class="ws-spec-grid">
        <NFormItem label="协商子协议 (subprotocols，最多 10 个)">
          <NDynamicTags
            :value="modelValue.subprotocols ?? []"
            size="small"
            @update:value="updateSubprotocols"
          />
        </NFormItem>
        <NFormItem label="握手超时 ms (connect_timeout_ms, 200~60000)">
          <NInputNumber
            :value="modelValue.connect_timeout_ms ?? 5000"
            :min="200"
            :max="60000"
            :step="500"
            style="width: 100%"
            @update:value="(v) => updateBoundedNumber('connect_timeout_ms', v, 5000)"
          />
        </NFormItem>
        <NFormItem label="最大消息帧数 (max_messages, 1~200)">
          <NInputNumber
            :value="modelValue.max_messages ?? 100"
            :min="1"
            :max="200"
            style="width: 100%"
            @update:value="(v) => updateBoundedNumber('max_messages', v, 100)"
          />
        </NFormItem>
        <NFormItem label="单帧最大字节 (max_message_bytes, 1024~1048576)">
          <NInputNumber
            :value="modelValue.max_message_bytes ?? 262144"
            :min="1024"
            :max="1048576"
            :step="1024"
            style="width: 100%"
            @update:value="(v) => updateBoundedNumber('max_message_bytes', v, 262144)"
          />
        </NFormItem>
      </div>
    </NForm>

    <div class="ws-steps-toolbar">
      <NSpace align="center" :size="8" wrap>
        <span class="ws-steps-title">声明式收发步骤 (steps)</span>
        <NRadioGroup
          :value="editorMode"
          size="small"
          @update:value="(val) => switchMode(val as 'form' | 'json')"
        >
          <NRadioButton value="form">表单步骤</NRadioButton>
          <NRadioButton value="json">JSON 源码</NRadioButton>
        </NRadioGroup>
      </NSpace>
      <NButton
        v-if="editorMode === 'form'"
        size="small"
        dashed
        :disabled="(modelValue.steps ?? []).length >= 50"
        @click="addStep"
      >
        <template #icon><Plus :size="13" /></template>
        添加步骤
      </NButton>
    </div>

    <template v-if="editorMode === 'form'">
      <NAlert
        v-if="(modelValue.steps ?? []).length === 0"
        type="warning"
        size="small"
      >
        WebSocket 至少需要配置 1 个步骤（如 recv 接收消息）。
      </NAlert>
      <WebSocketStepRow
        v-for="(step, idx) in modelValue.steps ?? []"
        :key="idx"
        :step="step"
        :index="idx"
        :removable="(modelValue.steps ?? []).length > 1"
        @update:step="(next) => updateStep(idx, next)"
        @remove="removeStep(idx)"
      />
    </template>

    <template v-else>
      <NInput
        :value="jsonText"
        type="textarea"
        :rows="8"
        class="mono-text"
        placeholder='[{"action":"send_text","data":"hello"},{"action":"recv","timeout_ms":5000}]'
        @update:value="handleJsonInput"
      />
      <div v-if="jsonError" class="ws-json-error">{{ jsonError }}</div>
      <div class="ws-json-hint">
        支持 action：send_text（字符串 data）、send_json（任意 JSON data）、recv（可配 expect_contains）、wait_ms（1~60000 毫秒 data）。
      </div>
    </template>
  </NSpace>
</template>

<style scoped>
.ws-spec-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
}

.ws-steps-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.ws-steps-title {
  font-size: 13px;
  font-weight: 600;
}

.ws-json-error {
  font-size: 12px;
  color: var(--ap-error, #ef4444);
}

.ws-json-hint {
  font-size: 12px;
  color: var(--ap-text-3);
}

@media (max-width: 960px) {
  .ws-spec-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 640px) {
  .ws-spec-grid {
    grid-template-columns: 1fr;
  }
}
</style>
