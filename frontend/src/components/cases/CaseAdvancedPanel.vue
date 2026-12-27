<script setup lang="ts">
import { computed } from 'vue';
import {
  NAlert,
  NButton,
  NCard,
  NDynamicTags,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NSelect,
  NSpace,
  NSwitch,
  type SelectGroupOption,
  type SelectOption,
} from 'naive-ui';
import { Plus, Trash2 } from 'lucide-vue-next';
import KeyValueEditor from '@/components/common/KeyValueEditor.vue';
import TemplateInsertPopover from '@/components/common/TemplateInsertPopover.vue';
import {
  validateCaseFormConflicts,
  type CaseAdvancedModel,
  type PollAssertionDraft,
} from '@/utils/caseFormHelpers';
import type { AvailableVariableItem } from '@/utils/templateCatalog';

interface Props {
  modelValue: CaseAdvancedModel;
  hasParameters?: boolean;
  hasDataFile?: boolean;
  isGraphql?: boolean;
  method?: string;
  hasWebsocket?: boolean;
  hasRequestBody?: boolean;
  assertionTypeOptions: Array<SelectOption | SelectGroupOption>;
  availableVariables?: AvailableVariableItem[];
}

const props = withDefaults(defineProps<Props>(), {
  hasParameters: false,
  hasDataFile: false,
  isGraphql: false,
  method: 'GET',
  hasWebsocket: false,
  hasRequestBody: false,
  availableVariables: () => [],
});

const emit = defineEmits<{
  'update:modelValue': [value: CaseAdvancedModel];
}>();

const skipOperators: SelectOption[] = [
  { label: '等于 (eq)', value: 'eq' },
  { label: '不等于 (ne)', value: 'ne' },
  { label: '为空 (empty)', value: 'empty' },
  { label: '非空 (not_empty)', value: 'not_empty' },
  { label: '包含 (contains)', value: 'contains' },
  { label: '不包含 (not_contains)', value: 'not_contains' },
];

const statusCodePresets: SelectOption[] = [
  { label: '429 (限流)', value: 429 },
  { label: '500', value: 500 },
  { label: '502', value: 502 },
  { label: '503', value: 503 },
  { label: '504', value: 504 },
];

const conflicts = computed(() =>
  validateCaseFormConflicts({
    hasLoadProfile: Boolean(props.modelValue.loadProfile),
    hasRetry: Boolean(props.modelValue.retry),
    hasPollUntil: Boolean(props.modelValue.pollUntil),
    repeat: props.modelValue.repeat || 1,
    hasForEach: Boolean(props.modelValue.forEach),
    hasParameters: props.hasParameters,
    hasDataFile: props.hasDataFile,
    hasSseStream: Boolean(props.modelValue.sseStream),
    isGraphql: props.isGraphql,
    method: props.method,
    hasWebsocket: props.hasWebsocket,
    hasRequestBody: props.hasRequestBody,
  }),
);

function patch(updates: Partial<CaseAdvancedModel>): void {
  emit('update:modelValue', {
    ...props.modelValue,
    ...updates,
  });
}

function patchSkipIf(updates: Partial<NonNullable<CaseAdvancedModel['skipIf']>>): void {
  if (!props.modelValue.skipIf) return;
  patch({ skipIf: { ...props.modelValue.skipIf, ...updates } });
}

function patchForEach(updates: Partial<NonNullable<CaseAdvancedModel['forEach']>>): void {
  if (!props.modelValue.forEach) return;
  patch({ forEach: { ...props.modelValue.forEach, ...updates } });
}

function patchRetry(updates: Partial<NonNullable<CaseAdvancedModel['retry']>>): void {
  if (!props.modelValue.retry) return;
  patch({ retry: { ...props.modelValue.retry, ...updates } });
}

function patchPollUntil(updates: Partial<NonNullable<CaseAdvancedModel['pollUntil']>>): void {
  if (!props.modelValue.pollUntil) return;
  patch({ pollUntil: { ...props.modelValue.pollUntil, ...updates } });
}

function patchPollRule(idx: number, updates: Partial<PollAssertionDraft>): void {
  if (!props.modelValue.pollUntil) return;
  const next = props.modelValue.pollUntil.until_assertions.map((r, i) =>
    i === idx ? { ...r, ...updates } : r,
  );
  patchPollUntil({ until_assertions: next });
}

function patchLoadProfile(updates: Partial<NonNullable<CaseAdvancedModel['loadProfile']>>): void {
  if (!props.modelValue.loadProfile) return;
  patch({ loadProfile: { ...props.modelValue.loadProfile, ...updates } });
}

function toggleSkipIf(enabled: boolean): void {
  patch({
    skipIf: enabled
      ? { left: '', operator: 'eq', right: '', reason: '' }
      : null,
  });
}

function toggleForEach(enabled: boolean): void {
  patch({
    forEach: enabled
      ? { items_var: '', item_alias: 'item', index_alias: 'loop_index', max_iterations: 20 }
      : null,
  });
}

function toggleRetry(enabled: boolean): void {
  patch({
    retry: enabled
      ? {
          max_retries: 2,
          backoff_ms: 300,
          backoff_multiplier: 2,
          retry_on_network_error: true,
          retry_on_status_codes: [502, 503, 504],
          allow_non_idempotent: false,
        }
      : null,
  });
}

function togglePollUntil(enabled: boolean): void {
  patch({
    pollUntil: enabled
      ? {
          interval_ms: 1000,
          timeout_ms: 15000,
          until_assertions: [{ type: 'jsonpath_eq', target: '$.status', expectedRaw: 'done' }],
        }
      : null,
  });
}

function toggleLoadProfile(enabled: boolean): void {
  patch({
    loadProfile: enabled
      ? { concurrency: 5, total_requests: 20, timeout_seconds: 30 }
      : null,
  });
}

function toggleSseStream(enabled: boolean): void {
  patch({
    sseStream: enabled
      ? { max_events: 100, stream_timeout_ms: 15000, stop_on_data: '[DONE]' }
      : null,
  });
}

function patchSseStream(
  updates: Partial<NonNullable<CaseAdvancedModel['sseStream']>>,
): void {
  if (!props.modelValue.sseStream) return;
  patch({ sseStream: { ...props.modelValue.sseStream, ...updates } });
}

function addPollAssertion(): void {
  if (!props.modelValue.pollUntil) return;
  patchPollUntil({
    until_assertions: [
      ...props.modelValue.pollUntil.until_assertions,
      { type: 'jsonpath_eq', target: '$.status', expectedRaw: 'done' },
    ],
  });
}

function removePollAssertion(idx: number): void {
  if (!props.modelValue.pollUntil || props.modelValue.pollUntil.until_assertions.length <= 1) {
    return;
  }
  const next = [...props.modelValue.pollUntil.until_assertions];
  next.splice(idx, 1);
  patchPollUntil({ until_assertions: next });
}
</script>

<template>
  <NSpace vertical :size="12">
    <NAlert v-if="conflicts.length > 0" type="error" size="small" title="配置冲突提醒（保存将被拦截）">
      <ul style="margin: 0; padding-left: 18px">
        <li v-for="(msg, i) in conflicts" :key="i">{{ msg }}</li>
      </ul>
    </NAlert>

    <NCard size="small" title="前置请求 Cookie 与节奏控制">
      <NForm label-placement="top" size="small">
        <NFormItem label="自定义请求 Cookies">
          <KeyValueEditor
            :model-value="modelValue.cookies"
            raw-string
            highlight-sensitive
            :available-variables="availableVariables"
            sensitive-tooltip="该 Cookie 名称包含敏感关键词，运行快照、日志与导出预览中将自动脱敏保护。"
            key-placeholder="Cookie 名，如 session_id"
            @update:model-value="(val) => patch({ cookies: val })"
          />
        </NFormItem>
        <div class="grid-3">
          <NFormItem label="发送前延时 (delay_before_ms)">
            <NInputNumber
              :value="modelValue.delayBeforeMs"
              :min="0"
              :max="60000"
              clearable
              placeholder="默认 0"
              style="width: 100%"
              @update:value="(v) => patch({ delayBeforeMs: v })"
            />
          </NFormItem>
          <NFormItem label="重放次数 (repeat，调试限 <=5)">
            <NInputNumber
              :value="modelValue.repeat"
              :min="1"
              :max="50"
              style="width: 100%"
              @update:value="(v) => patch({ repeat: v ?? 1 })"
            />
          </NFormItem>
          <NFormItem label="重放每次重渲染动态函数">
            <NSwitch
              :value="modelValue.repeatRerender"
              :disabled="modelValue.repeat <= 1"
              @update:value="(v) => patch({ repeatRerender: v })"
            />
          </NFormItem>
        </div>
      </NForm>
    </NCard>

    <NCard size="small" title="条件跳过 (skip_if)">
      <template #header-extra>
        <NSwitch :value="Boolean(modelValue.skipIf)" @update:value="toggleSkipIf" />
      </template>
      <NForm v-if="modelValue.skipIf" label-placement="top" size="small">
        <div class="grid-3">
          <NFormItem label="左值/变量名 (left)">
            <NSpace :size="4" :wrap="false" style="width: 100%">
              <NInput
                :value="modelValue.skipIf.left"
                class="mono-text"
                placeholder="如 env_flag 或 {{skip}}"
                @update:value="(v) => patchSkipIf({ left: v })"
              />
              <TemplateInsertPopover
                :variables="availableVariables"
                button-label="+"
                @insert="(s) => patchSkipIf({ left: `${modelValue.skipIf?.left ?? ''}${s}` })"
              />
            </NSpace>
          </NFormItem>
          <NFormItem label="比较运算符">
            <NSelect
              :value="modelValue.skipIf.operator ?? 'eq'"
              :options="skipOperators"
              @update:value="(v) => patchSkipIf({ operator: v })"
            />
          </NFormItem>
          <NFormItem label="对比右值 (right)">
            <NInput
              :value="modelValue.skipIf.right === undefined || modelValue.skipIf.right === null ? '' : String(modelValue.skipIf.right)"
              class="mono-text"
              placeholder="如 true / prod"
              @update:value="(v) => patchSkipIf({ right: v })"
            />
          </NFormItem>
        </div>
        <NFormItem label="跳过原因说明（可选）">
          <NInput
            :value="modelValue.skipIf.reason ?? ''"
            placeholder="例如：生产环境跳过清理接口"
            @update:value="(v) => patchSkipIf({ reason: v || null })"
          />
        </NFormItem>
      </NForm>
    </NCard>

    <NCard size="small" title="集合循环驱动 (for_each，互斥于 DDT 与压测)">
      <template #header-extra>
        <NSwitch :value="Boolean(modelValue.forEach)" @update:value="toggleForEach" />
      </template>
      <div v-if="modelValue.forEach" class="grid-4">
        <NFormItem label="列表变量名 (items_var)" label-placement="top" size="small">
          <NInput
            :value="modelValue.forEach.items_var"
            class="mono-text"
            placeholder="order_ids"
            @update:value="(v) => patchForEach({ items_var: v })"
          />
        </NFormItem>
        <NFormItem label="元素别名 (item_alias)" label-placement="top" size="small">
          <NInput
            :value="modelValue.forEach.item_alias ?? 'item'"
            class="mono-text"
            @update:value="(v) => patchForEach({ item_alias: v })"
          />
        </NFormItem>
        <NFormItem label="索引别名 (index_alias)" label-placement="top" size="small">
          <NInput
            :value="modelValue.forEach.index_alias ?? 'loop_index'"
            class="mono-text"
            @update:value="(v) => patchForEach({ index_alias: v })"
          />
        </NFormItem>
        <NFormItem label="最大迭代数 (1~50)" label-placement="top" size="small">
          <NInputNumber
            :value="modelValue.forEach.max_iterations ?? 20"
            :min="1"
            :max="50"
            style="width: 100%"
            @update:value="(v) => patchForEach({ max_iterations: v ?? 20 })"
          />
        </NFormItem>
      </div>
    </NCard>

    <NCard size="small" title="自动重试策略 (retry)">
      <template #header-extra>
        <NSwitch :value="Boolean(modelValue.retry)" @update:value="toggleRetry" />
      </template>
      <NForm v-if="modelValue.retry" label-placement="top" size="small">
        <div class="grid-3">
          <NFormItem label="最大重试次数 (0~5)">
            <NInputNumber
              :value="modelValue.retry.max_retries ?? 0"
              :min="0"
              :max="5"
              style="width: 100%"
              @update:value="(v) => patchRetry({ max_retries: v ?? 0 })"
            />
          </NFormItem>
          <NFormItem label="初始退避 (ms)">
            <NInputNumber
              :value="modelValue.retry.backoff_ms ?? 200"
              :min="50"
              :max="10000"
              style="width: 100%"
              @update:value="(v) => patchRetry({ backoff_ms: v ?? 200 })"
            />
          </NFormItem>
          <NFormItem label="退避倍数">
            <NInputNumber
              :value="modelValue.retry.backoff_multiplier ?? 2"
              :min="1"
              :max="5"
              :step="0.5"
              style="width: 100%"
              @update:value="(v) => patchRetry({ backoff_multiplier: v ?? 2 })"
            />
          </NFormItem>
        </div>
        <div class="grid-2">
          <NFormItem label="触发重试的状态码">
            <NSelect
              :value="modelValue.retry.retry_on_status_codes ?? [502, 503, 504]"
              multiple
              :options="statusCodePresets"
              @update:value="(v) => patchRetry({ retry_on_status_codes: v })"
            />
          </NFormItem>
          <NFormItem label="重试选项">
            <NSpace align="center">
              <NSwitch
                :value="modelValue.retry.retry_on_network_error ?? true"
                @update:value="(v) => patchRetry({ retry_on_network_error: v })"
              />
              <span>网络错误重试</span>
              <NSwitch
                :value="modelValue.retry.allow_non_idempotent ?? false"
                @update:value="(v) => patchRetry({ allow_non_idempotent: v })"
              />
              <span>允许 POST/PATCH</span>
            </NSpace>
          </NFormItem>
        </div>
      </NForm>
    </NCard>

    <NCard size="small" title="异步状态轮询 (poll_until，互斥于 repeat > 1)">
      <template #header-extra>
        <NSwitch :value="Boolean(modelValue.pollUntil)" @update:value="togglePollUntil" />
      </template>
      <NForm v-if="modelValue.pollUntil" label-placement="top" size="small">
        <div class="grid-2">
          <NFormItem label="轮询间隔 (interval_ms)">
            <NInputNumber
              :value="modelValue.pollUntil.interval_ms"
              :min="50"
              :max="30000"
              style="width: 100%"
              @update:value="(v) => patchPollUntil({ interval_ms: v ?? 500 })"
            />
          </NFormItem>
          <NFormItem label="总超时上限 (timeout_ms)">
            <NInputNumber
              :value="modelValue.pollUntil.timeout_ms"
              :min="200"
              :max="300000"
              style="width: 100%"
              @update:value="(v) => patchPollUntil({ timeout_ms: v ?? 15000 })"
            />
          </NFormItem>
        </div>
        <NFormItem label="停止轮询条件 (until_assertions)">
          <NSpace vertical style="width: 100%" :size="6">
            <div
              v-for="(rule, idx) in modelValue.pollUntil.until_assertions"
              :key="idx"
              class="poll-rule-row"
            >
              <NSelect
                :value="rule.type"
                :options="assertionTypeOptions"
                @update:value="(v) => patchPollRule(idx, { type: v })"
              />
              <NInput
                :value="rule.target"
                class="mono-text"
                placeholder="$.status"
                @update:value="(v) => patchPollRule(idx, { target: v })"
              />
              <NInput
                :value="rule.expectedRaw"
                class="mono-text"
                placeholder="done"
                @update:value="(v) => patchPollRule(idx, { expectedRaw: v })"
              />
              <NButton
                size="small"
                type="error"
                quaternary
                :disabled="modelValue.pollUntil.until_assertions.length <= 1"
                @click="removePollAssertion(idx)"
              >
                <template #icon><Trash2 :size="14" /></template>
              </NButton>
            </div>
            <NButton size="small" dashed @click="addPollAssertion">
              <template #icon><Plus :size="13" /></template>
              添加轮询条件
            </NButton>
          </NSpace>
        </NFormItem>
      </NForm>
    </NCard>

    <NCard size="small" title="轻量并发基准 (load_profile，仅测试集运行生效)">
      <template #header-extra>
        <NSwitch :value="Boolean(modelValue.loadProfile)" @update:value="toggleLoadProfile" />
      </template>
      <div v-if="modelValue.loadProfile" class="grid-3">
        <NFormItem label="并发数 (1~200)" label-placement="top" size="small">
          <NInputNumber
            :value="modelValue.loadProfile.concurrency"
            :min="1"
            :max="200"
            style="width: 100%"
            @update:value="(v) => patchLoadProfile({ concurrency: v ?? 5 })"
          />
        </NFormItem>
        <NFormItem label="总请求数 (1~5000)" label-placement="top" size="small">
          <NInputNumber
            :value="modelValue.loadProfile.total_requests"
            :min="1"
            :max="5000"
            style="width: 100%"
            @update:value="(v) => patchLoadProfile({ total_requests: v ?? 20 })"
          />
        </NFormItem>
        <NFormItem label="超时秒数 (1~300)" label-placement="top" size="small">
          <NInputNumber
            :value="modelValue.loadProfile.timeout_seconds ?? 30"
            :min="1"
            :max="300"
            style="width: 100%"
            @update:value="(v) => patchLoadProfile({ timeout_seconds: v ?? 30 })"
          />
        </NFormItem>
      </div>
    </NCard>

    <NCard size="small" title="SSE 流式响应 (stream_mode='sse'，与压测/轮询/重放/循环互斥)">
      <template #header-extra>
        <NSwitch
          :value="Boolean(modelValue.sseStream)"
          :disabled="hasWebsocket"
          @update:value="toggleSseStream"
        />
      </template>
      <div v-if="modelValue.sseStream" class="grid-3">
        <NFormItem label="最大事件帧数 (max_events, 1~500)" label-placement="top" size="small">
          <NInputNumber
            :value="modelValue.sseStream.max_events"
            :min="1"
            :max="500"
            clearable
            placeholder="默认 100"
            style="width: 100%"
            @update:value="(v) => patchSseStream({ max_events: v })"
          />
        </NFormItem>
        <NFormItem label="流读取总超时 (stream_timeout_ms)" label-placement="top" size="small">
          <NInputNumber
            :value="modelValue.sseStream.stream_timeout_ms"
            :min="200"
            :max="300000"
            :step="1000"
            clearable
            placeholder="默认 30000"
            style="width: 100%"
            @update:value="(v) => patchSseStream({ stream_timeout_ms: v })"
          />
        </NFormItem>
        <NFormItem label="终止哨兵 data (stop_on_data，可选)" label-placement="top" size="small">
          <NInput
            :value="modelValue.sseStream.stop_on_data"
            class="mono-text"
            placeholder="如 [DONE]"
            @update:value="(v) => patchSseStream({ stop_on_data: v })"
          />
        </NFormItem>
      </div>
    </NCard>

    <NCard size="small" title="依赖声明与覆盖点">
      <div class="grid-2">
        <NFormItem label="前置依赖用例编号 (depends_on)" label-placement="top" size="small">
          <NDynamicTags
            :value="modelValue.dependsOn"
            @update:value="(v: string[]) => patch({ dependsOn: v })"
          />
        </NFormItem>
        <NFormItem label="覆盖测试点 (coverage_points)" label-placement="top" size="small">
          <NDynamicTags
            :value="modelValue.coveragePoints"
            @update:value="(v: string[]) => patch({ coveragePoints: v })"
          />
        </NFormItem>
      </div>
    </NCard>
  </NSpace>
</template>

<style scoped>
.poll-rule-row {
  display: grid;
  grid-template-columns: 185px 1fr 1fr auto;
  gap: 6px;
  align-items: center;
}

@media (max-width: 768px) {
  .poll-rule-row {
    grid-template-columns: 1fr;
  }
}
</style>
