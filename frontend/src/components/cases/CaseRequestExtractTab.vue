<script setup lang="ts">
import { ref } from 'vue';
import {
  NButton,
  NCheckbox,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NRadioButton,
  NRadioGroup,
  NSelect,
  NSpace,
  type SelectOption,
} from 'naive-ui';
import { Plus, Trash2 } from 'lucide-vue-next';
import type { ExtractMatchMode, ExtractRule, ExtractSource } from '@/api/types';
import MultipartBodyEditor from '@/components/cases/MultipartBodyEditor.vue';
import CodeEditor from '@/components/common/CodeEditor.vue';
import KeyValueEditor from '@/components/common/KeyValueEditor.vue';
import TemplateInsertPopover from '@/components/common/TemplateInsertPopover.vue';
import {
  BINARY_EXTRACT_OPTIONS,
  EXTRACT_MATCH_MODE_OPTIONS,
  EXTRACT_SOURCE_OPTIONS,
  METHOD_OPTIONS,
  type CaseFormState,
} from '@/utils/caseFormCodec';
import {
  insertIntoNaiveInput,
  type AvailableVariableItem,
  type NaiveInputLike,
} from '@/utils/templateCatalog';

interface Props {
  form: Readonly<CaseFormState>;
  availableVariables: AvailableVariableItem[];
  authProfileOptions?: SelectOption[];
}

const props = withDefaults(defineProps<Props>(), {
  authProfileOptions: () => [],
});

const emit = defineEmits<{
  patch: [updates: Partial<CaseFormState>];
  'add-extract': [];
  'update-extract': [idx: number, rule: ExtractRule];
  'remove-extract': [idx: number];
}>();

const pathInputRef = ref<NaiveInputLike | null>(null);
const jsonBodyEditorRef = ref<InstanceType<typeof CodeEditor> | null>(null);
const rawBodyInputRef = ref<NaiveInputLike | null>(null);

function updateExtractField(idx: number, patch: Partial<ExtractRule>): void {
  const current = props.form.extract[idx];
  if (!current) return;
  emit('update-extract', idx, { ...current, ...patch });
}

function focusPathInput(): void {
  const target = pathInputRef.value;
  if (!target) return;
  const rawInput =
    target.inputElRef instanceof HTMLInputElement
      ? target.inputElRef
      : target.inputElRef?.value instanceof HTMLInputElement
        ? target.inputElRef.value
        : target.$el?.querySelector('input');
  if (rawInput instanceof HTMLInputElement) {
    rawInput.focus();
  }
}

defineExpose({ focusPathInput });
</script>

<template>
  <NForm label-placement="top" size="small">
    <div class="grid-req-3">
      <NFormItem label="请求方法" required>
        <NSelect
          :value="form.method"
          :options="METHOD_OPTIONS"
          @update:value="(val) => emit('patch', { method: val })"
        />
      </NFormItem>
      <NFormItem label="请求路径（支持 {{var}} 与 @service_alias/path）" required>
        <NSpace :size="4" :wrap="false" style="width: 100%">
          <NInput
            ref="pathInputRef"
            :value="form.path"
            class="mono-text"
            placeholder="/api/orders"
            style="flex: 1; min-width: 0"
            @update:value="(val) => emit('patch', { path: val })"
          />
          <TemplateInsertPopover
            :variables="availableVariables"
            button-label="{x}"
            @insert="
              (s) =>
                insertIntoNaiveInput(pathInputRef, form.path, s, (val) => {
                  emit('patch', { path: val });
                })
            "
          />
        </NSpace>
      </NFormItem>
      <NFormItem label="单用例超时 (timeout_ms)">
        <NInputNumber
          :value="form.timeoutMs"
          :min="100"
          :max="300000"
          :step="500"
          clearable
          placeholder="默认 30000"
          style="width: 100%"
          @update:value="(val) => emit('patch', { timeoutMs: val })"
        />
      </NFormItem>
    </div>

    <NFormItem label="鉴权身份槽位 (auth_profile，默认继承环境 auth_config)">
      <NSelect
        :value="form.auth_profile"
        :options="authProfileOptions"
        clearable
        filterable
        tag
        placeholder="默认（使用环境 auth_config）"
        @update:value="(val) => emit('patch', { auth_profile: val ? String(val).trim() : null })"
      />
    </NFormItem>

    <NFormItem label="Headers">
      <KeyValueEditor
        :model-value="form.headers"
        raw-string
        highlight-sensitive
        :available-variables="availableVariables"
        sensitive-tooltip="该请求头包含敏感关键词，运行快照、日志与导出预览中将自动脱敏保护。"
        @update:model-value="(val) => emit('patch', { headers: val })"
      />
    </NFormItem>

    <NFormItem label="Query Params">
      <KeyValueEditor
        :model-value="form.query"
        :available-variables="availableVariables"
        highlight-sensitive
        sensitive-tooltip="该查询参数包含敏感关键词，运行快照、日志与导出预览中将自动脱敏保护。"
        @update:model-value="(val) => emit('patch', { query: val })"
      />
    </NFormItem>

    <NFormItem label="请求体类型">
      <NRadioGroup
        :value="form.bodyMode"
        size="small"
        @update:value="(val) => emit('patch', { bodyMode: val })"
      >
        <NRadioButton value="none">无 Body</NRadioButton>
        <NRadioButton value="json">JSON Body</NRadioButton>
        <NRadioButton value="form">Form 表单</NRadioButton>
        <NRadioButton value="multipart">Multipart 上传</NRadioButton>
        <NRadioButton value="raw">Raw 原始报文</NRadioButton>
      </NRadioGroup>
    </NFormItem>

    <NFormItem v-if="form.bodyMode === 'json'" label="JSON Body">
      <CodeEditor
        ref="jsonBodyEditorRef"
        :model-value="form.jsonBodyRaw"
        language="json"
        min-height="120px"
        max-height="260px"
        @update:model-value="(val) => emit('patch', { jsonBodyRaw: val })"
      >
        <template #toolbar-extra>
          <TemplateInsertPopover
            :variables="availableVariables"
            @insert="(s) => jsonBodyEditorRef?.insertText(s)"
          />
        </template>
      </CodeEditor>
    </NFormItem>

    <NFormItem v-else-if="form.bodyMode === 'form'" label="Form Body (application/x-www-form-urlencoded)">
      <KeyValueEditor
        :model-value="form.formBody"
        raw-string
        highlight-sensitive
        :available-variables="availableVariables"
        sensitive-tooltip="该表单字段包含敏感关键词，运行快照、日志与导出预览中将自动脱敏保护。"
        @update:model-value="(val) => emit('patch', { formBody: val })"
      />
    </NFormItem>

    <NFormItem v-else-if="form.bodyMode === 'multipart'" label="Multipart 表单 / 文件上传">
      <MultipartBodyEditor
        :model-value="form.multipartBody"
        @update:model-value="(val) => emit('patch', { multipartBody: val })"
      />
    </NFormItem>

    <NFormItem v-else-if="form.bodyMode === 'raw'" label="Raw Body（支持畸形 JSON 或 text/plain）">
      <NSpace vertical style="width: 100%" :size="4">
        <NSpace justify="end">
          <TemplateInsertPopover
            :variables="availableVariables"
            @insert="
              (s) =>
                insertIntoNaiveInput(rawBodyInputRef, form.rawBodyRaw, s, (val) => {
                  emit('patch', { rawBodyRaw: val });
                })
            "
          />
        </NSpace>
        <NInput
          ref="rawBodyInputRef"
          :value="form.rawBodyRaw"
          type="textarea"
          :rows="4"
          class="mono-text"
          placeholder="{malformed_json"
          @update:value="(val) => emit('patch', { rawBodyRaw: val })"
        />
      </NSpace>
    </NFormItem>

    <NFormItem label="多来源变量提取 (extract)">
      <NSpace vertical style="width: 100%" :size="8">
        <div v-for="(rule, idx) in form.extract" :key="idx" class="extract-card">
          <div class="extract-row">
            <NSelect
              :value="rule.source ?? 'json'"
              :options="EXTRACT_SOURCE_OPTIONS"
              @update:value="
                (val) => {
                  const nextSource = val as ExtractSource;
                  updateExtractField(idx, {
                    source: nextSource,
                    ...(nextSource === 'binary' && !rule.expression
                      ? { expression: 'sha256' }
                      : {}),
                  });
                }
              "
            />
            <NInput
              :value="rule.var_name"
              placeholder="var_name，如 auth_token"
              class="mono-text"
              @update:value="(val) => updateExtractField(idx, { var_name: val })"
            />
            <NSelect
              v-if="(rule.source ?? 'json') === 'binary'"
              :value="rule.expression || 'sha256'"
              :options="BINARY_EXTRACT_OPTIONS"
              @update:value="(val) => updateExtractField(idx, { expression: val })"
            />
            <NInput
              v-else
              :value="rule.expression ?? rule.jsonpath ?? ''"
              placeholder="expression/jsonpath，如 $.access_token"
              class="mono-text"
              @update:value="
                (val) =>
                  updateExtractField(idx, {
                    expression: val,
                    ...((rule.source ?? 'json') === 'json' ? { jsonpath: val } : {}),
                  })
              "
            />
            <NSelect
              :value="rule.match_mode ?? 'first'"
              :options="EXTRACT_MATCH_MODE_OPTIONS"
              @update:value="
                (val) => updateExtractField(idx, { match_mode: val as ExtractMatchMode })
              "
            />
            <NButton
              size="small"
              type="error"
              quaternary
              @click="emit('remove-extract', idx)"
            >
              <template #icon><Trash2 :size="14" /></template>
            </NButton>
          </div>
          <NSpace :size="12" align="center" style="margin-top: 6px; padding-left: 2px">
            <NCheckbox
              :checked="Boolean(rule.required)"
              @update:checked="(val) => updateExtractField(idx, { required: val })"
            >
              必填 (required)
            </NCheckbox>
            <NCheckbox
              :checked="Boolean(rule.sensitive)"
              @update:checked="(val) => updateExtractField(idx, { sensitive: val })"
            >
              脱敏 (sensitive)
            </NCheckbox>
            <NInput
              :value="rule.default !== undefined && rule.default !== null ? String(rule.default) : ''"
              size="tiny"
              placeholder="默认值 (可选)"
              class="mono-text"
              style="width: 150px"
              @update:value="(v) => updateExtractField(idx, { default: v === '' ? undefined : v })"
            />
          </NSpace>
        </div>
        <NButton size="small" dashed @click="emit('add-extract')">
          <template #icon><Plus :size="14" /></template>
          添加提取规则
        </NButton>
      </NSpace>
    </NFormItem>
  </NForm>
</template>

<style scoped>
.grid-req-3 {
  display: grid;
  grid-template-columns: 130px 1fr 170px;
  gap: 12px;
}

.extract-card {
  border: 1px solid var(--ap-border-subtle);
  border-radius: 6px;
  padding: 8px;
}

.extract-row {
  display: grid;
  grid-template-columns: 125px 0.9fr 1.2fr 125px auto;
  gap: 8px;
  align-items: center;
}

@media (max-width: 768px) {
  .grid-req-3,
  .extract-row {
    grid-template-columns: 1fr;
  }
}
</style>
