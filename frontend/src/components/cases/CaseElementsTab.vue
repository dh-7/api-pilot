<script setup lang="ts">
import { computed } from 'vue';
import {
  NCollapse,
  NCollapseItem,
  NDynamicTags,
  NForm,
  NFormItem,
  NInput,
  NSelect,
  NSwitch,
  type SelectOption,
} from 'naive-ui';
import CodeEditor from '@/components/common/CodeEditor.vue';
import {
  CASE_TYPE_OPTIONS,
  PHASE_OPTIONS,
  PRIORITY_OPTIONS,
  REVIEW_STATUS_OPTIONS,
  type CaseFormState,
} from '@/utils/caseFormCodec';

interface Props {
  form: Readonly<CaseFormState>;
  endpointOptions: SelectOption[];
}

const props = defineProps<Props>();

const emit = defineEmits<{
  patch: [updates: Partial<CaseFormState>];
}>();

const secondaryFilledCount = computed(() => {
  let count = 0;
  if (props.form.preconditions.length > 0) count += 1;
  if (props.form.steps.length > 0) count += 1;
  if (props.form.expected_result.trim()) count += 1;
  const trimmedData = props.form.testDataJson.trim();
  if (trimmedData && trimmedData !== '{}') count += 1;
  return count;
});

const secondaryCollapseTitle = computed(() => {
  const base = '补充文档要素（前置条件 / 步骤 / 预期结果 / 测试数据摘要）';
  return secondaryFilledCount.value > 0 ? `${base} · 已填 ${secondaryFilledCount.value} 项` : base;
});
</script>

<template>
  <NForm label-placement="top" size="small">
    <NFormItem label="用例标题 (name，仅保存时必填)" required>
      <NInput
        :value="form.name"
        placeholder="例如：创建订单-正常下单"
        @update:value="(val) => emit('patch', { name: val })"
      />
    </NFormItem>
    <div class="grid-3">
      <NFormItem label="用例编号 (case_code)">
        <NInput
          :value="form.case_code"
          placeholder="留空自动生成"
          class="mono-text"
          @update:value="(val) => emit('patch', { case_code: val })"
        />
      </NFormItem>
      <NFormItem label="所属模块 (module)">
        <NInput
          :value="form.module"
          placeholder="支持 / 分级，如 orders/checkout"
          @update:value="(val) => emit('patch', { module: val })"
        />
      </NFormItem>
      <NFormItem label="关联接口 (endpoint_id)">
        <NSelect
          :value="form.endpoint_id"
          :options="endpointOptions"
          clearable
          filterable
          placeholder="可选关联"
          @update:value="(val) => emit('patch', { endpoint_id: val })"
        />
      </NFormItem>
    </div>
    <div class="grid-3">
      <NFormItem label="用例类型 (case_type)">
        <NSelect
          :value="form.case_type"
          :options="CASE_TYPE_OPTIONS"
          @update:value="(val) => emit('patch', { case_type: val })"
        />
      </NFormItem>
      <NFormItem label="优先级 (priority)">
        <NSelect
          :value="form.priority"
          :options="PRIORITY_OPTIONS"
          @update:value="(val) => emit('patch', { priority: val })"
        />
      </NFormItem>
      <NFormItem label="执行阶段 (phase)">
        <NSelect
          :value="form.phase"
          :options="PHASE_OPTIONS"
          @update:value="(val) => emit('patch', { phase: val })"
        />
      </NFormItem>
    </div>
    <div class="grid-3">
      <NFormItem label="审核状态 (review_status)">
        <NSelect
          :value="form.review_status"
          :options="REVIEW_STATUS_OPTIONS"
          @update:value="(val) => emit('patch', { review_status: val })"
        />
      </NFormItem>
      <NFormItem label="AI 生成标记">
        <NSwitch
          :value="form.is_ai_generated"
          @update:value="(val) => emit('patch', { is_ai_generated: val })"
        />
      </NFormItem>
    </div>

    <NCollapse style="margin-top: 4px">
      <NCollapseItem :title="secondaryCollapseTitle" name="secondary-elements">
        <NFormItem label="前置条件 (preconditions)">
          <NDynamicTags
            :value="form.preconditions"
            @update:value="(val: string[]) => emit('patch', { preconditions: val })"
          />
        </NFormItem>
        <NFormItem label="测试步骤 (steps)">
          <NDynamicTags
            :value="form.steps"
            @update:value="(val: string[]) => emit('patch', { steps: val })"
          />
        </NFormItem>
        <NFormItem label="预期结果 (expected_result)">
          <NInput
            :value="form.expected_result"
            type="textarea"
            :rows="2"
            placeholder="留空则依据断言规则自动推导"
            @update:value="(val) => emit('patch', { expected_result: val })"
          />
        </NFormItem>
        <NFormItem label="测试数据摘要 JSON (test_data)">
          <CodeEditor
            :model-value="form.testDataJson"
            language="json"
            min-height="110px"
            max-height="220px"
            @update:model-value="(val) => emit('patch', { testDataJson: val })"
          />
        </NFormItem>
      </NCollapseItem>
    </NCollapse>
  </NForm>
</template>
