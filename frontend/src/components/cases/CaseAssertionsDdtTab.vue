<script setup lang="ts">
import { onBeforeUnmount, watch } from 'vue';
import {
  NButton,
  NCollapse,
  NCollapseItem,
  NForm,
  NFormItem,
  NInput,
  NSelect,
  NSpace,
  type SelectOption,
} from 'naive-ui';
import { Plus, Trash2 } from 'lucide-vue-next';
import type { DataCheckRule } from '@/api/types';
import CaseDataChecksEditor from '@/components/cases/CaseDataChecksEditor.vue';
import DdtGridEditor from '@/components/common/DdtGridEditor.vue';
import TemplateInsertPopover from '@/components/common/TemplateInsertPopover.vue';
import { ASSERTION_TYPE_GROUPS, type AssertionDraft } from '@/utils/caseFormCodec';
import { WS_ASSERTION_EXAMPLES } from '@/utils/caseFormHelpers';
import {
  insertIntoNaiveInput,
  type AvailableVariableItem,
  type NaiveInputLike,
} from '@/utils/templateCatalog';

interface Props {
  assertions: readonly AssertionDraft[];
  dataChecks: DataCheckRule[];
  dataSourceOptions: SelectOption[];
  dataFile: string | null;
  parameters: Array<Record<string, unknown>>;
  dataFileOptions: SelectOption[];
  availableVariables: AvailableVariableItem[];
}

const props = defineProps<Props>();

const emit = defineEmits<{
  'add-assertion': [];
  'update-assertion': [idx: number, patch: Partial<AssertionDraft>];
  'remove-assertion': [idx: number];
  'update:dataChecks': [value: DataCheckRule[]];
  'update:dataFile': [value: string | null];
  'update:parameters': [value: Array<Record<string, unknown>>];
  'update:ddtYamlDirty': [dirty: boolean];
}>();

const assertionExpectedRefs = new Map<number, NaiveInputLike>();

function getWsAssertionExample(type: string) {
  return (WS_ASSERTION_EXAMPLES as Record<string, { target: string; expectedRaw: string; hint: string }>)[
    type
  ];
}

function targetPlaceholder(type: string): string {
  const example = getWsAssertionExample(type);
  if (!example) return 'target (如 $.code)';
  return example.target ? `target (如 ${example.target})` : 'target (WebSocket 指标无需路径)';
}

function expectedPlaceholder(type: string): string {
  const example = getWsAssertionExample(type);
  if (!example) return 'expected (如 200)';
  return `expected (${example.hint}，如 ${example.expectedRaw})`;
}

function setAssertionExpectedRef(uid: number, el: unknown): void {
  if (el && typeof el === 'object') {
    assertionExpectedRefs.set(uid, el as NaiveInputLike);
  } else {
    assertionExpectedRefs.delete(uid);
  }
}

watch(
  () => props.assertions.map((a) => a.uid),
  (uids) => {
    const alive = new Set(uids);
    for (const key of Array.from(assertionExpectedRefs.keys())) {
      if (!alive.has(key)) {
        assertionExpectedRefs.delete(key);
      }
    }
  },
);

onBeforeUnmount(() => {
  assertionExpectedRefs.clear();
});
</script>

<template>
  <NForm label-placement="top" size="small">
    <NFormItem label="响应断言规则 (assertions)">
      <NSpace vertical style="width: 100%" :size="8">
        <div v-for="(rule, idx) in assertions" :key="rule.uid" class="assertion-row">
          <NSelect
            :value="rule.type"
            :options="ASSERTION_TYPE_GROUPS"
            filterable
            @update:value="(val) => emit('update-assertion', idx, { type: val })"
          />
          <NInput
            :value="rule.target"
            :placeholder="targetPlaceholder(rule.type)"
            class="mono-text"
            @update:value="(val) => emit('update-assertion', idx, { target: val })"
          />
          <NSpace :size="4" :wrap="false">
            <NInput
              :ref="(el) => setAssertionExpectedRef(rule.uid, el)"
              :value="rule.expectedRaw"
              :placeholder="expectedPlaceholder(rule.type)"
              class="mono-text"
              style="flex: 1; min-width: 0"
              @update:value="(val) => emit('update-assertion', idx, { expectedRaw: val })"
            />
            <TemplateInsertPopover
              :variables="availableVariables"
              button-label="+"
              @insert="
                (s) =>
                  insertIntoNaiveInput(
                    assertionExpectedRefs.get(rule.uid),
                    rule.expectedRaw,
                    s,
                    (val) => {
                      emit('update-assertion', idx, { expectedRaw: val });
                    },
                  )
              "
            />
          </NSpace>
          <NButton
            size="small"
            type="error"
            quaternary
            @click="emit('remove-assertion', idx)"
          >
            <template #icon><Trash2 :size="14" /></template>
          </NButton>
        </div>
        <NButton size="small" dashed @click="emit('add-assertion')">
          <template #icon><Plus :size="14" /></template>
          添加断言规则
        </NButton>
      </NSpace>
    </NFormItem>

    <NCollapse style="margin-bottom: 12px">
      <NCollapseItem
        :title="`只读数据校验 (data_checks，当前 ${dataChecks.length} 条)`"
        name="data-checks"
      >
        <CaseDataChecksEditor
          :model-value="dataChecks"
          :data-source-options="dataSourceOptions"
          :available-variables="availableVariables"
          @update:model-value="(val) => emit('update:dataChecks', val)"
        />
      </NCollapseItem>
    </NCollapse>

    <NFormItem label="关联项目 DDT 数据文件 (data_file)">
      <NSelect
        :value="dataFile"
        :options="dataFileOptions"
        clearable
        placeholder="可选 data/*.yaml 文件"
        @update:value="(val) => emit('update:dataFile', val)"
      />
    </NFormItem>

    <NFormItem label="内联 DDT 参数表 (parameters)">
      <DdtGridEditor
        :model-value="parameters"
        allow-empty
        @update:model-value="(val) => emit('update:parameters', val)"
        @update:dirty="emit('update:ddtYamlDirty', $event)"
      />
    </NFormItem>
  </NForm>
</template>

<style scoped>
.assertion-row {
  display: grid;
  grid-template-columns: 220px 1fr 1fr auto;
  gap: 8px;
  align-items: center;
}

@media (max-width: 768px) {
  .assertion-row {
    grid-template-columns: 1fr;
  }
}
</style>
