<script setup lang="ts">
import {
  NButton,
  NCollapse,
  NCollapseItem,
  NFormItem,
  NInputNumber,
  NSelect,
  NSpace,
  NSwitch,
  type SelectOption,
} from 'naive-ui';
import { Play } from 'lucide-vue-next';
import KeyValueEditor from '@/components/common/KeyValueEditor.vue';
import type { AvailableVariableItem } from '@/utils/templateCatalog';

interface Props {
  debugEnvId: number | null;
  prereqCaseIds: number[];
  persistCookies: boolean;
  runDataChecks?: boolean;
  hasDataChecks?: boolean;
  rowIndex: number;
  overrideVars: Record<string, unknown>;
  envOptions: SelectOption[];
  prereqOptions: SelectOption[];
  prereqTotal: number;
  prereqLoading: boolean;
  hasDdtData: boolean;
  totalDdtRows: number;
  ddtRowPreviewLabel: string;
  availableVariables: AvailableVariableItem[];
  debugging: boolean;
}

defineProps<Props>();

const emit = defineEmits<{
  'update:debugEnvId': [value: number | null];
  'update:prereqCaseIds': [value: number[]];
  'update:persistCookies': [value: boolean];
  'update:runDataChecks': [value: boolean];
  'update:rowIndex': [value: number];
  'update:overrideVars': [value: Record<string, unknown>];
  'run-debug': [];
  'search-prereq': [query: string];
}>();
</script>

<template>
  <div class="debug-toolbar-card">
    <div class="debug-toolbar-main">
      <NSelect
        :value="debugEnvId"
        :options="envOptions"
        size="small"
        filterable
        placeholder="选择试跑环境"
        style="width: 240px"
        @update:value="(val) => emit('update:debugEnvId', val)"
      />
      <NButton
        size="small"
        type="success"
        :loading="debugging"
        @click="emit('run-debug')"
      >
        <template #icon><Play :size="13" /></template>
        立即试跑
      </NButton>
    </div>

    <NCollapse style="margin-top: 8px">
      <NCollapseItem title="调试上下文（前置依赖 / Cookie 会话 / 临时变量 / DDT 行号）" name="ctx">
        <NSpace vertical :size="8">
          <div class="grid-ctx" :class="{ 'is-compact': !hasDdtData }">
            <NFormItem label="按顺序先执行的前置用例 (0~5 条)" label-placement="top" size="small">
              <NSelect
                :value="prereqCaseIds"
                multiple
                filterable
                :remote="prereqTotal > 500"
                :loading="prereqLoading"
                :max-tag-count="3"
                :options="prereqOptions"
                placeholder="如：先登录获取 token"
                @search="(q) => emit('search-prereq', q)"
                @update:value="(vals: number[]) => emit('update:prereqCaseIds', vals.slice(0, 5))"
              />
            </NFormItem>
            <NFormItem label="保持 Cookie 会话" label-placement="top" size="small">
              <NSwitch
                :value="persistCookies"
                @update:value="(val) => emit('update:persistCookies', val)"
              />
            </NFormItem>
            <NFormItem label="执行只读数据校验" label-placement="top" size="small">
              <NSwitch
                :value="Boolean(runDataChecks)"
                :disabled="!hasDataChecks"
                @update:value="(val) => emit('update:runDataChecks', val)"
              />
            </NFormItem>
            <NFormItem
              v-if="hasDdtData"
              label="DDT 行索引 (0 开始)"
              label-placement="top"
              size="small"
            >
              <NInputNumber
                :value="rowIndex"
                :min="0"
                :max="totalDdtRows > 0 ? totalDdtRows - 1 : undefined"
                style="width: 100%"
                @update:value="(val) => emit('update:rowIndex', val ?? 0)"
              />
            </NFormItem>
          </div>
          <div v-if="hasDdtData && ddtRowPreviewLabel" class="ddt-row-hint mono-text">
            当前试跑数据：{{ ddtRowPreviewLabel }}（共 {{ totalDdtRows || '待载入' }} 行）
          </div>
          <NFormItem label="临时变量覆盖 (override_vars)" label-placement="top" size="small">
            <KeyValueEditor
              :model-value="overrideVars"
              :available-variables="availableVariables"
              highlight-sensitive
              sensitive-tooltip="该覆盖变量名包含敏感关键词，试跑日志与快照中将自动脱敏保护。"
              key-placeholder="变量名，如 order_id"
              value-placeholder="覆盖值"
              @update:model-value="(val) => emit('update:overrideVars', val)"
            />
          </NFormItem>
        </NSpace>
      </NCollapseItem>
    </NCollapse>
  </div>
</template>

<style scoped>
.debug-toolbar-card {
  border: 1px solid var(--ap-border-subtle);
  border-radius: 8px;
  padding: 10px 12px;
  margin-bottom: 12px;
  background-color: rgba(16, 185, 129, 0.04);
}

.debug-toolbar-main {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.grid-ctx {
  display: grid;
  grid-template-columns: 1fr 120px 135px 140px;
  gap: 10px;
}

.grid-ctx.is-compact {
  grid-template-columns: 1fr 120px 135px;
}

.ddt-row-hint {
  font-size: 12px;
  opacity: 0.78;
}

@media (max-width: 768px) {
  .grid-ctx,
  .grid-ctx.is-compact {
    grid-template-columns: 1fr;
  }
}
</style>
