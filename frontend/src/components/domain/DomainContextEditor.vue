<script setup lang="ts">
import { computed } from 'vue';
import {
  NAlert,
  NButton,
  NCard,
  NDynamicTags,
  NEmpty,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NProgress,
  NSpace,
  NTag,
} from 'naive-ui';
import { Plus, Trash2 } from 'lucide-vue-next';
import type {
  DomainContextBudgetPreview,
  DomainContextSpec,
  DomainErrorCode,
  DomainStateMachine,
} from '@/api/types';
import {
  cloneDomainContext,
  DOMAIN_CONTEXT_CODE_SUMMARY_MAX_CHARS,
  DOMAIN_CONTEXT_MAX_TOTAL_CHARS,
  estimateDomainContextChars,
} from '@/utils/domainContext';

interface Props {
  modelValue: DomainContextSpec;
  budgetPreview?: DomainContextBudgetPreview | null;
  readonly?: boolean;
  scopeLabel?: string;
}

const props = withDefaults(defineProps<Props>(), {
  budgetPreview: null,
  readonly: false,
  scopeLabel: '当前作用域',
});

const emit = defineEmits<{
  'update:modelValue': [value: DomainContextSpec];
}>();

const totalChars = computed(() => estimateDomainContextChars(props.modelValue));
const usagePercent = computed(() =>
  Math.min(100, Math.round((totalChars.value / DOMAIN_CONTEXT_MAX_TOTAL_CHARS) * 100)),
);
const budgetStatus = computed<'success' | 'warning' | 'error'>(() => {
  if (totalChars.value > DOMAIN_CONTEXT_MAX_TOTAL_CHARS) return 'error';
  if (usagePercent.value >= 80) return 'warning';
  return 'success';
});

function emitPatched(mutator: (draft: DomainContextSpec) => void): void {
  const next = cloneDomainContext(props.modelValue);
  mutator(next);
  emit('update:modelValue', next);
}

function addBusinessRule(): void {
  emitPatched((draft) => {
    draft.business_rules.push('');
  });
}

function updateBusinessRule(index: number, val: string): void {
  emitPatched((draft) => {
    draft.business_rules[index] = val;
  });
}

function removeBusinessRule(index: number): void {
  emitPatched((draft) => {
    draft.business_rules.splice(index, 1);
  });
}

function addRoleRule(): void {
  emitPatched((draft) => {
    draft.role_matrix.push('');
  });
}

function updateRoleRule(index: number, val: string): void {
  emitPatched((draft) => {
    draft.role_matrix[index] = val;
  });
}

function removeRoleRule(index: number): void {
  emitPatched((draft) => {
    draft.role_matrix.splice(index, 1);
  });
}

function addStateMachine(): void {
  emitPatched((draft) => {
    draft.state_machines.push({
      entity: '',
      states: [],
      transitions: [],
      forbidden_transitions: [],
      notes: null,
    });
  });
}

function updateStateMachine(index: number, patch: Partial<DomainStateMachine>): void {
  emitPatched((draft) => {
    const target = draft.state_machines[index];
    if (!target) return;
    draft.state_machines[index] = { ...target, ...patch };
  });
}

function removeStateMachine(index: number): void {
  emitPatched((draft) => {
    draft.state_machines.splice(index, 1);
  });
}

function addErrorCode(): void {
  emitPatched((draft) => {
    draft.error_codes.push({
      code: '',
      http_status: 409,
      meaning: '',
      when: null,
    });
  });
}

function updateErrorCode(index: number, patch: Partial<DomainErrorCode>): void {
  emitPatched((draft) => {
    const target = draft.error_codes[index];
    if (!target) return;
    draft.error_codes[index] = { ...target, ...patch };
  });
}

function removeErrorCode(index: number): void {
  emitPatched((draft) => {
    draft.error_codes.splice(index, 1);
  });
}

function updateCodeSummary(val: string): void {
  emitPatched((draft) => {
    draft.code_summary = val || null;
  });
}
</script>

<template>
  <NSpace vertical :size="14">
    <NCard size="small" embedded>
      <NSpace vertical :size="8">
        <NSpace align="center" justify="space-between" wrap>
          <span style="font-size: 12.5px; font-weight: 600">
            {{ scopeLabel }}字符预算占用
          </span>
          <NTag :type="budgetStatus" size="small" :bordered="false" class="mono-text">
            {{ totalChars }} / {{ DOMAIN_CONTEXT_MAX_TOTAL_CHARS }} 字符 ({{ usagePercent }}%)
          </NTag>
        </NSpace>
        <NProgress
          type="line"
          :percentage="usagePercent"
          :status="budgetStatus"
          :height="6"
          :show-indicator="false"
        />
        <NSpace v-if="budgetPreview" :size="8" wrap>
          <NTag
            size="tiny"
            :type="budgetPreview.generate_truncated ? 'warning' : 'info'"
            :bordered="false"
            class="mono-text"
          >
            AI 生成注入: {{ budgetPreview.generate_chars }}/{{ budgetPreview.generate_budget }}
            {{ budgetPreview.generate_truncated ? '（已按优先级裁剪）' : '' }}
          </NTag>
          <NTag
            size="tiny"
            :type="budgetPreview.diagnose_truncated ? 'warning' : 'info'"
            :bordered="false"
            class="mono-text"
          >
            根因诊断注入: {{ budgetPreview.diagnose_chars }}/{{ budgetPreview.diagnose_budget }}
            {{ budgetPreview.diagnose_truncated ? '（已裁剪）' : '' }}
          </NTag>
          <NTag
            size="tiny"
            :type="budgetPreview.repair_truncated ? 'warning' : 'info'"
            :bordered="false"
            class="mono-text"
          >
            自愈提案注入: {{ budgetPreview.repair_chars }}/{{ budgetPreview.repair_budget }}
            {{ budgetPreview.repair_truncated ? '（已裁剪）' : '' }}
          </NTag>
        </NSpace>
      </NSpace>
    </NCard>

    <NAlert type="info" :bordered="false" style="font-size: 12px">
      配置将自动注入 <strong>AI 用例生成（单接口/串联流）</strong>、<strong>AI 根因诊断</strong> 与
      <strong>受控自愈</strong> 三个环节，并与请求级临时规则按「请求 &gt; 端点 &gt; 项目」自动合并。禁止写入明文密钥（服务端自动脱敏）。
    </NAlert>

    <NCard size="small" title="1. 业务规则与约束 (business_rules)">
      <template #header-extra>
        <NButton
          v-if="!readonly"
          size="tiny"
          type="primary"
          secondary
          :disabled="modelValue.business_rules.length >= 40"
          @click="addBusinessRule"
        >
          <template #icon><Plus :size="12" /></template>
          添加规则
        </NButton>
      </template>
      <NEmpty
        v-if="modelValue.business_rules.length === 0"
        size="small"
        description="暂未配置业务规则（如：已关闭工单不可重新指派、订单金额必须大于 0）"
      />
      <NSpace v-else vertical :size="8">
        <div
          v-for="(rule, idx) in modelValue.business_rules"
          :key="`br-${idx}`"
          class="rule-row"
        >
          <NInput
            :value="rule"
            size="small"
            :disabled="readonly"
            placeholder="例如：closed 为终态，任何回退操作必须返回 409 Conflict"
            @update:value="(v) => updateBusinessRule(idx, v)"
          />
          <NButton
            v-if="!readonly"
            size="tiny"
            type="error"
            quaternary
            aria-label="删除规则"
            @click="removeBusinessRule(idx)"
          >
            <template #icon><Trash2 :size="13" /></template>
          </NButton>
        </div>
      </NSpace>
    </NCard>

    <NCard size="small" title="2. 业务状态机与禁止流转 (state_machines)">
      <template #header-extra>
        <NButton
          v-if="!readonly"
          size="tiny"
          type="primary"
          secondary
          :disabled="modelValue.state_machines.length >= 10"
          @click="addStateMachine"
        >
          <template #icon><Plus :size="12" /></template>
          添加状态机
        </NButton>
      </template>
      <NEmpty
        v-if="modelValue.state_machines.length === 0"
        size="small"
        description="配置合法流转与禁止流转（如 closed -> in_progress），AI 诊断将自动启用终态越权护栏防止误判。"
      />
      <NSpace v-else vertical :size="12">
        <NCard
          v-for="(sm, idx) in modelValue.state_machines"
          :key="`sm-${idx}`"
          size="small"
          embedded
          :title="sm.entity ? `实体：${sm.entity}` : `状态机 #${idx + 1}`"
        >
          <template #header-extra>
            <NButton
              v-if="!readonly"
              size="tiny"
              type="error"
              quaternary
              @click="removeStateMachine(idx)"
            >
              <template #icon><Trash2 :size="13" /></template>
              删除
            </NButton>
          </template>
          <NForm label-placement="top" size="small">
            <div class="ctx-grid-2">
              <NFormItem label="实体名称 (entity)" required>
                <NInput
                  :value="sm.entity"
                  :disabled="readonly"
                  placeholder="例如：Ticket / Order"
                  @update:value="(v) => updateStateMachine(idx, { entity: v })"
                />
              </NFormItem>
              <NFormItem label="全部状态值 (states)">
                <NDynamicTags
                  :value="sm.states"
                  :disabled="readonly"
                  @update:value="(v: string[]) => updateStateMachine(idx, { states: v })"
                />
              </NFormItem>
            </div>
            <NFormItem label="合法流转规则 (transitions，按回车新增，如 open -> in_progress)">
              <NDynamicTags
                :value="sm.transitions"
                :disabled="readonly"
                @update:value="(v: string[]) => updateStateMachine(idx, { transitions: v })"
              />
            </NFormItem>
            <NFormItem label="禁止流转规则 (forbidden_transitions，如 closed -> in_progress (409))">
              <NDynamicTags
                :value="sm.forbidden_transitions"
                :disabled="readonly"
                type="error"
                @update:value="(v: string[]) => updateStateMachine(idx, { forbidden_transitions: v })"
              />
            </NFormItem>
            <NFormItem label="补充说明 (notes，可选)">
              <NInput
                :value="sm.notes ?? ''"
                :disabled="readonly"
                placeholder="例如：closed 为不可逆终态，任何 2xx 均属于严重状态机缺陷"
                @update:value="(v) => updateStateMachine(idx, { notes: v || null })"
              />
            </NFormItem>
          </NForm>
        </NCard>
      </NSpace>
    </NCard>

    <NCard size="small" title="3. 全局/接口错误码规范 (error_codes)">
      <template #header-extra>
        <NButton
          v-if="!readonly"
          size="tiny"
          type="primary"
          secondary
          :disabled="modelValue.error_codes.length >= 40"
          @click="addErrorCode"
        >
          <template #icon><Plus :size="12" /></template>
          添加错误码
        </NButton>
      </template>
      <NEmpty
        v-if="modelValue.error_codes.length === 0"
        size="small"
        description="暂未配置错误码规范（如：INVALID_TRANSITION / 409 / 非法状态流转）"
      />
      <NSpace v-else vertical :size="10">
        <div v-for="(ec, idx) in modelValue.error_codes" :key="`ec-${idx}`" class="error-code-row">
          <NInput
            :value="ec.code"
            size="small"
            :disabled="readonly"
            placeholder="错误码 (如 ERR_CLOSED)"
            @update:value="(v) => updateErrorCode(idx, { code: v })"
          />
          <NInputNumber
            :value="ec.http_status ?? null"
            size="small"
            :disabled="readonly"
            :min="100"
            :max="599"
            clearable
            placeholder="HTTP 状态"
            @update:value="(v) => updateErrorCode(idx, { http_status: v })"
          />
          <NInput
            :value="ec.meaning"
            size="small"
            :disabled="readonly"
            placeholder="含义说明"
            @update:value="(v) => updateErrorCode(idx, { meaning: v })"
          />
          <NInput
            :value="ec.when ?? ''"
            size="small"
            :disabled="readonly"
            placeholder="触发条件（可选）"
            @update:value="(v) => updateErrorCode(idx, { when: v || null })"
          />
          <NButton
            v-if="!readonly"
            size="tiny"
            type="error"
            quaternary
            aria-label="删除错误码"
            @click="removeErrorCode(idx)"
          >
            <template #icon><Trash2 :size="13" /></template>
          </NButton>
        </div>
      </NSpace>
    </NCard>

    <NCard size="small" title="4. 角色权限矩阵 (role_matrix)">
      <template #header-extra>
        <NButton
          v-if="!readonly"
          size="tiny"
          type="primary"
          secondary
          :disabled="modelValue.role_matrix.length >= 30"
          @click="addRoleRule"
        >
          <template #icon><Plus :size="12" /></template>
          添加角色规则
        </NButton>
      </template>
      <NEmpty
        v-if="modelValue.role_matrix.length === 0"
        size="small"
        description="暂未配置角色权限约束（如：admin: 可强制关闭任意工单；member: 仅可查看本人工单）"
      />
      <NSpace v-else vertical :size="8">
        <div v-for="(role, idx) in modelValue.role_matrix" :key="`rm-${idx}`" class="rule-row">
          <NInput
            :value="role"
            size="small"
            :disabled="readonly"
            placeholder="例如：agent: 允许分配与解决工单，禁止越权删除其他租户工单"
            @update:value="(v) => updateRoleRule(idx, v)"
          />
          <NButton
            v-if="!readonly"
            size="tiny"
            type="error"
            quaternary
            aria-label="删除角色规则"
            @click="removeRoleRule(idx)"
          >
            <template #icon><Trash2 :size="13" /></template>
          </NButton>
        </div>
      </NSpace>
    </NCard>

    <NCard size="small" title="5. 只读代码 / 接口实现说明摘要 (code_summary，可选)">
      <template #header-extra>
        <span class="mono-text" style="font-size: 11.5px; opacity: 0.72">
          {{ (modelValue.code_summary ?? '').length }} / {{ DOMAIN_CONTEXT_CODE_SUMMARY_MAX_CHARS }}
        </span>
      </template>
      <NInput
        :value="modelValue.code_summary ?? ''"
        type="textarea"
        :rows="4"
        :disabled="readonly"
        :maxlength="DOMAIN_CONTEXT_CODE_SUMMARY_MAX_CHARS"
        placeholder="可粘贴精简后的业务校验伪代码、权限中间件规则或 OpenAPI 未体现的隐含约束（仅作为只读上下文喂给大模型，绝不执行）。"
        @update:value="updateCodeSummary"
      />
    </NCard>
  </NSpace>
</template>

<style scoped>
.ctx-grid-2 {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}

.rule-row {
  display: flex;
  align-items: center;
  gap: 6px;
}

.error-code-row {
  display: grid;
  grid-template-columns: 150px 104px 1fr 1fr auto;
  gap: 6px;
  align-items: center;
}

@media (max-width: 720px) {
  .ctx-grid-2,
  .error-code-row {
    grid-template-columns: 1fr;
  }
}
</style>
