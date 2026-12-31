<script lang="ts">
export interface BatchUpdateDraftState {
  applyModule: boolean;
  module: string;
  applyPriority: boolean;
  priority: string;
  applyAuthProfile: boolean;
  authProfile: string | null;
  addHeaders: Record<string, unknown>;
  removeHeaderKeysRaw: string;
}

/**
 * 判断批量更新草稿是否至少包含一项有效变更，
 * 防止未勾选或仅填写空白值时提交空更新导致版本号与快照无意义递增。
 */
export function hasEffectiveBatchUpdateChanges(state: BatchUpdateDraftState): boolean {
  if (state.applyModule && state.module.trim().length > 0) return true;
  if (state.applyPriority) return true;
  if (state.applyAuthProfile) return true;
  if (Object.keys(state.addHeaders || {}).some((key) => key.trim().length > 0)) {
    return true;
  }
  return state.removeHeaderKeysRaw
    .split(',')
    .map((item) => item.trim())
    .some(Boolean);
}
</script>

<script setup lang="ts">
import { computed, reactive, watch } from 'vue';
import {
  NAlert,
  NButton,
  NCheckbox,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NSelect,
  NSpace,
  useMessage,
  type SelectOption,
} from 'naive-ui';
import type { CasePriority, TestCaseBatchUpdateRequest } from '@/api/types';
import KeyValueEditor from '@/components/common/KeyValueEditor.vue';

interface Props {
  show: boolean;
  caseIds: number[];
  authProfileOptions: SelectOption[];
  saving?: boolean;
}

const props = withDefaults(defineProps<Props>(), {
  saving: false,
});

const emit = defineEmits<{
  'update:show': [value: boolean];
  submit: [payload: TestCaseBatchUpdateRequest];
}>();

const message = useMessage();

const priorityOptions: SelectOption[] = ['P0', 'P1', 'P2', 'P3'].map((p) => ({
  label: p,
  value: p,
}));

const state = reactive({
  applyModule: false,
  module: '',
  applyPriority: false,
  priority: 'P1' as CasePriority,
  applyAuthProfile: false,
  authProfile: null as string | null,
  addHeaders: {} as Record<string, unknown>,
  removeHeaderKeysRaw: '',
});

const hasEffectiveChanges = computed(() => hasEffectiveBatchUpdateChanges(state));

watch(
  () => props.show,
  (visible) => {
    if (!visible) return;
    state.applyModule = false;
    state.module = '';
    state.applyPriority = false;
    state.priority = 'P1';
    state.applyAuthProfile = false;
    state.authProfile = null;
    state.addHeaders = {};
    state.removeHeaderKeysRaw = '';
  },
);

function handleConfirm(): void {
  if (!hasEffectiveChanges.value) {
    message.warning('请至少勾选一项并填写有效的批量更新字段');
    return;
  }
  const payload: TestCaseBatchUpdateRequest = {
    case_ids: [...props.caseIds],
  };
  if (state.applyModule && state.module.trim()) {
    payload.module = state.module.trim();
  }
  if (state.applyPriority) {
    payload.priority = state.priority;
  }
  if (state.applyAuthProfile) {
    payload.auth_profile = state.authProfile ? state.authProfile.trim() : null;
  }
  const addHdrs = Object.fromEntries(
    Object.entries(state.addHeaders || {})
      .filter(([k]) => k.trim())
      .map(([k, v]) => [k.trim(), String(v ?? '')]),
  );
  if (Object.keys(addHdrs).length > 0) {
    payload.add_headers = addHdrs;
  }
  const removeKeys = state.removeHeaderKeysRaw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (removeKeys.length > 0) {
    payload.remove_header_keys = removeKeys;
  }
  emit('submit', payload);
}
</script>

<template>
  <NModal
    :show="show"
    preset="card"
    :title="`批量编辑用例（已选 ${caseIds.length} 条）`"
    style="width: 560px; max-width: 95vw"
    @update:show="(v) => emit('update:show', v)"
  >
    <NAlert type="info" size="small" style="margin-bottom: 12px">
      仅更新您勾选启用的字段；平台会自动补齐修改前基线与更新后版本快照（source=batch_update）。
    </NAlert>
    <NForm label-placement="top" size="small">
      <NFormItem>
        <template #label>
          <NCheckbox v-model:checked="state.applyModule">修改所属模块 (module)</NCheckbox>
        </template>
        <NInput
          v-model:value="state.module"
          :disabled="!state.applyModule"
          placeholder="例如：订单管理/下单流程"
        />
      </NFormItem>
      <NFormItem>
        <template #label>
          <NCheckbox v-model:checked="state.applyPriority">修改优先级 (priority)</NCheckbox>
        </template>
        <NSelect
          v-model:value="state.priority"
          :disabled="!state.applyPriority"
          :options="priorityOptions"
        />
      </NFormItem>
      <NFormItem>
        <template #label>
          <NCheckbox v-model:checked="state.applyAuthProfile">修改鉴权角色槽位 (auth_profile)</NCheckbox>
        </template>
        <NSelect
          v-model:value="state.authProfile"
          :disabled="!state.applyAuthProfile"
          :options="authProfileOptions"
          clearable
          filterable
          tag
          placeholder="留空表示恢复默认环境 auth_config"
        />
      </NFormItem>
      <NFormItem label="追加/覆盖请求头 (add_headers)">
        <KeyValueEditor v-model="state.addHeaders" raw-string highlight-sensitive />
      </NFormItem>
      <NFormItem label="移除请求头键名（逗号分隔）">
        <NInput
          v-model:value="state.removeHeaderKeysRaw"
          class="mono-text"
          placeholder="如：X-Legacy-Token, X-Debug"
        />
      </NFormItem>
    </NForm>
    <template #footer>
      <NSpace justify="end">
        <NButton @click="emit('update:show', false)">取消</NButton>
        <NButton
          type="primary"
          :loading="saving"
          :disabled="saving || !hasEffectiveChanges"
          @click="handleConfirm"
        >
          应用批量更新
        </NButton>
      </NSpace>
    </template>
  </NModal>
</template>
