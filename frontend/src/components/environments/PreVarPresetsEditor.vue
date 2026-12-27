<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import {
  NAlert,
  NButton,
  NCard,
  NFormItem,
  NInput,
  NSpace,
  NSwitch,
  NTag,
  useMessage,
  type SelectOption,
} from 'naive-ui';
import type { PreVarPresetConfig, PreVarStep } from '@/api/types';
import PreVarsEditor from '@/components/common/PreVarsEditor.vue';
import type { AvailableVariableItem } from '@/utils/templateCatalog';

const PRESET_KEY_RE = /^[a-zA-Z][a-zA-Z0-9_-]{0,31}$/;

interface Props {
  modelValue: Record<string, PreVarPresetConfig>;
  availableVariables?: AvailableVariableItem[];
  helperOptions?: SelectOption[];
}

const props = withDefaults(defineProps<Props>(), {
  availableVariables: () => [],
  helperOptions: () => [],
});

const emit = defineEmits<{
  'update:modelValue': [value: Record<string, PreVarPresetConfig>];
}>();

const message = useMessage();
const newPresetName = ref('');
const selectedKey = ref<string | null>(null);

const presetKeys = computed(() => Object.keys(props.modelValue || {}).sort());

watch(
  presetKeys,
  (keys) => {
    if (keys.length === 0) {
      selectedKey.value = null;
    } else if (!selectedKey.value || !keys.includes(selectedKey.value)) {
      selectedKey.value = keys[0];
    }
  },
  { immediate: true },
);

const activePreset = computed<PreVarPresetConfig | null>(() =>
  selectedKey.value ? props.modelValue?.[selectedKey.value] ?? null : null,
);

function cloneAll(): Record<string, PreVarPresetConfig> {
  return JSON.parse(JSON.stringify(props.modelValue || {})) as Record<string, PreVarPresetConfig>;
}

function addPreset(): void {
  const key = newPresetName.value.trim();
  if (!key) {
    message.warning('请输入预设名称（如 gateway_hmac / sm3_sign）');
    return;
  }
  if (!PRESET_KEY_RE.test(key)) {
    message.error('预设名称须匹配 ^[a-zA-Z][a-zA-Z0-9_-]{0,31}$');
    return;
  }
  const next = cloneAll();
  if (key in next) {
    selectedKey.value = key;
    newPresetName.value = '';
    return;
  }
  if (Object.keys(next).length >= 20) {
    message.warning('单个环境最多支持 20 个预处理预设');
    return;
  }
  next[key] = {
    description: '',
    auto_apply: false,
    steps: [
      { kind: 'expr', name: 'req_ts', expr: '{{$timestamp()}}', sensitive: false },
    ],
  };
  emit('update:modelValue', next);
  selectedKey.value = key;
  newPresetName.value = '';
}

function removePreset(key: string): void {
  const next = cloneAll();
  delete next[key];
  emit('update:modelValue', next);
}

function patchActive(patch: Partial<PreVarPresetConfig>): void {
  if (!selectedKey.value || !activePreset.value) return;
  const next = cloneAll();
  next[selectedKey.value] = { ...activePreset.value, ...patch };
  emit('update:modelValue', next);
}

function updateActiveSteps(steps: PreVarStep[]): void {
  patchActive({ steps });
}
</script>

<template>
  <NSpace vertical :size="10" style="width: 100%">
    <NAlert type="info" :show-icon="false" size="small">
      声明式签名/预处理预设可在任意用例中按名复用（禁止嵌套 preset）；勾选「自动注入」将按名称序在每条用例前自动执行。
    </NAlert>

    <NSpace :size="6" align="center" wrap>
      <NInput
        v-model:value="newPresetName"
        size="small"
        class="mono-text"
        placeholder="新增预设名，如 gateway_hmac"
        style="width: 220px"
        @keyup.enter="addPreset"
      />
      <NButton size="small" secondary @click="addPreset">添加预设</NButton>
      <NTag
        v-for="pk in presetKeys"
        :key="pk"
        size="small"
        class="mono-text"
        :type="selectedKey === pk ? 'primary' : 'default'"
        closable
        style="cursor: pointer"
        @click="selectedKey = pk"
        @close.stop="removePreset(pk)"
      >
        {{ pk }}{{ modelValue[pk]?.auto_apply ? ' · 自动' : '' }}
      </NTag>
    </NSpace>

    <NCard v-if="selectedKey && activePreset" size="small" :title="`预设编排 · ${selectedKey}`">
      <NSpace vertical :size="10" style="width: 100%">
        <div class="preset-meta-grid">
          <NFormItem label="说明（可选）" :show-feedback="false">
            <NInput
              size="small"
              :value="activePreset.description ?? ''"
              placeholder="例如：开放平台 V2 HMAC-SHA256 网关签名"
              @update:value="(v) => patchActive({ description: v })"
            />
          </NFormItem>
          <NFormItem label="对本环境全部用例自动前置执行 (auto_apply)" :show-feedback="false">
            <NSwitch
              :value="Boolean(activePreset.auto_apply)"
              @update:value="(v) => patchActive({ auto_apply: v })"
            />
          </NFormItem>
        </div>

        <PreVarsEditor
          :model-value="activePreset.steps"
          :available-variables="availableVariables"
          :helper-options="helperOptions"
          :allow-preset="false"
          :max-steps="20"
          @update:model-value="updateActiveSteps"
        />
      </NSpace>
    </NCard>
  </NSpace>
</template>

<style scoped>
.preset-meta-grid {
  display: grid;
  grid-template-columns: 1fr auto;
  gap: 12px;
  align-items: end;
}

@media (max-width: 640px) {
  .preset-meta-grid {
    grid-template-columns: 1fr;
  }
}
</style>
