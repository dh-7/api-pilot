<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import {
  NAlert,
  NButton,
  NCard,
  NFormItem,
  NInput,
  NInputNumber,
  NSelect,
  NSpace,
  NTag,
  useMessage,
  type SelectOption,
} from 'naive-ui';
import { Zap } from 'lucide-vue-next';
import { extractApiErrorMessage } from '@/api/client';
import { testEnvironmentHelper } from '@/api/environments';
import type { EnvironmentHelperTestResponse, HelperHookConfig } from '@/api/types';
import KeyValueEditor from '@/components/common/KeyValueEditor.vue';
import type { AvailableVariableItem } from '@/utils/templateCatalog';

const HOOK_KEY_RE = /^[a-zA-Z][a-zA-Z0-9_-]{0,31}$/;

const METHOD_OPTIONS: SelectOption[] = [
  { label: 'POST', value: 'POST' },
  { label: 'GET', value: 'GET' },
];

interface Props {
  modelValue: Record<string, HelperHookConfig>;
  projectId: number;
  envId?: number | null;
  verifyTls?: boolean;
  globalVars?: Record<string, unknown>;
  secretVars?: Record<string, string>;
  availableVariables?: AvailableVariableItem[];
}

const props = withDefaults(defineProps<Props>(), {
  envId: null,
  verifyTls: true,
  globalVars: () => ({}),
  secretVars: () => ({}),
  availableVariables: () => [],
});

const emit = defineEmits<{
  'update:modelValue': [value: Record<string, HelperHookConfig>];
}>();

const message = useMessage();
const newHookName = ref('');
const selectedKey = ref<string | null>(null);
const testing = ref(false);
const testResult = ref<EnvironmentHelperTestResponse | null>(null);

const hookKeys = computed(() => Object.keys(props.modelValue || {}).sort());

watch(
  hookKeys,
  (keys) => {
    if (keys.length === 0) {
      selectedKey.value = null;
    } else if (!selectedKey.value || !keys.includes(selectedKey.value)) {
      selectedKey.value = keys[0];
    }
    testResult.value = null;
  },
  { immediate: true },
);

watch(selectedKey, () => {
  testResult.value = null;
});

const activeHook = computed<HelperHookConfig | null>(() =>
  selectedKey.value ? props.modelValue?.[selectedKey.value] ?? null : null,
);

function cloneAll(): Record<string, HelperHookConfig> {
  return JSON.parse(JSON.stringify(props.modelValue || {})) as Record<string, HelperHookConfig>;
}

function addHook(): void {
  const key = newHookName.value.trim();
  if (!key) {
    message.warning('请输入 Helper 名称（如 sign_service / data_factory）');
    return;
  }
  if (!HOOK_KEY_RE.test(key)) {
    message.error('Helper 名称须匹配 ^[a-zA-Z][a-zA-Z0-9_-]{0,31}$');
    return;
  }
  const next = cloneAll();
  if (key in next) {
    selectedKey.value = key;
    newHookName.value = '';
    return;
  }
  if (Object.keys(next).length >= 10) {
    message.warning('单个环境最多支持 10 个受控外部 Helper 端点');
    return;
  }
  next[key] = {
    url: 'http://127.0.0.1:9000/sign',
    method: 'POST',
    headers: {},
    secret_headers: {},
    timeout_seconds: 5,
    max_response_bytes: 262144,
    verify_tls: null,
    description: '',
  };
  emit('update:modelValue', next);
  selectedKey.value = key;
  newHookName.value = '';
}

function removeHook(key: string): void {
  const next = cloneAll();
  delete next[key];
  emit('update:modelValue', next);
}

function patchActive(patch: Partial<HelperHookConfig>): void {
  if (!selectedKey.value || !activeHook.value) return;
  const next = cloneAll();
  next[selectedKey.value] = { ...activeHook.value, ...patch };
  emit('update:modelValue', next);
}

async function handleTestHook(): Promise<void> {
  if (!selectedKey.value || !activeHook.value) return;
  if (!activeHook.value.url?.trim()) {
    message.warning('请先填写 Helper URL');
    return;
  }
  testing.value = true;
  testResult.value = null;
  try {
    const res = await testEnvironmentHelper(props.projectId, {
      env_id: props.envId ?? null,
      helper_name: selectedKey.value,
      helper_config: activeHook.value,
      verify_tls: props.verifyTls,
      global_vars: props.globalVars,
      secret_vars: props.secretVars,
    });
    testResult.value = res;
    if (res.ok) {
      message.success(`Helper [${res.helper_name}] 连通正常 (HTTP ${res.status_code} · ${res.duration_ms}ms)`);
    } else {
      message.warning(res.error_msg || 'Helper 连通性测试失败');
    }
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    testing.value = false;
  }
}
</script>

<template>
  <NSpace vertical :size="10" style="width: 100%">
    <NAlert type="warning" :show-icon="false" size="small">
      受控外部 Helper 100% 强制执行逐跳 SSRF + IP Pinning + ALLOWED_TARGET_HOSTS 白名单校验，超时硬上限 10s、响应体上限 256 KiB，且 AI 自愈锁定禁止修改。
    </NAlert>

    <NSpace :size="6" align="center" wrap>
      <NInput
        v-model:value="newHookName"
        size="small"
        class="mono-text"
        placeholder="新增 Helper 名，如 sign_service"
        style="width: 220px"
        @keyup.enter="addHook"
      />
      <NButton size="small" secondary @click="addHook">添加 Helper</NButton>
      <NTag
        v-for="hk in hookKeys"
        :key="hk"
        size="small"
        class="mono-text"
        :type="selectedKey === hk ? 'primary' : 'default'"
        closable
        style="cursor: pointer"
        @click="selectedKey = hk"
        @close.stop="removeHook(hk)"
      >
        {{ hk }}
      </NTag>
    </NSpace>

    <NCard v-if="selectedKey && activeHook" size="small" :title="`Helper 端点 · ${selectedKey}`">
      <template #header-extra>
        <NButton size="tiny" secondary type="primary" :loading="testing" @click="handleTestHook">
          <template #icon><Zap :size="12" /></template>
          测试连通性
        </NButton>
      </template>

      <NSpace vertical :size="10" style="width: 100%">
        <div class="hook-url-grid">
          <NFormItem label="方法" :show-feedback="false">
            <NSelect
              size="small"
              :value="activeHook.method ?? 'POST'"
              :options="METHOD_OPTIONS"
              @update:value="(v) => patchActive({ method: v as 'GET' | 'POST' })"
            />
          </NFormItem>
          <NFormItem label="目标 URL (HTTP/HTTPS)" required :show-feedback="false">
            <NInput
              size="small"
              class="mono-text"
              :value="activeHook.url"
              placeholder="http://internal-signer:9000/v1/sign"
              @update:value="(v) => patchActive({ url: v })"
            />
          </NFormItem>
        </div>

        <div class="hook-limits-grid">
          <NFormItem label="超时上限 (0.5 ~ 10s)" :show-feedback="false">
            <NInputNumber
              size="small"
              :value="activeHook.timeout_seconds ?? 5"
              :min="0.5"
              :max="10"
              :step="0.5"
              style="width: 100%"
              @update:value="(v) => patchActive({ timeout_seconds: v ?? 5 })"
            />
          </NFormItem>
          <NFormItem label="响应体上限 (bytes，<= 262144)" :show-feedback="false">
            <NInputNumber
              size="small"
              :value="activeHook.max_response_bytes ?? 262144"
              :min="1024"
              :max="262144"
              :step="4096"
              style="width: 100%"
              @update:value="(v) => patchActive({ max_response_bytes: v ?? 262144 })"
            />
          </NFormItem>
          <NFormItem label="说明（可选）" :show-feedback="false">
            <NInput
              size="small"
              :value="activeHook.description ?? ''"
              placeholder="例如：私有国密 HSM 签名服务"
              @update:value="(v) => patchActive({ description: v })"
            />
          </NFormItem>
        </div>

        <NFormItem label="静态 / 占位符请求头 (headers，敏感头请用 {{secret_key}} 或存入下方加密头)" :show-feedback="false">
          <KeyValueEditor
            :model-value="activeHook.headers ?? {}"
            raw-string
            highlight-sensitive
            :available-variables="availableVariables"
            @update:model-value="
              (v) =>
                patchActive({
                  headers: Object.fromEntries(Object.entries(v).map(([k, val]) => [k, String(val ?? '')])),
                })
            "
          />
        </NFormItem>

        <NFormItem label="静态加密密钥请求头 (secret_headers，AES-GCM 落库加密且 YAML 永不落明文)" :show-feedback="false">
          <KeyValueEditor
            :model-value="activeHook.secret_headers ?? {}"
            raw-string
            highlight-sensitive
            sensitive-tooltip="留空或保持掩码原值可保留库内既有密文，输入新值将覆盖加密存储。"
            @update:model-value="
              (v) =>
                patchActive({
                  secret_headers: Object.fromEntries(
                    Object.entries(v).map(([k, val]) => [k, String(val ?? '')]),
                  ),
                })
            "
          />
        </NFormItem>

        <NAlert
          v-if="testResult"
          :type="testResult.ok ? 'success' : 'error'"
          size="small"
          :show-icon="false"
        >
          <template v-if="testResult.ok">
            连通成功 · HTTP {{ testResult.status_code }} · {{ testResult.duration_ms }}ms · 响应 {{ testResult.response_bytes }} B
          </template>
          <template v-else>
            连通失败 · {{ testResult.error_msg }}
          </template>
        </NAlert>
      </NSpace>
    </NCard>
  </NSpace>
</template>

<style scoped>
.hook-url-grid {
  display: grid;
  grid-template-columns: 110px minmax(0, 1fr);
  gap: 8px;
}

.hook-limits-grid {
  display: grid;
  grid-template-columns: 160px 200px minmax(0, 1fr);
  gap: 8px;
}

@media (max-width: 680px) {
  .hook-url-grid,
  .hook-limits-grid {
    grid-template-columns: 1fr;
  }
}
</style>
