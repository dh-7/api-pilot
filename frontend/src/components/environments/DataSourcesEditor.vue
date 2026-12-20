<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import {
  NAlert,
  NButton,
  NFormItem,
  NInput,
  NInputNumber,
  NSelect,
  NSpace,
  NTag,
  useMessage,
  type SelectOption,
} from 'naive-ui';
import type { DataSourceConfig } from '@/api/types';

const DATA_SOURCE_KEY_RE = /^[a-zA-Z][a-zA-Z0-9_-]{0,31}$/;
const MAX_DATA_SOURCES = 10;

interface Props {
  modelValue: Record<string, DataSourceConfig>;
}

const props = defineProps<Props>();
const emit = defineEmits<{
  'update:modelValue': [value: Record<string, DataSourceConfig>];
}>();

const message = useMessage();
const newName = ref('');
const selectedKey = ref<string | null>(null);

const sourceKeys = computed(() => Object.keys(props.modelValue || {}).sort());

watch(
  sourceKeys,
  (keys) => {
    if (selectedKey.value && !keys.includes(selectedKey.value)) {
      selectedKey.value = keys[0] ?? null;
    } else if (!selectedKey.value && keys.length > 0) {
      selectedKey.value = keys[0];
    }
  },
  { immediate: true },
);

const activeConfig = computed<DataSourceConfig | null>(() =>
  selectedKey.value ? props.modelValue[selectedKey.value] ?? null : null,
);

const typeOptions: SelectOption[] = [
  { label: 'PostgreSQL (只读)', value: 'postgresql' },
  { label: 'SQLite (只读文件)', value: 'sqlite' },
  { label: 'Redis (只读命令)', value: 'redis' },
];

const dsnPlaceholder = computed(() => {
  switch (activeConfig.value?.type) {
    case 'sqlite':
      return 'sqlite:///path/to/app_readonly.db（禁止使用 :memory:）';
    case 'redis':
      return ['redis://:', '{{redis_pwd}}', '@redis.internal:6379/0'].join('');
    default:
      return ['postgresql://readonly:', '{{db_pwd}}', '@db.internal:5432/app?sslmode=require'].join('');
  }
});

function cloneMap(): Record<string, DataSourceConfig> {
  return JSON.parse(JSON.stringify(props.modelValue || {})) as Record<string, DataSourceConfig>;
}

function addSource(): void {
  const key = newName.value.trim();
  if (!key) {
    message.warning('请输入数据源名称（如 biz_pg / cache_redis）');
    return;
  }
  if (!DATA_SOURCE_KEY_RE.test(key)) {
    message.error('数据源名须匹配 ^[a-zA-Z][a-zA-Z0-9_-]{0,31}$');
    return;
  }
  if (key in props.modelValue) {
    selectedKey.value = key;
    newName.value = '';
    return;
  }
  if (Object.keys(props.modelValue).length >= MAX_DATA_SOURCES) {
    message.warning(`单个环境最多配置 ${MAX_DATA_SOURCES} 个只读数据源`);
    return;
  }
  const next = cloneMap();
  next[key] = {
    type: 'postgresql',
    dsn: '',
    timeout_seconds: 3,
  };
  emit('update:modelValue', next);
  selectedKey.value = key;
  newName.value = '';
}

function removeSource(key: string): void {
  const next = cloneMap();
  delete next[key];
  emit('update:modelValue', next);
  if (selectedKey.value === key) {
    const rest = Object.keys(next).sort();
    selectedKey.value = rest[0] ?? null;
  }
}

function patchActive(patch: Partial<DataSourceConfig>): void {
  const key = selectedKey.value;
  if (!key || !props.modelValue[key]) return;
  const next = cloneMap();
  next[key] = {
    ...next[key],
    ...patch,
  };
  emit('update:modelValue', next);
}
</script>

<template>
  <NSpace vertical style="width: 100%" :size="8">
    <NSpace :size="6" align="center" wrap>
      <NInput
        v-model:value="newName"
        size="small"
        placeholder="新增数据源名，如 biz_pg / cache_redis"
        class="mono-text"
        style="width: 240px"
        @keyup.enter="addSource"
      />
      <NButton size="small" secondary @click="addSource">添加数据源</NButton>
      <NTag
        v-for="sk in sourceKeys"
        :key="sk"
        size="small"
        class="mono-text"
        :type="selectedKey === sk ? 'primary' : 'default'"
        closable
        style="cursor: pointer"
        @click="selectedKey = sk"
        @close.stop="removeSource(sk)"
      >
        {{ sk }} · {{ modelValue[sk].type }}
      </NTag>
    </NSpace>

    <div v-if="selectedKey && activeConfig" class="ds-card">
      <div class="ds-row">
        <NFormItem label="数据源类型" label-placement="top" size="small">
          <NSelect
            :value="activeConfig.type"
            :options="typeOptions"
            @update:value="(v: DataSourceConfig['type']) => patchActive({ type: v })"
          />
        </NFormItem>
        <NFormItem label="超时 (秒, 0.5~10)" label-placement="top" size="small">
          <NInputNumber
            :value="activeConfig.timeout_seconds ?? 3"
            :min="0.5"
            :max="10"
            :step="0.5"
            style="width: 100%"
            @update:value="(v) => patchActive({ timeout_seconds: v ?? 3 })"
          />
        </NFormItem>
      </div>
      <NFormItem label="只读连接串 (DSN)" label-placement="top" size="small" style="margin-bottom: 6px">
        <NInput
          :value="activeConfig.dsn"
          :placeholder="dsnPlaceholder"
          class="mono-text"
          @update:value="(v) => patchActive({ dsn: v })"
        />
      </NFormItem>
      <NAlert type="info" :show-icon="false" size="small">
        安全要求：PostgreSQL/Redis 密码严禁明文填写，必须使用
        <code class="mono-text">&#123;&#123;secret_key&#125;&#125;</code> 引用上方敏感变量；SQLite DSN 须以
        <code class="mono-text">sqlite:///</code> 开头且文件须位于
        <code class="mono-text">DATA_SOURCE_SQLITE_ROOT</code> 允许目录内（禁止
        <code class="mono-text">:memory:</code>）。
      </NAlert>
    </div>
  </NSpace>
</template>

<style scoped>
.ds-card {
  border: 1px solid var(--ap-border-subtle);
  border-radius: 8px;
  padding: 10px 12px;
  background-color: rgba(59, 130, 246, 0.03);
}

.ds-row {
  display: grid;
  grid-template-columns: 1fr 180px;
  gap: 10px;
}

@media (max-width: 640px) {
  .ds-row {
    grid-template-columns: 1fr;
  }
}
</style>
