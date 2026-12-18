<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import Sortable from 'sortablejs';
import {
  NAlert,
  NButton,
  NCard,
  NEmpty,
  NInput,
  NList,
  NListItem,
  NSelect,
  NSpace,
  NTag,
  NTooltip,
  type SelectOption,
} from 'naive-ui';
import { AlertTriangle, GripVertical, Plus, Trash2 } from 'lucide-vue-next';
import type { EnvironmentRead, TestCaseRead } from '@/api/types';
import { formatModuleLabel, getHttpMethodTagType } from '@/utils/format';
import { analyzeSuiteDependencies } from '@/utils/templateVars';

interface Props {
  modelValue: number[];
  cases: TestCaseRead[];
  environments: EnvironmentRead[];
}

const props = defineProps<Props>();
const emit = defineEmits<{
  'update:modelValue': [value: number[]];
}>();

const keyword = ref('');
const previewEnvId = ref<number | null>(null);
const sortableContainer = ref<HTMLElement | null>(null);
let sortableInstance: Sortable | null = null;

const casesById = computed<Record<number, TestCaseRead>>(() => {
  const map: Record<number, TestCaseRead> = {};
  for (const c of props.cases) {
    map[c.id] = c;
  }
  return map;
});

const envOptions = computed<SelectOption[]>(() =>
  props.environments.map((env) => ({
    label: `${env.name} (${Object.keys(env.global_vars || {}).length} 个全局变量)`,
    value: env.id,
  })),
);

const activeEnvVarKeys = computed<string[]>(() => {
  if (!previewEnvId.value) return [];
  const env = props.environments.find((item) => item.id === previewEnvId.value);
  if (!env) return [];
  const keys = new Set<string>([
    ...Object.keys(env.global_vars || {}),
    ...(env.secret_keys || []),
  ]);
  const svcAliases = Object.keys(env.service_urls || {});
  if (svcAliases.length > 0) {
    keys.add('service_urls');
    for (const alias of svcAliases) {
      keys.add(`service_urls.${alias}`);
    }
  }
  if (env.auth_config) {
    keys.add(env.auth_config.export_var?.trim() || 'access_token');
  }
  return Array.from(keys);
});

const availableCases = computed(() => {
  const kw = keyword.value.trim().toLowerCase();
  const selectedSet = new Set(props.modelValue);
  return props.cases.filter((c) => {
    if (selectedSet.has(c.id)) return false;
    if (!kw) return true;
    return `${c.case_code} ${c.module} ${formatModuleLabel(c.module)} ${c.name} ${c.request.path}`.toLowerCase().includes(kw);
  });
});

const orderedCases = computed<TestCaseRead[]>(() =>
  props.modelValue.map((id) => casesById.value[id]).filter((c): c is TestCaseRead => Boolean(c)),
);

const depInfos = computed(() =>
  analyzeSuiteDependencies(orderedCases.value, activeEnvVarKeys.value),
);

const missingCount = computed(() =>
  depInfos.value.reduce((sum, item) => sum + item.missingVars.length, 0),
);

function addCase(cid: number): void {
  if (!props.modelValue.includes(cid)) {
    emit('update:modelValue', [...props.modelValue, cid]);
  }
}

function removeCase(idx: number): void {
  const nextIds = orderedCases.value.map((c) => c.id);
  nextIds.splice(idx, 1);
  emit('update:modelValue', nextIds);
}

function initSortable(): void {
  sortableInstance?.destroy();
  sortableInstance = null;
  if (!sortableContainer.value) return;

  sortableInstance = Sortable.create(sortableContainer.value, {
    animation: 150,
    handle: '.drag-handle',
    onEnd: (evt) => {
      const { oldIndex, newIndex } = evt;
      if (oldIndex === undefined || newIndex === undefined || oldIndex === newIndex) {
        return;
      }
      const nextIds = orderedCases.value.map((c) => c.id);
      const [moved] = nextIds.splice(oldIndex, 1);
      if (moved === undefined) return;
      nextIds.splice(newIndex, 0, moved);
      emit('update:modelValue', nextIds);
    },
  });
}

watch(
  () => props.environments,
  (envs) => {
    if (!previewEnvId.value && envs.length > 0) {
      previewEnvId.value = envs[0].id;
    }
  },
  { immediate: true },
);

watch(
  () => orderedCases.value.length,
  async () => {
    await nextTick();
    initSortable();
  },
);

onMounted(() => {
  initSortable();
});

onBeforeUnmount(() => {
  sortableInstance?.destroy();
  sortableInstance = null;
});
</script>

<template>
  <NSpace vertical :size="12" style="width: 100%">
    <div class="sorter-toolbar">
      <NSelect
        v-model:value="previewEnvId"
        :options="envOptions"
        clearable
        size="small"
        placeholder="选择环境校验 {{var}} 依赖覆盖"
        style="width: 280px"
      />
      <NTag v-if="missingCount > 0" type="warning" size="small">
        检测到 {{ missingCount }} 处未在前置步骤/环境变量覆盖的占位符
      </NTag>
      <NTag v-else-if="orderedCases.length > 0" type="success" size="small">
        上下文变量链路校验通过
      </NTag>
    </div>

    <div class="sorter-grid">
      <NCard size="small" :title="`可选用例池 (${availableCases.length})`">
        <NInput
          v-model:value="keyword"
          size="small"
          clearable
          placeholder="搜索编号 / 模块 / 名称 / 路径"
          style="margin-bottom: 10px"
        />
        <NList bordered size="small" style="max-height: 330px; overflow-y: auto">
          <NListItem v-for="item in availableCases" :key="item.id">
            <div class="case-row">
              <div class="case-meta">
                <NTag :type="getHttpMethodTagType(item.request.method)" size="tiny">
                  {{ item.request.method }}
                </NTag>
                <span class="mono-text">{{ item.case_code || `#${item.id}` }}</span>
                <span class="case-name">{{ item.name }}</span>
              </div>
              <NButton size="tiny" secondary type="primary" @click="addCase(item.id)">
                <template #icon><Plus :size="12" /></template>
              </NButton>
            </div>
          </NListItem>
        </NList>
      </NCard>

      <NCard size="small" :title="`已编排执行顺序 (${orderedCases.length}) · 拖拽左侧手柄排序`">
        <NEmpty
          v-if="orderedCases.length === 0"
          description="从左侧选择用例加入执行序列"
          style="padding: 40px 0"
        />
        <div v-else ref="sortableContainer" class="sortable-list">
          <div v-for="(item, idx) in orderedCases" :key="item.id" class="sortable-item">
            <div class="case-row">
              <div class="case-meta">
                <span class="drag-handle" title="拖拽调整顺序">
                  <GripVertical :size="14" />
                </span>
                <NTag size="tiny" type="info" class="mono-text">#{{ idx + 1 }}</NTag>
                <NTag v-if="item.phase && item.phase !== 'main'" size="tiny" type="warning">
                  {{ item.phase }}
                </NTag>
                <NTag :type="getHttpMethodTagType(item.request.method)" size="tiny">
                  {{ item.request.method }}
                </NTag>
                <span class="mono-text">{{ item.case_code || `#${item.id}` }}</span>
                <span class="case-name">{{ item.name }}</span>
              </div>

              <NSpace align="center" :size="4">
                <NTag v-if="item.skip_if" size="tiny" type="default">条件跳过</NTag>
                <NTag v-if="item.for_each" size="tiny" type="info">循环 {{ item.for_each.items_var }}</NTag>
                <NTooltip v-if="(depInfos[idx]?.missingVars ?? []).length > 0" trigger="hover">
                  <template #trigger>
                    <NTag size="tiny" type="warning">
                      <template #icon><AlertTriangle :size="11" /></template>
                      缺变量
                    </NTag>
                  </template>
                  前置步骤与所选环境均未提供：{{ depInfos[idx]?.missingVars.join(', ') }}
                </NTooltip>

                <NTag
                  v-for="prod in depInfos[idx]?.producedVars ?? []"
                  :key="prod"
                  size="tiny"
                  type="success"
                >
                  出: {{ prod }}
                </NTag>

                <NButton size="tiny" type="error" quaternary @click="removeCase(idx)">
                  <template #icon><Trash2 :size="12" /></template>
                </NButton>
              </NSpace>
            </div>
          </div>
        </div>
      </NCard>
    </div>

    <NAlert v-if="missingCount > 0" type="warning" size="small">
      黄色「缺变量」表示该步骤引用的 <span class="mono-text">&#123;&#123;var&#125;&#125;</span> 未在前面用例的
      <span class="mono-text">extract</span> 或所选环境的 <span class="mono-text">global_vars</span> 中出现，请确认排列顺序是否正确。
    </NAlert>
  </NSpace>
</template>

<style scoped>
.sorter-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
}

.sorter-grid {
  display: grid;
  grid-template-columns: minmax(0, 0.9fr) minmax(0, 1.2fr);
  gap: 12px;
}

.sorter-grid > * {
  min-width: 0;
}

.sortable-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  max-height: 365px;
  overflow-y: auto;
}

.sortable-item {
  border: 1px solid rgba(128, 128, 128, 0.22);
  border-radius: 6px;
  padding: 8px 10px;
}

.case-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.case-meta {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  overflow: hidden;
}

.case-name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.drag-handle {
  cursor: grab;
  display: inline-flex;
  align-items: center;
  opacity: 0.6;
}

@media (max-width: 768px) {
  .sorter-grid {
    grid-template-columns: 1fr;
  }
}
</style>
