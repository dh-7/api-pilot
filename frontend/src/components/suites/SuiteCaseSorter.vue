<script lang="ts">
import type { PreVarPresetConfig as PreVarPresetConfigSpec } from '@/api/types';
import { collectPreVarsExternalRefs } from '@/utils/templateVars';

export interface EnvVarKeySource {
  global_vars?: Record<string, unknown>;
  secret_keys?: string[];
  service_urls?: Record<string, string>;
  auth_config?: { export_var?: string } | null;
  auth_profiles?: Record<string, { export_var?: string }>;
  pre_var_presets?: Record<string, PreVarPresetConfigSpec>;
}

/** 当前预览环境已失效（切换项目或环境列表刷新）时回退到新列表首项或 null。 */
export function resolvePreviewEnvId(
  currentId: number | null,
  envs: ReadonlyArray<{ id: number }>,
): number | null {
  if (currentId !== null && envs.some((env) => env.id === currentId)) {
    return currentId;
  }
  return envs[0]?.id ?? null;
}

/** 汇总环境可提供的变量键：全局变量、加密密钥、服务路由、自动登录与多角色身份槽位导出变量。 */
export function collectEnvironmentVarKeys(env: EnvVarKeySource): string[] {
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
  for (const profile of Object.values(env.auth_profiles || {})) {
    if (profile) {
      keys.add(profile.export_var?.trim() || 'access_token');
    }
  }
  // 环境 auto_apply 预设会在每条用例前自动执行，其无条件产出同样视为可用变量
  const { produced } = collectPreVarsExternalRefs(undefined, env.pre_var_presets);
  for (const name of produced) {
    keys.add(name);
  }
  return Array.from(keys);
}
</script>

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
  NPagination,
  NSelect,
  NSpace,
  NSpin,
  NTag,
  NTooltip,
  type SelectOption,
} from 'naive-ui';
import { AlertTriangle, GripVertical, Plus, Trash2 } from 'lucide-vue-next';
import { listCasesPaged } from '@/api/cases';
import { extractApiErrorMessage } from '@/api/client';
import type { EnvironmentRead, PreVarPresetConfig, TestCaseRead } from '@/api/types';
import { getHttpMethodTagType } from '@/utils/format';
import { analyzeSuiteDependencies, type SuiteStepDependencyInfo } from '@/utils/templateVars';

interface Props {
  projectId: number;
  modelValue: number[];
  selectedCasesMap: Record<number, TestCaseRead>;
  loadingSelected?: boolean;
  environments: EnvironmentRead[];
}

const props = withDefaults(defineProps<Props>(), {
  loadingSelected: false,
});

const emit = defineEmits<{
  'update:modelValue': [value: number[]];
  'cache-cases': [cases: TestCaseRead[]];
}>();

const POOL_PAGE_SIZE = 20;

const keyword = ref('');
const poolCases = ref<TestCaseRead[]>([]);
const poolTotal = ref(0);
const poolPage = ref(1);
const poolLoading = ref(false);
const poolError = ref('');
let searchDebounceTimer: ReturnType<typeof setTimeout> | null = null;
let poolReqSeq = 0;

const previewEnvId = ref<number | null>(null);
const sortableContainer = ref<HTMLElement | null>(null);
let sortableInstance: Sortable | null = null;

const selectedIdSet = computed<Set<number>>(() => new Set(props.modelValue));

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
  return collectEnvironmentVarKeys(env);
});

const activeEnvPresets = computed<Record<string, PreVarPresetConfig> | null>(() => {
  if (!previewEnvId.value) return null;
  const env = props.environments.find((item) => item.id === previewEnvId.value);
  return env?.pre_var_presets ?? null;
});

// 仅对已命中元数据的步骤计算依赖链，同时映射回原 modelValue 下标，避免未加载/失效占位项导致错位
const depInfosByIndex = computed<Array<SuiteStepDependencyInfo | null>>(() => {
  const resolvedCases: TestCaseRead[] = [];
  const resolvedOriginalIndices: number[] = [];
  props.modelValue.forEach((cid, idx) => {
    const found = props.selectedCasesMap[cid];
    if (found) {
      resolvedCases.push(found);
      resolvedOriginalIndices.push(idx);
    }
  });
  const analyzed = analyzeSuiteDependencies(resolvedCases, activeEnvVarKeys.value, activeEnvPresets.value);
  const result: Array<SuiteStepDependencyInfo | null> = props.modelValue.map(() => null);
  analyzed.forEach((info, resolvedIdx) => {
    const origIdx = resolvedOriginalIndices[resolvedIdx];
    if (origIdx !== undefined) {
      result[origIdx] = info;
    }
  });
  return result;
});

const missingCount = computed(() =>
  depInfosByIndex.value.reduce((sum, item) => sum + (item?.missingVars.length ?? 0), 0),
);

async function fetchPoolCases(): Promise<void> {
  const targetPid = props.projectId;
  if (!Number.isInteger(targetPid) || targetPid <= 0) {
    poolCases.value = [];
    poolTotal.value = 0;
    poolError.value = '';
    poolLoading.value = false;
    return;
  }
  const currentSeq = ++poolReqSeq;
  poolLoading.value = true;
  poolError.value = '';
  try {
    const res = await listCasesPaged(targetPid, {
      keyword: keyword.value.trim() || undefined,
      limit: POOL_PAGE_SIZE,
      offset: (poolPage.value - 1) * POOL_PAGE_SIZE,
    });
    if (currentSeq !== poolReqSeq || targetPid !== props.projectId) {
      return;
    }
    poolCases.value = res.items;
    poolTotal.value = res.total;
  } catch (err) {
    if (currentSeq !== poolReqSeq || targetPid !== props.projectId) {
      return;
    }
    poolCases.value = [];
    poolTotal.value = 0;
    poolError.value = extractApiErrorMessage(err);
  } finally {
    if (currentSeq === poolReqSeq && targetPid === props.projectId) {
      poolLoading.value = false;
    }
  }
}

function handleKeywordInput(): void {
  if (searchDebounceTimer !== null) {
    clearTimeout(searchDebounceTimer);
  }
  searchDebounceTimer = setTimeout(() => {
    poolPage.value = 1;
    void fetchPoolCases();
  }, 300);
}

function handlePoolPageChange(page: number): void {
  poolPage.value = page;
  void fetchPoolCases();
}

function addCase(item: TestCaseRead): void {
  if (!props.modelValue.includes(item.id)) {
    emit('cache-cases', [item]);
    emit('update:modelValue', [...props.modelValue, item.id]);
  }
}

function removeCase(idx: number): void {
  const nextIds = [...props.modelValue];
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
      // 严格以 props.modelValue 为唯一顺序真相源，防止拖拽抹除未回填或孤儿 case_id
      const nextIds = [...props.modelValue];
      const [moved] = nextIds.splice(oldIndex, 1);
      if (moved === undefined) return;
      nextIds.splice(newIndex, 0, moved);
      emit('update:modelValue', nextIds);
    },
  });
}

watch(
  () => props.projectId,
  () => {
    if (searchDebounceTimer !== null) {
      clearTimeout(searchDebounceTimer);
      searchDebounceTimer = null;
    }
    poolReqSeq += 1;
    poolPage.value = 1;
    keyword.value = '';
    poolCases.value = [];
    poolTotal.value = 0;
    poolError.value = '';
    previewEnvId.value = resolvePreviewEnvId(previewEnvId.value, props.environments);
    void fetchPoolCases();
  },
);

watch(
  () => props.environments,
  (envs) => {
    previewEnvId.value = resolvePreviewEnvId(previewEnvId.value, envs ?? []);
  },
  { immediate: true },
);

watch(
  () => props.modelValue.length,
  async () => {
    await nextTick();
    initSortable();
  },
);

onMounted(() => {
  initSortable();
  void fetchPoolCases();
});

onBeforeUnmount(() => {
  if (searchDebounceTimer !== null) {
    clearTimeout(searchDebounceTimer);
    searchDebounceTimer = null;
  }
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
      <NTag v-else-if="props.modelValue.length > 0 && !props.loadingSelected" type="success" size="small">
        上下文变量链路校验通过
      </NTag>
    </div>

    <div class="sorter-grid">
      <NCard size="small" :title="`可选用例池 (共 ${poolTotal} 条)`">
        <NInput
          v-model:value="keyword"
          size="small"
          clearable
          placeholder="搜索编号 / 模块 / 名称"
          style="margin-bottom: 10px"
          @input="handleKeywordInput"
          @clear="handleKeywordInput"
        />
        <NAlert v-if="poolError" type="error" size="small" style="margin-bottom: 8px">
          {{ poolError }}
        </NAlert>
        <NSpin :show="poolLoading">
          <NEmpty
            v-if="!poolLoading && poolCases.length === 0"
            description="暂无匹配用例"
            style="padding: 36px 0"
          />
          <NList v-else bordered size="small" style="max-height: 300px; overflow-y: auto">
            <NListItem v-for="item in poolCases" :key="item.id">
              <div class="case-row">
                <div class="case-meta">
                  <NTag :type="getHttpMethodTagType(item.request.method)" size="tiny">
                    {{ item.request.method }}
                  </NTag>
                  <span class="mono-text">{{ item.case_code || `#${item.id}` }}</span>
                  <span class="case-name">{{ item.name }}</span>
                </div>
                <NButton
                  size="tiny"
                  secondary
                  :type="selectedIdSet.has(item.id) ? 'default' : 'primary'"
                  :disabled="selectedIdSet.has(item.id)"
                  @click="addCase(item)"
                >
                  <template v-if="selectedIdSet.has(item.id)">已加入</template>
                  <Plus v-else :size="12" />
                </NButton>
              </div>
            </NListItem>
          </NList>
        </NSpin>
        <div v-if="poolTotal > POOL_PAGE_SIZE" class="pool-pagination">
          <NPagination
            :page="poolPage"
            :page-size="POOL_PAGE_SIZE"
            :item-count="poolTotal"
            size="small"
            :page-slot="5"
            @update:page="handlePoolPageChange"
          />
        </div>
      </NCard>

      <NCard size="small" :title="`已编排执行顺序 (${props.modelValue.length}) · 拖拽左侧手柄排序`">
        <NEmpty
          v-if="props.modelValue.length === 0"
          description="从左侧选择用例加入执行序列"
          style="padding: 40px 0"
        />
        <div v-else ref="sortableContainer" class="sortable-list">
          <div v-for="(cid, idx) in props.modelValue" :key="cid" class="sortable-item">
            <div class="case-row">
              <div class="case-meta">
                <span class="drag-handle" title="拖拽调整顺序">
                  <GripVertical :size="14" />
                </span>
                <NTag size="tiny" type="info" class="mono-text">#{{ idx + 1 }}</NTag>
                <template v-if="props.selectedCasesMap[cid]">
                  <NTag
                    v-if="props.selectedCasesMap[cid].phase && props.selectedCasesMap[cid].phase !== 'main'"
                    size="tiny"
                    type="warning"
                  >
                    {{ props.selectedCasesMap[cid].phase }}
                  </NTag>
                  <NTag :type="getHttpMethodTagType(props.selectedCasesMap[cid].request.method)" size="tiny">
                    {{ props.selectedCasesMap[cid].request.method }}
                  </NTag>
                  <span class="mono-text">{{ props.selectedCasesMap[cid].case_code || `#${cid}` }}</span>
                  <span class="case-name">{{ props.selectedCasesMap[cid].name }}</span>
                </template>
                <template v-else>
                  <NTag size="tiny" :type="props.loadingSelected ? 'default' : 'warning'">
                    {{ props.loadingSelected ? '加载中' : '未找到' }}
                  </NTag>
                  <span class="mono-text">#{{ cid }}</span>
                  <span class="case-name" style="opacity: 0.65">
                    {{ props.loadingSelected ? '正在读取用例详情...' : '用例已删除或无权访问' }}
                  </span>
                </template>
              </div>

              <NSpace align="center" :size="4">
                <template v-if="props.selectedCasesMap[cid]">
                  <NTag v-if="props.selectedCasesMap[cid].skip_if" size="tiny" type="default">条件跳过</NTag>
                  <NTag v-if="props.selectedCasesMap[cid].for_each" size="tiny" type="info">
                    循环 {{ props.selectedCasesMap[cid].for_each?.items_var }}
                  </NTag>
                  <NTooltip v-if="(depInfosByIndex[idx]?.missingVars ?? []).length > 0" trigger="hover">
                    <template #trigger>
                      <NTag size="tiny" type="warning">
                        <template #icon><AlertTriangle :size="11" /></template>
                        缺变量
                      </NTag>
                    </template>
                    前置步骤与所选环境均未提供：{{ depInfosByIndex[idx]?.missingVars.join(', ') }}
                  </NTooltip>

                  <NTag
                    v-for="prod in depInfosByIndex[idx]?.producedVars ?? []"
                    :key="prod"
                    size="tiny"
                    type="success"
                  >
                    出: {{ prod }}
                  </NTag>
                </template>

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
  grid-template-columns: minmax(0, 0.95fr) minmax(0, 1.2fr);
  gap: 12px;
}

.sorter-grid > * {
  min-width: 0;
}

.pool-pagination {
  margin-top: 8px;
  display: flex;
  justify-content: flex-end;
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
