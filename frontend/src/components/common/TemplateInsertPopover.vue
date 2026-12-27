<script setup lang="ts">
import { computed, ref } from 'vue';
import {
  NButton,
  NEmpty,
  NInput,
  NPopover,
  NSpace,
  NTabPane,
  NTabs,
  NTag,
  useMessage,
} from 'naive-ui';
import { Braces, Copy, Plus, Search } from 'lucide-vue-next';
import {
  DYNAMIC_FUNCTION_CATALOG,
  type AvailableVariableItem,
} from '@/utils/templateCatalog';

interface Props {
  variables?: AvailableVariableItem[];
  buttonLabel?: string;
  size?: 'tiny' | 'small';
  insertable?: boolean;
}

const props = withDefaults(defineProps<Props>(), {
  variables: () => [],
  buttonLabel: '{x} 插入',
  size: 'tiny',
  insertable: true,
});

const emit = defineEmits<{
  insert: [snippet: string];
}>();

const message = useMessage();
const show = ref(false);
const keyword = ref('');

const filteredVars = computed(() => {
  const q = keyword.value.trim().toLowerCase();
  if (!q) return props.variables;
  return props.variables.filter(
    (v) =>
      v.name.toLowerCase().includes(q) ||
      v.sourceLabel.toLowerCase().includes(q) ||
      v.snippet.toLowerCase().includes(q),
  );
});

const filteredFuncs = computed(() => {
  const q = keyword.value.trim().toLowerCase();
  if (!q) return DYNAMIC_FUNCTION_CATALOG;
  return DYNAMIC_FUNCTION_CATALOG.filter(
    (fn) =>
      fn.name.toLowerCase().includes(q) ||
      fn.signature.toLowerCase().includes(q) ||
      fn.description.toLowerCase().includes(q),
  );
});

function originTagType(origin: AvailableVariableItem['origin']): 'default' | 'warning' | 'success' | 'info' | 'primary' {
  if (origin === 'secret') return 'warning';
  if (origin === 'auth') return 'success';
  if (origin === 'pre_var') return 'primary';
  if (origin === 'service_url' || origin === 'extracted') return 'info';
  return 'default';
}

function handleUse(snippet: string): void {
  if (props.insertable) {
    emit('insert', snippet);
    show.value = false;
    return;
  }
  void copySnippet(snippet);
}

async function copySnippet(snippet: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(snippet);
    message.success(`已复制 ${snippet}`);
  } catch {
    message.error('复制失败');
  }
}
</script>

<template>
  <NPopover v-model:show="show" trigger="click" placement="bottom-end" :width="420">
    <template #trigger>
      <NButton :size="size" secondary type="primary" title="插入上下文变量或内置动态函数">
        <template #icon><Braces :size="12" /></template>
        {{ buttonLabel }}
      </NButton>
    </template>

    <NSpace vertical :size="8">
      <NInput
        v-model:value="keyword"
        size="small"
        clearable
        placeholder="搜索变量名 / 函数名 / 说明（如 hmac, uuid, token）"
      >
        <template #prefix><Search :size="13" /></template>
      </NInput>

      <NTabs type="line" size="small">
        <NTabPane name="vars" :tab="`可用变量 (${filteredVars.length})`">
          <div v-if="filteredVars.length > 0" class="catalog-scroll">
            <div
              v-for="item in filteredVars"
              :key="`${item.origin}-${item.name}`"
              class="catalog-row"
              @click="handleUse(item.snippet)"
            >
              <div class="catalog-main">
                <NSpace :size="6" align="center">
                  <NTag size="tiny" :type="originTagType(item.origin)" :bordered="false" class="mono-text">
                    {{ item.snippet }}
                  </NTag>
                </NSpace>
                <div class="catalog-desc">{{ item.sourceLabel }}</div>
              </div>
              <NSpace :size="4">
                <NButton
                  v-if="insertable"
                  size="tiny"
                  quaternary
                  type="primary"
                  @click.stop="handleUse(item.snippet)"
                >
                  <template #icon><Plus :size="12" /></template>
                </NButton>
                <NButton size="tiny" quaternary @click.stop="copySnippet(item.snippet)">
                  <template #icon><Copy :size="12" /></template>
                </NButton>
              </NSpace>
            </div>
          </div>
          <NEmpty v-else size="small" description="暂无匹配变量，可前往环境配置或前置提取添加" />
        </NTabPane>

        <NTabPane name="funcs" :tab="`动态函数 (${filteredFuncs.length})`">
          <div v-if="filteredFuncs.length > 0" class="catalog-scroll">
            <div
              v-for="fn in filteredFuncs"
              :key="fn.name"
              class="catalog-row"
              @click="handleUse(fn.snippet)"
            >
              <div class="catalog-main">
                <div class="mono-text" style="font-size: 12px; font-weight: 600">
                  {{ fn.signature }}
                </div>
                <div class="catalog-desc">{{ fn.description }}</div>
              </div>
              <NSpace :size="4">
                <NButton
                  v-if="insertable"
                  size="tiny"
                  quaternary
                  type="primary"
                  @click.stop="handleUse(fn.snippet)"
                >
                  <template #icon><Plus :size="12" /></template>
                </NButton>
                <NButton size="tiny" quaternary @click.stop="copySnippet(fn.snippet)">
                  <template #icon><Copy :size="12" /></template>
                </NButton>
              </NSpace>
            </div>
          </div>
          <NEmpty v-else size="small" description="未找到匹配的内置动态函数" />
        </NTabPane>
      </NTabs>
    </NSpace>
  </NPopover>
</template>

<style scoped>
.catalog-scroll {
  max-height: 280px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding-right: 4px;
}

.catalog-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 8px;
  border-radius: 6px;
  border: 1px solid var(--ap-border-subtle);
  cursor: pointer;
  transition: background-color 0.15s ease;
}

.catalog-row:hover {
  background-color: rgba(16, 185, 129, 0.08);
}

.catalog-main {
  min-width: 0;
  flex: 1;
}

.catalog-desc {
  font-size: 11px;
  opacity: 0.72;
  margin-top: 2px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
