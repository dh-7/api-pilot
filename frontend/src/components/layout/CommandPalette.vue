<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { useI18n } from 'vue-i18n';
import { useRoute, useRouter } from 'vue-router';
import { useMessage } from 'naive-ui';
import {
  CornerDownLeft,
  FolderKanban,
  Globe,
  Moon,
  Navigation,
  Search,
  SlidersHorizontal,
  Sparkles,
  Sun,
} from 'lucide-vue-next';
import { useAiJobsStore } from '@/stores/aiJobs';
import { useAppStore } from '@/stores/app';
import { useAuthStore } from '@/stores/auth';
import { useProjectStore } from '@/stores/project';
import {
  buildCommandItems,
  filterCommandItems,
  groupCommandItems,
  type CommandItem,
} from '@/utils/commandPalette';

interface Props {
  show: boolean;
  currentPid: number | null;
  isProjectWorkspace: boolean;
}

const props = defineProps<Props>();

const emit = defineEmits<{
  'update:show': [value: boolean];
}>();

const route = useRoute();
const router = useRouter();
const { t } = useI18n();
const message = useMessage();
const appStore = useAppStore();
const authStore = useAuthStore();
const projectStore = useProjectStore();
const aiJobsStore = useAiJobsStore();

const query = ref('');
const activeIndex = ref(0);
const inputRef = ref<HTMLInputElement | null>(null);
const listRef = ref<HTMLElement | null>(null);

const canAccessAdmin = computed(
  () =>
    authStore.initialized &&
    !authStore.bootstrapError &&
    (authStore.isSuperadmin || !authStore.authEnabled),
);

const allItems = computed<CommandItem[]>(() => {
  void appStore.locale;
  return buildCommandItems({
    activeProjectId: props.currentPid,
    activeNavKey: typeof route.meta.navKey === 'string' ? route.meta.navKey : undefined,
    activeEnvId: projectStore.activeEnvId,
    isProjectWorkspace: props.isProjectWorkspace,
    isDark: appStore.isDark,
    sidebarCollapsed: appStore.sidebarCollapsed,
    canAccessAdmin: canAccessAdmin.value,
    mustChangePassword: Boolean(authStore.user?.must_change_password),
    projects: projectStore.projects,
    environments: projectStore.projectEnvironments,
  });
});

const filteredItems = computed(() => filterCommandItems(allItems.value, query.value));
const grouped = computed(() => {
  void appStore.locale;
  return groupCommandItems(filteredItems.value);
});
const flatVisibleItems = computed(() => grouped.value.flatMap((g) => g.items));

function close(): void {
  emit('update:show', false);
}

function executeItem(item: CommandItem): void {
  close();
  const act = item.action;
  if (act.kind === 'route') {
    void router.push(act.path);
    return;
  }
  if (act.kind === 'switch-project') {
    projectStore.setActiveProjectId(act.projectId);
    if (props.isProjectWorkspace && typeof route.meta.navKey === 'string') {
      void router.push(`/projects/${act.projectId}/${route.meta.navKey}`);
    } else {
      void router.push(`/projects/${act.projectId}/overview`);
    }
    return;
  }
  if (act.kind === 'switch-env') {
    projectStore.setActiveEnvId(act.projectId, act.envId);
    message.success(t('palette.switchedEnv', { name: item.label }));
    return;
  }
  if (act.kind === 'toggle-theme') {
    appStore.toggleTheme();
    return;
  }
  if (act.kind === 'open-ai-jobs') {
    aiJobsStore.openDrawer();
    return;
  }
  if (act.kind === 'refresh-health') {
    void appStore.refreshHealth();
    message.info(t('palette.healthTriggered'));
    return;
  }
  if (act.kind === 'toggle-sidebar') {
    appStore.setSidebarCollapsed(!appStore.sidebarCollapsed);
  }
}

function getGroupIcon(item: CommandItem) {
  if (item.group === 'projects') return FolderKanban;
  if (item.group === 'environments') return Globe;
  if (item.id === 'act-theme') return appStore.isDark ? Sun : Moon;
  if (item.id === 'act-ai-jobs') return Sparkles;
  if (item.group === 'actions') return SlidersHorizontal;
  return Navigation;
}

function scrollActiveIntoView(): void {
  nextTick(() => {
    const el = listRef.value?.querySelector<HTMLElement>('[data-active="true"]');
    el?.scrollIntoView({ block: 'nearest' });
  });
}

function handlePaletteKeydown(evt: KeyboardEvent): void {
  const len = flatVisibleItems.value.length;
  if (evt.key === 'Escape') {
    evt.preventDefault();
    close();
    return;
  }
  if (len === 0) return;
  if (evt.key === 'ArrowDown') {
    evt.preventDefault();
    activeIndex.value = (activeIndex.value + 1) % len;
    scrollActiveIntoView();
  } else if (evt.key === 'ArrowUp') {
    evt.preventDefault();
    activeIndex.value = (activeIndex.value - 1 + len) % len;
    scrollActiveIntoView();
  } else if (evt.key === 'Enter') {
    // 拦截中文/日文 IME 组合输入态的确认回车，避免拼音选字误执行命令
    if (evt.isComposing || evt.keyCode === 229) {
      return;
    }
    evt.preventDefault();
    const target = flatVisibleItems.value[activeIndex.value];
    if (target) executeItem(target);
  }
}

function handleGlobalShortcut(evt: KeyboardEvent): void {
  if (props.show && evt.key === 'Escape') {
    evt.preventDefault();
    close();
    return;
  }
  if (
    (evt.ctrlKey || evt.metaKey) &&
    !evt.altKey &&
    !evt.shiftKey &&
    evt.key.toLowerCase() === 'k'
  ) {
    evt.preventDefault();
    emit('update:show', !props.show);
  }
}

watch(
  () => props.show,
  (visible) => {
    if (visible) {
      query.value = '';
      activeIndex.value = 0;
      void nextTick(() => {
        inputRef.value?.focus();
      });
    }
  },
);

watch(query, () => {
  activeIndex.value = 0;
});

watch(
  () => flatVisibleItems.value.length,
  (len) => {
    if (len === 0) {
      activeIndex.value = 0;
    } else if (activeIndex.value >= len) {
      activeIndex.value = len - 1;
    }
  },
);

onMounted(() => {
  window.addEventListener('keydown', handleGlobalShortcut);
});

onBeforeUnmount(() => {
  window.removeEventListener('keydown', handleGlobalShortcut);
});
</script>

<template>
  <Teleport to="body">
    <Transition name="ap-palette-fade">
      <div
        v-if="show"
        class="ap-palette-backdrop"
        role="dialog"
        aria-modal="true"
        :aria-label="t('palette.dialogAria')"
        @mousedown.self="close"
      >
        <div class="ap-palette-shell" @keydown="handlePaletteKeydown">
          <div class="ap-palette-input-row">
            <Search :size="16" class="ap-palette-search-icon" />
            <input
              ref="inputRef"
              v-model="query"
              type="text"
              class="ap-palette-input"
              :placeholder="t('palette.inputPlaceholder')"
              autocomplete="off"
              spellcheck="false"
            />
            <span class="ap-kbd">ESC</span>
          </div>

          <div ref="listRef" class="ap-palette-body">
            <div v-if="flatVisibleItems.length === 0" class="ap-palette-empty">
              {{ t('palette.empty', { query }) }}
            </div>

            <template v-else>
              <div v-for="grp in grouped" :key="grp.group" class="ap-palette-group">
                <div class="ap-palette-group-title">{{ grp.label }}</div>
                <button
                  v-for="item in grp.items"
                  :key="item.id"
                  type="button"
                  class="ap-palette-item"
                  :data-active="flatVisibleItems[activeIndex]?.id === item.id"
                  :class="{ 'is-active': flatVisibleItems[activeIndex]?.id === item.id }"
                  @mouseenter="activeIndex = flatVisibleItems.findIndex((i) => i.id === item.id)"
                  @click="executeItem(item)"
                >
                  <span class="ap-palette-item-icon">
                    <component :is="getGroupIcon(item)" :size="15" />
                  </span>
                  <span class="ap-palette-item-main">
                    <span class="ap-palette-item-label">{{ item.label }}</span>
                    <span v-if="item.description" class="ap-palette-item-desc">
                      {{ item.description }}
                    </span>
                  </span>
                  <span v-if="item.badge || item.active" class="ap-palette-item-badge mono-text" :class="{ 'is-current': item.active }">
                    {{ item.badge || t('common.current') }}
                  </span>
                  <CornerDownLeft
                    v-if="flatVisibleItems[activeIndex]?.id === item.id"
                    :size="13"
                    class="ap-palette-enter-hint"
                  />
                </button>
              </div>
            </template>
          </div>

          <div class="ap-palette-footer">
            <span><kbd class="ap-kbd">↑</kbd> <kbd class="ap-kbd">↓</kbd> {{ t('palette.footerSelect') }}</span>
            <span><kbd class="ap-kbd">Enter</kbd> {{ t('palette.footerExecute') }}</span>
            <span><kbd class="ap-kbd">Ctrl K</kbd> {{ t('palette.footerShortcut') }}</span>
          </div>
        </div>
      </div>
    </Transition>
  </Teleport>
</template>

<style scoped>
.ap-palette-backdrop {
  position: fixed;
  inset: 0;
  z-index: 3000;
  background: rgba(11, 15, 23, 0.52);
  backdrop-filter: blur(4px);
  display: flex;
  align-items: flex-start;
  justify-content: center;
  padding: min(12vh, 108px) 16px 24px;
}

.ap-palette-shell {
  width: 100%;
  max-width: 580px;
  background: var(--ap-bg-elevated);
  border: 1px solid var(--ap-border-strong);
  border-radius: var(--ap-radius-lg);
  box-shadow: var(--ap-shadow-palette);
  overflow: hidden;
  display: flex;
  flex-direction: column;
}

.ap-palette-input-row {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 12px 14px;
  border-bottom: 1px solid var(--ap-border);
}

.ap-palette-search-icon {
  color: var(--ap-text-3);
  flex-shrink: 0;
}

.ap-palette-input {
  flex: 1;
  min-width: 0;
  border: none;
  outline: none;
  background: transparent;
  color: var(--ap-text-1);
  font-family: var(--ap-font-sans);
  font-size: 14px;
}

.ap-palette-input::placeholder {
  color: var(--ap-text-3);
}

.ap-palette-body {
  max-height: min(56vh, 420px);
  overflow-y: auto;
  padding: 6px;
}

.ap-palette-empty {
  padding: 36px 16px;
  text-align: center;
  font-size: 13px;
  color: var(--ap-text-3);
}

.ap-palette-group {
  margin-bottom: 6px;
}

.ap-palette-group:last-child {
  margin-bottom: 0;
}

.ap-palette-group-title {
  padding: 6px 10px 4px;
  font-size: 11.5px;
  font-weight: 600;
  color: var(--ap-text-3);
}

.ap-palette-item {
  width: 100%;
  border: none;
  background: transparent;
  color: var(--ap-text-1);
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 10px;
  border-radius: var(--ap-radius-md);
  cursor: pointer;
  text-align: left;
  transition: background-color var(--ap-duration-fast) var(--ap-ease);
}

.ap-palette-item.is-active {
  background: var(--ap-accent-soft);
}

.ap-palette-item-icon {
  width: 28px;
  height: 28px;
  border-radius: var(--ap-radius-md);
  background: var(--ap-bg-subtle);
  color: var(--ap-text-2);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.ap-palette-item.is-active .ap-palette-item-icon {
  background: var(--ap-accent);
  color: #ffffff;
}

.ap-palette-item-main {
  display: flex;
  flex-direction: column;
  min-width: 0;
  flex: 1;
}

.ap-palette-item-label {
  font-size: 13.5px;
  font-weight: 500;
  color: var(--ap-text-1);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ap-palette-item-desc {
  font-size: 12px;
  color: var(--ap-text-3);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.ap-palette-item-badge {
  font-size: 11px;
  padding: 2px 6px;
  border-radius: var(--ap-radius-sm);
  background: var(--ap-bg-subtle);
  color: var(--ap-text-2);
  flex-shrink: 0;
}

.ap-palette-item-badge.is-current {
  background: var(--ap-accent-soft-strong);
  color: var(--ap-accent);
  font-weight: 600;
}

.ap-palette-enter-hint {
  color: var(--ap-accent);
  flex-shrink: 0;
}

.ap-palette-footer {
  display: flex;
  align-items: center;
  gap: 16px;
  padding: 8px 14px;
  border-top: 1px solid var(--ap-border);
  background: var(--ap-bg-subtle);
  font-size: 11.5px;
  color: var(--ap-text-3);
}

.ap-palette-fade-enter-active,
.ap-palette-fade-leave-active {
  transition: opacity 130ms var(--ap-ease);
}

.ap-palette-fade-enter-from,
.ap-palette-fade-leave-to {
  opacity: 0;
}
</style>
