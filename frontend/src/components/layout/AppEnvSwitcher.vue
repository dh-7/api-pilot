<script setup lang="ts">
import { computed } from 'vue';
import { useI18n } from 'vue-i18n';
import { useRouter } from 'vue-router';
import {
  NButton,
  NDivider,
  NPopover,
  NSelect,
  NTag,
  useMessage,
  type SelectOption,
} from 'naive-ui';
import { Copy, Eye } from 'lucide-vue-next';
import { useProjectStore } from '@/stores/project';

const props = defineProps<{
  projectId: number;
}>();

const router = useRouter();
const { t } = useI18n();
const projectStore = useProjectStore();
const message = useMessage();

const envOptions = computed<SelectOption[]>(() =>
  projectStore.projectEnvironments.map((env) => ({
    label: env.name,
    value: env.id,
  })),
);

function handleEnvSwitch(envId: number | null): void {
  projectStore.setActiveEnvId(props.projectId, envId);
}

async function copyEnvSnippet(snippet: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(snippet);
    message.success(t('envSwitcher.copied', { snippet }));
  } catch {
    message.error(t('envSwitcher.copyFailed'));
  }
}

const hasAnyEnvVars = computed(() => {
  const env = projectStore.activeEnvironment;
  if (!env) {
    return false;
  }
  return (
    Object.keys(env.global_vars || {}).length > 0 ||
    (env.secret_keys || []).length > 0 ||
    Object.keys(env.service_urls || {}).length > 0 ||
    Boolean(env.auth_config?.export_var)
  );
});
</script>

<template>
  <div class="ap-env-context">
    <span class="ap-header-slash" aria-hidden="true">/</span>
    <NSelect
      class="ap-env-switcher"
      :value="projectStore.activeEnvId"
      :options="envOptions"
      :loading="projectStore.envLoading"
      :placeholder="t('envSwitcher.placeholder')"
      filterable
      size="small"
      @update:value="handleEnvSwitch"
    />
    <NPopover trigger="click" placement="bottom-start" :width="340">
      <template #trigger>
        <NButton
          size="small"
          quaternary
          circle
          :disabled="!projectStore.activeEnvironment"
          :aria-label="t('envSwitcher.inspectAria')"
          :title="t('envSwitcher.inspectAria')"
        >
          <template #icon><Eye :size="15" /></template>
        </NButton>
      </template>
      <div v-if="projectStore.activeEnvironment" class="ap-env-peek">
        <div class="ap-env-peek-head">
          <span>{{ projectStore.activeEnvironment.name }}</span>
          <NButton
            text
            size="tiny"
            type="primary"
            @click="router.push(`/projects/${props.projectId}/environments`)"
          >
            {{ t('envSwitcher.manageEnv') }}
          </NButton>
        </div>
        <div class="ap-env-peek-url mono-text">
          {{ projectStore.activeEnvironment.base_url }}
        </div>
        <NDivider style="margin: 8px 0" />
        <div>
          <div class="ap-env-peek-label">{{ t('envSwitcher.copyHint') }}</div>
          <div class="ap-env-peek-tags">
            <NTag
              v-for="(_val, key) in projectStore.activeEnvironment.global_vars || {}"
              :key="`g-${key}`"
              size="tiny"
              class="ap-clickable mono-text"
              @click="copyEnvSnippet(`{{${String(key)}}}`)"
            >
              <template #icon><Copy :size="10" /></template>
              {{ String(key) }}
            </NTag>
            <NTag
              v-for="sk in projectStore.activeEnvironment.secret_keys || []"
              :key="`s-${sk}`"
              size="tiny"
              type="warning"
              class="ap-clickable mono-text"
              @click="copyEnvSnippet(`{{${sk}}}`)"
            >
              <template #icon><Copy :size="10" /></template>
              {{ sk }} (***)
            </NTag>
            <NTag
              v-for="(_url, alias) in projectStore.activeEnvironment.service_urls || {}"
              :key="`svc-${alias}`"
              size="tiny"
              type="info"
              class="ap-clickable mono-text"
              @click="copyEnvSnippet(`@${String(alias)}/`)"
            >
              <template #icon><Copy :size="10" /></template>
              @{{ String(alias) }}/
            </NTag>
            <NTag
              v-if="projectStore.activeEnvironment.auth_config?.export_var"
              size="tiny"
              type="success"
              class="ap-clickable mono-text"
              @click="
                copyEnvSnippet(
                  `{{${String(projectStore.activeEnvironment.auth_config.export_var)}}}`,
                )
              "
            >
              <template #icon><Copy :size="10" /></template>
              {{ String(projectStore.activeEnvironment.auth_config.export_var) }} ({{ t('envSwitcher.autoLoginTag') }})
            </NTag>
          </div>
          <div v-if="!hasAnyEnvVars" class="ap-env-peek-empty">
            {{ t('envSwitcher.empty') }}
          </div>
        </div>
      </div>
    </NPopover>
  </div>
</template>

<style scoped>
.ap-header-slash {
  color: var(--ap-border-strong);
  font-weight: 300;
  font-size: 15px;
  user-select: none;
  flex-shrink: 0;
}

.ap-env-context {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  flex-shrink: 1;
}

.ap-env-switcher {
  width: clamp(115px, 13vw, 175px);
  min-width: 110px;
  flex-shrink: 1;
}

.ap-env-peek-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-weight: 600;
  margin-bottom: 4px;
}

.ap-env-peek-url {
  font-size: 12px;
  color: var(--ap-text-2);
  word-break: break-all;
}

.ap-env-peek-label {
  font-size: 12px;
  color: var(--ap-text-3);
  margin-bottom: 6px;
}

.ap-env-peek-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.ap-env-peek-empty {
  font-size: 12px;
  color: var(--ap-text-3);
}

.ap-clickable {
  cursor: pointer;
}
</style>
