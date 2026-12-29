<script setup lang="ts">
import { computed, reactive, ref } from 'vue';
import { useI18n } from 'vue-i18n';
import { useRouter } from 'vue-router';
import {
  NButton,
  NDropdown,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NSpace,
  useMessage,
  type DropdownOption,
} from 'naive-ui';
import { changeOwnPassword } from '@/api/auth';
import { extractApiErrorMessage } from '@/api/client';
import { useAiJobsStore } from '@/stores/aiJobs';
import { useAuthStore } from '@/stores/auth';
import { useProjectStore } from '@/stores/project';
import { clearAllQuickDebugStorage } from '@/utils/quickDebugStorage';

const props = defineProps<{
  compact: boolean;
  canFetchWorkspaceData: boolean;
  isProjectWorkspace: boolean;
  currentPid: number | null;
}>();

const router = useRouter();
const { t } = useI18n();
const authStore = useAuthStore();
const projectStore = useProjectStore();
const aiJobsStore = useAiJobsStore();
const message = useMessage();

const pwdModalOpen = ref(false);
const pwdSaving = ref(false);
const pwdForm = reactive({ current: '', next: '' });

const userInitial = computed(() => {
  const name = authStore.user?.username?.trim() ?? '';
  return name ? name.slice(0, 1).toUpperCase() : 'U';
});

const userMenuOptions = computed<DropdownOption[]>(() => {
  const opts: DropdownOption[] = [{ label: t('userMenu.changePassword'), key: 'change-password' }];
  if (authStore.authEnabled) {
    opts.push({ label: t('userMenu.logout'), key: 'logout' });
  }
  return opts;
});

function openChangePasswordModal(): void {
  pwdForm.current = '';
  pwdForm.next = '';
  pwdModalOpen.value = true;
}

function handleUserMenuSelect(key: string): void {
  if (key === 'change-password') {
    openChangePasswordModal();
    return;
  }
  if (key === 'logout') {
    aiJobsStore.clear();
    projectStore.resetAll();
    clearAllQuickDebugStorage();
    void authStore.logout().finally(() => {
      void router.replace('/login');
    });
  }
}

async function handleChangePassword(): Promise<void> {
  const hasLetter = /[A-Za-z]/.test(pwdForm.next);
  const hasDigit = /\d/.test(pwdForm.next);
  if (!pwdForm.current || pwdForm.next.length < 8 || !hasLetter || !hasDigit) {
    message.warning(t('userMenu.invalidPasswordWarn'));
    return;
  }
  pwdSaving.value = true;
  try {
    const res = await changeOwnPassword(pwdForm.current, pwdForm.next);
    if (res.access_token) {
      authStore.setToken(res.access_token);
    }
    if (authStore.user) {
      authStore.user.must_change_password = false;
    }
    message.success(t('userMenu.passwordUpdatedSuccess'));
    pwdModalOpen.value = false;
    // 解除强制改密态后补拉项目与环境上下文
    if (props.canFetchWorkspaceData) {
      void projectStore.loadProjects();
      if (props.isProjectWorkspace && props.currentPid) {
        aiJobsStore.bindProject(props.currentPid);
        void projectStore.loadProjectEnvironments(props.currentPid);
      }
    }
  } catch (err) {
    message.error(extractApiErrorMessage(err));
  } finally {
    pwdSaving.value = false;
  }
}

defineExpose({
  openChangePasswordModal,
});
</script>

<template>
  <NDropdown
    v-if="authStore.user"
    :options="userMenuOptions"
    trigger="click"
    @select="handleUserMenuSelect"
  >
    <button
      type="button"
      class="ap-user-pill"
      :aria-label="t('userMenu.ariaLabel')"
      :title="authStore.user.username"
    >
      <span class="ap-user-avatar mono-text">{{ userInitial }}</span>
      <span v-if="!props.compact" class="ap-user-name">{{ authStore.user.username }}</span>
    </button>
  </NDropdown>

  <NModal
    v-model:show="pwdModalOpen"
    preset="card"
    :title="t('userMenu.modalTitle')"
    style="width: 400px; max-width: 94vw"
  >
    <NForm label-placement="top">
      <NFormItem :label="t('userMenu.currentPassword')">
        <NInput v-model:value="pwdForm.current" type="password" show-password-on="click" />
      </NFormItem>
      <NFormItem :label="t('userMenu.newPasswordLabel')">
        <NInput v-model:value="pwdForm.next" type="password" show-password-on="click" />
      </NFormItem>
      <NSpace justify="end">
        <NButton @click="pwdModalOpen = false">{{ t('common.cancel') }}</NButton>
        <NButton type="primary" :loading="pwdSaving" @click="handleChangePassword">
          {{ t('common.save') }}
        </NButton>
      </NSpace>
    </NForm>
  </NModal>
</template>

<style scoped>
.ap-user-pill {
  height: 30px;
  padding: 0 8px 0 4px;
  border-radius: 999px;
  border: 1px solid var(--ap-border);
  background: var(--ap-bg-surface);
  color: var(--ap-text-1);
  display: inline-flex;
  align-items: center;
  gap: 6px;
  cursor: pointer;
  font-family: var(--ap-font-sans);
  font-size: 12.5px;
  font-weight: 500;
  transition: border-color var(--ap-duration-fast) var(--ap-ease);
}

.ap-user-pill:hover {
  border-color: var(--ap-border-strong);
}

.ap-user-avatar {
  width: 22px;
  height: 22px;
  border-radius: 999px;
  background: var(--ap-accent-soft-strong);
  color: var(--ap-accent);
  font-size: 11px;
  font-weight: 700;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.ap-user-name {
  max-width: 96px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

@media (max-width: 767px) {
  .ap-user-pill {
    padding: 0 4px;
  }
}
</style>
