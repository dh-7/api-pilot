<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  NAlert,
  NButton,
  NCard,
  NDivider,
  NForm,
  NFormItem,
  NInput,
  NSpace,
  NText,
  useMessage,
} from 'naive-ui';
import { Lock, Rocket } from 'lucide-vue-next';
import { exchangeOidcCode, getOidcAuthorizeUrl } from '@/api/auth';
import { extractApiErrorMessage } from '@/api/client';
import { useAuthStore } from '@/stores/auth';
import { useProjectStore } from '@/stores/project';

const route = useRoute();
const router = useRouter();
const message = useMessage();
const authStore = useAuthStore();
const projectStore = useProjectStore();

const form = reactive({
  username: '',
  password: '',
});
const submitting = ref(false);
const retryingStatus = ref(false);
const errorText = ref('');

async function handleRetryBootstrap(): Promise<void> {
  retryingStatus.value = true;
  try {
    await authStore.bootstrap(true);
    if (!authStore.bootstrapError && (!authStore.authEnabled || authStore.authenticated)) {
      await router.replace('/projects');
    }
  } finally {
    retryingStatus.value = false;
  }
}

async function handleSubmit(): Promise<void> {
  if (!form.username.trim() || !form.password) {
    errorText.value = '请输入用户名和密码';
    return;
  }
  submitting.value = true;
  errorText.value = '';
  try {
    const user = await authStore.login(form.username.trim(), form.password);
    message.success(`欢迎回来，${user.username}`);
    void projectStore.loadProjects();
    const redirect = typeof route.query.redirect === 'string' ? route.query.redirect : '/projects';
    const safeRedirect = redirect.startsWith('/') && !redirect.startsWith('//') ? redirect : '/projects';
    await router.replace(safeRedirect);
  } catch (err) {
    errorText.value = extractApiErrorMessage(err);
  } finally {
    submitting.value = false;
  }
}

function handleSsoLogin(): void {
  window.location.assign(getOidcAuthorizeUrl());
}

onMounted(async () => {
  await authStore.bootstrap();
  const rawOidcCode =
    typeof route.query.oidc_code === 'string' ? route.query.oidc_code.trim() : '';
  if (!rawOidcCode) {
    return;
  }
  if (typeof window !== 'undefined') {
    window.history.replaceState({}, '', '/login');
  }
  submitting.value = true;
  errorText.value = '';
  try {
    const loginRes = await exchangeOidcCode(rawOidcCode);
    await authStore.loginWithToken(loginRes.access_token);
    message.success(`SSO 登录成功，欢迎 ${loginRes.user.username}`);
    void projectStore.loadProjects();
    await router.replace('/projects');
  } catch (err) {
    errorText.value = extractApiErrorMessage(err);
  } finally {
    submitting.value = false;
  }
});
</script>

<template>
  <div class="login-page">
    <NCard class="login-card" :bordered="true">
      <div class="login-header">
        <div class="brand-badge">
          <Rocket :size="24" />
        </div>
        <h1 class="login-title">ApiPilot</h1>
        <NText depth="3">AI 驱动的接口自动化测试与质量治理平台</NText>
      </div>

      <NAlert
        v-if="authStore.bootstrapError"
        type="warning"
        :bordered="false"
        style="margin-bottom: 16px"
      >
        <div>服务鉴权状态探测失败（已安全阻断未认证访问）：{{ authStore.bootstrapError }}</div>
        <NButton
          size="tiny"
          type="warning"
          secondary
          :loading="retryingStatus"
          style="margin-top: 8px"
          @click="handleRetryBootstrap"
        >
          重新检测服务
        </NButton>
      </NAlert>

      <NAlert v-if="errorText" type="error" :bordered="false" style="margin-bottom: 16px">
        {{ errorText }}
      </NAlert>

      <NForm @submit.prevent="handleSubmit">
        <NFormItem label="用户名">
          <NInput
            v-model:value="form.username"
            placeholder="请输入用户名（默认初始超管 admin）"
            autocomplete="username"
            @keyup.enter="handleSubmit"
          />
        </NFormItem>
        <NFormItem label="密码">
          <NInput
            v-model:value="form.password"
            type="password"
            show-password-on="click"
            placeholder="请输入密码"
            autocomplete="current-password"
            @keyup.enter="handleSubmit"
          />
        </NFormItem>
        <NSpace vertical :size="12" style="margin-top: 8px">
          <NButton type="primary" block size="large" :loading="submitting" @click="handleSubmit">
            <template #icon><Lock :size="16" /></template>
            登录工作台
          </NButton>
          <template v-if="authStore.oidcEnabled">
            <NDivider style="margin: 6px 0">或使用企业单点登录</NDivider>
            <NButton secondary block size="large" :disabled="submitting" @click="handleSsoLogin">
              使用 {{ authStore.oidcProviderName }} 登录 (OIDC)
            </NButton>
          </template>
        </NSpace>
      </NForm>
    </NCard>
  </div>
</template>

<style scoped>
.login-page {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
  background: radial-gradient(circle at top, rgba(16, 185, 129, 0.14), transparent 55%);
}

.login-card {
  width: 100%;
  max-width: 420px;
  border-radius: 14px;
}

.login-header {
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
  margin-bottom: 24px;
}

.brand-badge {
  width: 48px;
  height: 48px;
  border-radius: 12px;
  display: flex;
  align-items: center;
  justify-content: center;
  background: rgba(16, 185, 129, 0.14);
  color: #10b981;
  margin-bottom: 12px;
}

.login-title {
  margin: 0 0 4px;
  font-size: 24px;
  font-weight: 700;
}
</style>