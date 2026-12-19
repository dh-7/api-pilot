<script setup lang="ts">
import { h, reactive, ref, watch } from 'vue';
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NDrawer,
  NDrawerContent,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NPopconfirm,
  NSelect,
  NSpace,
  NSwitch,
  NTag,
  useMessage,
  type SelectOption,
} from 'naive-ui';
import { Check, Copy, RefreshCw, ShieldOff } from 'lucide-vue-next';
import { extractApiErrorMessage } from '@/api/client';
import {
  createMockStub,
  deleteMockStub,
  getProjectMockToken,
  listMockStubs,
  revokeProjectMockToken,
  rotateProjectMockToken,
  updateMockStub,
} from '@/api/mocks';
import type { MockStubRead, MockTokenRead } from '@/api/types';
import CodeEditor from '@/components/common/CodeEditor.vue';
import { formatDateTime } from '@/utils/format';

const props = defineProps<{
  show: boolean;
  projectId: number;
}>();

const emit = defineEmits<{
  (e: 'update:show', value: boolean): void;
}>();

const message = useMessage();

const mockLoading = ref(false);
const mockSaving = ref(false);
const tokenOperating = ref(false);
const mockStubs = ref<MockStubRead[]>([]);
const mockTokenInfo = ref<MockTokenRead | null>(null);
const newlyIssuedToken = ref<string | null>(null);
const mockTokenCopied = ref(false);

const methodOptions: SelectOption[] = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH'].map((m) => ({
  label: m,
  value: m,
}));

const mockForm = reactive({
  name: '',
  method: 'GET',
  path_pattern: '/mock-ping',
  status_code: 200,
  delay_ms: 0,
  responseBodyRaw: '{\n  "code": 0,\n  "message": "ok"\n}',
});

async function loadMockStubsData(): Promise<void> {
  if (!Number.isInteger(props.projectId) || props.projectId <= 0) return;
  mockLoading.value = true;
  try {
    mockStubs.value = await listMockStubs(props.projectId);
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    mockLoading.value = false;
  }
  try {
    mockTokenInfo.value = await getProjectMockToken(props.projectId);
  } catch {
    mockTokenInfo.value = null;
  }
}

async function handleRotateToken(): Promise<void> {
  tokenOperating.value = true;
  try {
    const res = await rotateProjectMockToken(props.projectId);
    newlyIssuedToken.value = res.mock_token;
    mockTokenCopied.value = false;
    mockTokenInfo.value = {
      project_id: res.project_id,
      has_active_token: true,
      token_prefix: res.token_prefix,
      created_at: res.created_at,
      last_used_at: null,
      header_name: res.header_name,
      anonymous_allowed: res.anonymous_allowed,
    };
    message.success('已签发新的 Mock 网关令牌，请立即复制保存（仅本次明文显示）');
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    tokenOperating.value = false;
  }
}

async function handleRevokeToken(): Promise<void> {
  tokenOperating.value = true;
  try {
    await revokeProjectMockToken(props.projectId);
    newlyIssuedToken.value = null;
    await loadMockStubsData();
    message.info('已吊销当前项目的 Mock 网关令牌');
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    tokenOperating.value = false;
  }
}

async function copyIssuedToken(): Promise<void> {
  if (!newlyIssuedToken.value) return;
  try {
    await navigator.clipboard.writeText(newlyIssuedToken.value);
    mockTokenCopied.value = true;
    message.success('已复制 Mock 网关令牌');
    setTimeout(() => {
      mockTokenCopied.value = false;
    }, 2000);
  } catch {
    message.warning('当前浏览器不支持自动剪贴板复制，请手动选择复制');
  }
}

async function handleCreateMockStub(): Promise<void> {
  if (!mockForm.name.trim() || !mockForm.path_pattern.trim()) {
    message.warning('请填写规则名称与匹配路径');
    return;
  }
  let parsedBody: unknown = null;
  if (mockForm.responseBodyRaw.trim()) {
    try {
      parsedBody = JSON.parse(mockForm.responseBodyRaw);
    } catch {
      parsedBody = mockForm.responseBodyRaw;
    }
  }
  mockSaving.value = true;
  try {
    await createMockStub(props.projectId, {
      name: mockForm.name.trim(),
      method: mockForm.method,
      path_pattern: mockForm.path_pattern.trim(),
      status_code: mockForm.status_code,
      delay_ms: mockForm.delay_ms,
      enabled: true,
      response_body: parsedBody,
    });
    message.success('Mock 桩规则已创建');
    mockForm.name = '';
    await loadMockStubsData();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    mockSaving.value = false;
  }
}

async function handleToggleMockStub(row: MockStubRead, enabled: boolean): Promise<void> {
  try {
    await updateMockStub(props.projectId, row.id, { enabled });
    await loadMockStubsData();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  }
}

async function handleDeleteMockStub(stubId: number): Promise<void> {
  try {
    await deleteMockStub(props.projectId, stubId);
    message.success('已删除 Mock 规则');
    await loadMockStubsData();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  }
}

watch(
  () => props.show,
  (visible) => {
    if (visible) {
      newlyIssuedToken.value = null;
      mockTokenCopied.value = false;
      void loadMockStubsData();
    } else {
      // 关闭抽屉立即清除一次性明文令牌
      newlyIssuedToken.value = null;
    }
  },
);

watch(
  () => props.projectId,
  () => {
    mockStubs.value = [];
    mockTokenInfo.value = null;
    newlyIssuedToken.value = null;
    if (props.show) {
      void loadMockStubsData();
    }
  },
);
</script>

<template>
  <NDrawer
    :show="show"
    :width="720"
    placement="right"
    @update:show="(val: boolean) => emit('update:show', val)"
  >
    <NDrawerContent :title="`项目契约 Mock 网关 · /mock/${projectId}/...`" closable>
      <NSpace vertical :size="16">
        <NAlert type="info" size="small">
          统一访问前缀：<span class="mono-text">/mock/{{ projectId }}/&lt;接口路径&gt;</span>。
          仅支持请求头 <span class="mono-text">X-ApiPilot-Mock-Token</span> 或项目成员 Bearer 鉴权（禁止 URL Query 明文传参）。
          未命中自定义规则时自动回退至 OpenAPI 契约示例。
        </NAlert>

        <NCard v-if="mockTokenInfo" size="small" title="Mock 网关访问凭证（持久化可轮转/吊销）">
          <NSpace vertical :size="10">
            <NSpace align="center" justify="space-between" :size="8" wrap>
              <NSpace align="center" :size="8" wrap>
                <NTag size="small" :type="mockTokenInfo.anonymous_allowed ? 'warning' : 'success'">
                  {{ mockTokenInfo.anonymous_allowed ? '当前允许匿名调用' : '需携带项目令牌或 Bearer' }}
                </NTag>
                <NTag size="small" :type="mockTokenInfo.has_active_token ? 'info' : 'default'">
                  {{
                    mockTokenInfo.has_active_token
                      ? `有效前缀：${mockTokenInfo.token_prefix}****`
                      : '尚未签发项目令牌'
                  }}
                </NTag>
                <span v-if="mockTokenInfo.last_used_at" style="font-size: 12px; opacity: 0.72">
                  最近调用：{{ formatDateTime(mockTokenInfo.last_used_at) }}
                </span>
              </NSpace>
              <NSpace :size="6">
                <NPopconfirm @positive-click="handleRotateToken">
                  <template #trigger>
                    <NButton size="tiny" type="primary" secondary :loading="tokenOperating">
                      <template #icon><RefreshCw :size="12" /></template>
                      {{ mockTokenInfo.has_active_token ? '轮转新令牌' : '签发令牌' }}
                    </NButton>
                  </template>
                  轮转后旧的 Mock 令牌将立即失效，确认继续？
                </NPopconfirm>
                <NPopconfirm
                  v-if="mockTokenInfo.has_active_token"
                  @positive-click="handleRevokeToken"
                >
                  <template #trigger>
                    <NButton size="tiny" type="error" quaternary :loading="tokenOperating">
                      <template #icon><ShieldOff :size="12" /></template>
                      吊销
                    </NButton>
                  </template>
                  吊销后依赖该令牌的外部调用将返回 401，确认吊销？
                </NPopconfirm>
              </NSpace>
            </NSpace>

            <NAlert v-if="newlyIssuedToken" type="warning" size="small" title="请立即复制一次性明文令牌">
              <NSpace align="center" justify="space-between" :size="8" wrap>
                <span class="mono-text" style="word-break: break-all">{{ newlyIssuedToken }}</span>
                <NButton size="tiny" type="primary" @click="copyIssuedToken">
                  <template #icon>
                    <Check v-if="mockTokenCopied" :size="12" />
                    <Copy v-else :size="12" />
                  </template>
                  复制令牌
                </NButton>
              </NSpace>
            </NAlert>
          </NSpace>
        </NCard>

        <NCard size="small" title="新增 Mock Stub 规则">
          <NForm label-placement="top" size="small">
            <div class="mock-grid-2">
              <NFormItem label="规则名称" required>
                <NInput v-model:value="mockForm.name" placeholder="例如：第三方支付成功桩" />
              </NFormItem>
              <NFormItem label="HTTP 方法 & 匹配路径" required>
                <NSpace :size="8" style="width: 100%">
                  <NSelect
                    v-model:value="mockForm.method"
                    :options="methodOptions"
                    style="width: 110px"
                  />
                  <NInput
                    v-model:value="mockForm.path_pattern"
                    class="mono-text"
                    placeholder="/payments/{order_id}"
                  />
                </NSpace>
              </NFormItem>
            </div>
            <div class="mock-grid-2">
              <NFormItem label="状态码 (status_code)">
                <NInputNumber
                  v-model:value="mockForm.status_code"
                  :min="100"
                  :max="599"
                  style="width: 100%"
                />
              </NFormItem>
              <NFormItem label="人工延迟 ms (0~5000)">
                <NInputNumber
                  v-model:value="mockForm.delay_ms"
                  :min="0"
                  :max="5000"
                  style="width: 100%"
                />
              </NFormItem>
            </div>
            <NFormItem label="响应体 (JSON 或纯文本，支持 {{$uuid}} / {{$timestamp}} / 路径变量)">
              <CodeEditor
                v-model="mockForm.responseBodyRaw"
                language="json"
                min-height="90px"
                max-height="180px"
              />
            </NFormItem>
            <NButton type="primary" size="small" :loading="mockSaving" @click="handleCreateMockStub">
              保存 Mock 规则
            </NButton>
          </NForm>
        </NCard>

        <NDataTable
          size="small"
          :loading="mockLoading"
          :data="mockStubs"
          :row-key="(r: MockStubRead) => r.id"
          :columns="[
            { title: '方法', key: 'method', width: 75 },
            { title: '路径模板', key: 'path_pattern', className: 'mono-text' },
            { title: '状态', key: 'status_code', width: 65 },
            { title: '命中', key: 'hit_count', width: 65 },
            {
              title: '启用',
              key: 'enabled',
              width: 70,
              render: (r: MockStubRead) =>
                h(NSwitch, {
                  value: r.enabled,
                  size: 'small',
                  onUpdateValue: (val: boolean) => void handleToggleMockStub(r, val),
                }),
            },
            {
              title: '操作',
              key: 'actions',
              width: 75,
              render: (r: MockStubRead) =>
                h(
                  NPopconfirm,
                  { onPositiveClick: () => void handleDeleteMockStub(r.id) },
                  {
                    trigger: () =>
                      h(NButton, { size: 'tiny', type: 'error', quaternary: true }, () => '删除'),
                    default: () => `确认删除 Mock 规则「${r.name}」？`,
                  },
                ),
            },
          ]"
        />
      </NSpace>
    </NDrawerContent>
  </NDrawer>
</template>

<style scoped>
.mock-grid-2 {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
}

@media (max-width: 720px) {
  .mock-grid-2 {
    grid-template-columns: 1fr;
  }
}
</style>
