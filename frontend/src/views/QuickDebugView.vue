<script lang="ts">
export interface QuickDebugSendGuard {
  readonly inFlight: boolean;
  tryStart(): boolean;
  finish(): void;
}

/**
 * 快速调试发包在途锁：同一时刻仅允许 1 个 debugCase 请求在途，
 * 拦截回车键与快捷连点导致的重复发包；请求结束或切换项目后显式释放。
 */
export function createQuickDebugSendGuard(): QuickDebugSendGuard {
  let inFlight = false;
  return {
    get inFlight() {
      return inFlight;
    },
    tryStart(): boolean {
      if (inFlight) return false;
      inFlight = true;
      return true;
    },
    finish(): void {
      inFlight = false;
    },
  };
}
</script>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import { useRoute } from 'vue-router';
import {
  NAlert,
  NButton,
  NCard,
  NCollapse,
  NCollapseItem,
  NEmpty,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NList,
  NListItem,
  NRadioButton,
  NRadioGroup,
  NSelect,
  NSpace,
  NSwitch,
  NTabPane,
  NTabs,
  NTag,
  useMessage,
  type SelectOption,
} from 'naive-ui';
import { Play, Plus, Save, ShieldCheck } from 'lucide-vue-next';
import { debugCase } from '@/api/cases';
import { extractApiErrorMessage } from '@/api/client';
import type { CaseDebugResponse, TestCaseCreate } from '@/api/types';
import CaseDataChecksEditor from '@/components/cases/CaseDataChecksEditor.vue';
import CaseFormDrawer from '@/components/cases/CaseFormDrawer.vue';
import ResponseInspector from '@/components/cases/ResponseInspector.vue';
import WebSocketSpecEditor from '@/components/cases/WebSocketSpecEditor.vue';
import CodeEditor from '@/components/common/CodeEditor.vue';
import HttpMethodBadge from '@/components/common/HttpMethodBadge.vue';
import KeyValueEditor from '@/components/common/KeyValueEditor.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import PreVarsEditor from '@/components/common/PreVarsEditor.vue';
import { useProjectStore } from '@/stores/project';
import { createDefaultWebSocketSpec, normalizeWebSocketSpec } from '@/utils/caseFormHelpers';
import { collectAvailableVariables } from '@/utils/templateCatalog';
import {
  MAX_QUICK_DEBUG_TABS,
  appendQuickDebugHistory,
  loadQuickDebugHistory,
  loadQuickDebugTabs,
  saveQuickDebugTabs,
  type QuickDebugHistoryEntry,
  type QuickDebugTabDraft,
} from '@/utils/quickDebugStorage';

const route = useRoute();
const message = useMessage();
const projectStore = useProjectStore();

const pid = computed(() => Number(route.params.pid));
const tabs = ref<QuickDebugTabDraft[]>([]);
const activeTabId = ref('');
const history = ref<QuickDebugHistoryEntry[]>([]);
const running = ref(false);
const sendGuard = createQuickDebugSendGuard();
const resultsByTab = ref<Record<string, CaseDebugResponse | null>>({});
let sendSeq = 0;

const saveDrawerOpen = ref(false);
const saveDraft = ref<Partial<TestCaseCreate> | null>(null);

const methodOptions: SelectOption[] = [
  'GET',
  'POST',
  'PUT',
  'DELETE',
  'PATCH',
  'HEAD',
  'OPTIONS',
].map((m) => ({ label: m, value: m }));

function makeDefaultTab(seq: number): QuickDebugTabDraft {
  return {
    id: `tab_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    title: `请求 ${seq}`,
    method: 'GET',
    path: '/health',
    headers: {},
    query: {},
    cookies: {},
    bodyMode: 'none',
    jsonBodyRaw: '',
    rawBodyRaw: '',
    graphqlQuery: '',
    graphqlVariablesRaw: '{}',
    graphqlOperationName: '',
    sseEnabled: false,
    sseMaxEvents: 50,
    sseStreamTimeoutMs: 15000,
    sseStopOnData: '[DONE]',
    websocketEnabled: false,
    websocket: createDefaultWebSocketSpec(),
    authProfile: null,
    preVars: [],
    postVars: [],
    dataChecks: [],
    runDataChecks: false,
  };
}

const activeTab = computed<QuickDebugTabDraft | null>(
  () => tabs.value.find((t) => t.id === activeTabId.value) ?? tabs.value[0] ?? null,
);

const activeResult = computed<CaseDebugResponse | null>(() =>
  activeTab.value ? resultsByTab.value[activeTab.value.id] ?? null : null,
);

const envOptions = computed<SelectOption[]>(() =>
  projectStore.projectEnvironments.map((e) => ({ label: e.name, value: e.id })),
);

const authProfileOptions = computed<SelectOption[]>(() => {
  const opts: SelectOption[] = [{ label: 'none（匿名/不注入鉴权）', value: 'none' }];
  const profiles = projectStore.activeEnvironment?.auth_profiles ?? {};
  for (const name of Object.keys(profiles).sort()) {
    opts.push({ label: `${name}（环境角色槽位）`, value: name });
  }
  return opts;
});

const dataSourceOptions = computed<SelectOption[]>(() => {
  const sources = projectStore.activeEnvironment?.data_sources ?? {};
  return Object.keys(sources)
    .sort()
    .map((name) => ({ label: `${name} (${sources[name].type})`, value: name }));
});

const preVarPresetOptions = computed<SelectOption[]>(() => {
  const presets = projectStore.activeEnvironment?.pre_var_presets ?? {};
  return Object.keys(presets)
    .sort()
    .map((name) => ({ label: name, value: name }));
});

const helperHookOptions = computed<SelectOption[]>(() => {
  const hooks = projectStore.activeEnvironment?.helper_hooks ?? {};
  return Object.keys(hooks)
    .sort()
    .map((name) => ({ label: `${name} (${hooks[name]?.method || 'POST'})`, value: name }));
});

const availableVariables = computed(() =>
  collectAvailableVariables(
    projectStore.activeEnvironment,
    [],
    [],
    activeTab.value?.preVars ?? [],
    activeTab.value?.postVars ?? [],
    activeTab.value?.authProfile ?? null,
  ),
);

function loadState(): void {
  if (!Number.isInteger(pid.value) || pid.value <= 0) return;
  // 切项目立即作废上一项目的在途发包序号、释放发包锁并复位 loading，避免按钮在目标项目永久卡死
  sendSeq += 1;
  running.value = false;
  sendGuard.finish();
  const loadedTabs = loadQuickDebugTabs(pid.value);
  if (loadedTabs.length > 0) {
    tabs.value = loadedTabs;
    activeTabId.value = loadedTabs[0].id;
  } else {
    const first = makeDefaultTab(1);
    tabs.value = [first];
    activeTabId.value = first.id;
  }
  history.value = loadQuickDebugHistory(pid.value);
  resultsByTab.value = {};
}

function persistTabs(): void {
  if (pid.value > 0) {
    saveQuickDebugTabs(pid.value, tabs.value);
  }
}

function handleAddTab(): void {
  if (tabs.value.length >= MAX_QUICK_DEBUG_TABS) {
    message.warning(`最多同时打开 ${MAX_QUICK_DEBUG_TABS} 个调试标签页`);
    return;
  }
  const next = makeDefaultTab(tabs.value.length + 1);
  tabs.value.push(next);
  activeTabId.value = next.id;
  persistTabs();
}

function handleCloseTab(tabId: string): void {
  if (tabs.value.length <= 1) {
    message.info('至少保留 1 个调试标签页');
    return;
  }
  const idx = tabs.value.findIndex((t) => t.id === tabId);
  if (idx >= 0) {
    tabs.value.splice(idx, 1);
    delete resultsByTab.value[tabId];
    if (activeTabId.value === tabId) {
      activeTabId.value = tabs.value[Math.max(0, idx - 1)].id;
    }
    persistTabs();
  }
}

function handleLoadHistory(item: QuickDebugHistoryEntry): void {
  if (!activeTab.value) return;
  const copy: QuickDebugTabDraft = JSON.parse(JSON.stringify(item.draft)) as QuickDebugTabDraft;
  copy.id = activeTab.value.id;
  copy.title = `${copy.method} ${copy.path.slice(0, 18)}`;
  const idx = tabs.value.findIndex((t) => t.id === activeTab.value?.id);
  if (idx >= 0) {
    tabs.value[idx] = copy;
    persistTabs();
  }
}

function buildRequestFromTab(tab: QuickDebugTabDraft) {
  const wsEnabled = Boolean(tab.websocketEnabled);
  let jsonBody: unknown = null;
  let rawBody: string | null = null;
  let graphql:
    | { query: string; variables: Record<string, unknown>; operation_name?: string }
    | null = null;
  if (!wsEnabled) {
    if (tab.bodyMode === 'graphql') {
      const cleanQ = (tab.graphqlQuery ?? '').trim();
      if (!cleanQ) {
        throw new Error('请输入 GraphQL Query / Mutation');
      }
      let varsObj: Record<string, unknown> = {};
      const rawVars = (tab.graphqlVariablesRaw ?? '').trim();
      if (rawVars) {
        const parsedVars = JSON.parse(rawVars) as unknown;
        if (typeof parsedVars !== 'object' || parsedVars === null || Array.isArray(parsedVars)) {
          throw new Error('GraphQL Variables 必须是 JSON 对象');
        }
        varsObj = parsedVars as Record<string, unknown>;
      }
      const opName = (tab.graphqlOperationName ?? '').trim();
      graphql = {
        query: cleanQ,
        variables: varsObj,
        ...(opName ? { operation_name: opName } : {}),
      };
    } else if (tab.bodyMode === 'json' && tab.jsonBodyRaw.trim()) {
      jsonBody = JSON.parse(tab.jsonBodyRaw);
    } else if (tab.bodyMode === 'raw') {
      rawBody = tab.rawBodyRaw;
    }
  }
  if (wsEnabled) {
    return {
      method: 'GET',
      path: tab.path.trim() || '/',
      headers: { ...tab.headers },
      query: { ...tab.query },
      cookies: { ...tab.cookies },
      json_body: null,
      websocket: normalizeWebSocketSpec(tab.websocket ?? createDefaultWebSocketSpec()),
    };
  }
  return {
    method: tab.bodyMode === 'graphql' ? 'POST' : tab.method,
    path: tab.path.trim() || '/',
    headers: { ...tab.headers },
    query: { ...tab.query },
    cookies: { ...tab.cookies },
    json_body: jsonBody,
    ...(rawBody !== null ? { raw_body: rawBody } : {}),
    ...(graphql !== null ? { graphql } : {}),
    ...(tab.sseEnabled
      ? {
          stream_mode: 'sse' as const,
          ...(tab.sseMaxEvents ? { max_events: tab.sseMaxEvents } : {}),
          ...(tab.sseStreamTimeoutMs ? { stream_timeout_ms: tab.sseStreamTimeoutMs } : {}),
          ...(tab.sseStopOnData?.trim() ? { stop_on_data: tab.sseStopOnData.trim() } : {}),
        }
      : {}),
  };
}

function handleToggleWebSocket(tab: QuickDebugTabDraft, enabled: boolean): void {
  tab.websocketEnabled = enabled;
  if (!enabled) return;
  tab.method = 'GET';
  tab.bodyMode = 'none';
  tab.sseEnabled = false;
  if (!tab.websocket) {
    tab.websocket = createDefaultWebSocketSpec();
  }
}

async function handleSend(): Promise<void> {
  if (running.value) return;
  const tab = activeTab.value;
  if (!tab) return;
  const envId = projectStore.activeEnvId;
  if (!envId) {
    message.warning('请先在顶部或环境配置页面选择目标环境');
    return;
  }
  let req;
  try {
    req = buildRequestFromTab(tab);
  } catch (err) {
    message.error(err instanceof Error ? err.message : '请求体语法有误，请修正后重试');
    return;
  }
  if (!sendGuard.tryStart()) return;
  running.value = true;
  const requestPid = pid.value;
  const requestTabId = tab.id;
  const requestMethod = tab.method;
  const requestAuthProfile = tab.authProfile;
  const reqSeq = ++sendSeq;
  try {
    const draftSnapshot = JSON.parse(JSON.stringify(tab)) as QuickDebugTabDraft;
    tab.title = `${tab.method} ${req.path.slice(0, 16)}`;
    persistTabs();
    const checks = tab.dataChecks ?? [];
    const preVars = tab.preVars ?? [];
    const postVars = tab.postVars ?? [];
    const res = await debugCase(requestPid, {
      env_id: envId,
      draft_case: {
        name: `快速调试 ${requestMethod} ${req.path}`,
        request: req,
        auth_profile: requestAuthProfile,
        assertions: [],
        extract: [],
        pre_vars: preVars,
        post_vars: postVars,
        data_checks: checks,
      },
      run_data_checks: Boolean(tab.runDataChecks && checks.length > 0),
    });
    // 切换项目或已被更新请求取代后丢弃旧在途响应，防止跨项目结果与历史污染
    if (reqSeq !== sendSeq || pid.value !== requestPid) {
      return;
    }
    resultsByTab.value[requestTabId] = res;
    const rawCode = res.actual_response?.status_code;
    history.value = appendQuickDebugHistory(
      requestPid,
      {
        id: `hist_${Date.now()}`,
        timestamp: new Date().toLocaleTimeString(),
        method: requestMethod,
        path: req.path,
        status: res.status,
        statusCode: typeof rawCode === 'number' ? rawCode : null,
        durationMs: res.duration_ms,
        authProfile: requestAuthProfile,
        draft: draftSnapshot,
      },
      history.value,
    );
  } catch (error) {
    if (reqSeq === sendSeq && pid.value === requestPid) {
      message.error(extractApiErrorMessage(error));
    }
  } finally {
    if (reqSeq === sendSeq && pid.value === requestPid) {
      running.value = false;
      sendGuard.finish();
    }
  }
}

function handleSaveAsCase(): void {
  const tab = activeTab.value;
  if (!tab) return;
  let req;
  try {
    req = buildRequestFromTab(tab);
  } catch (err) {
    message.error(err instanceof Error ? err.message : '请求体语法有误，无法保存为用例');
    return;
  }
  saveDraft.value = {
    name: `${tab.method} ${req.path}`,
    case_type: 'positive',
    priority: 'P1',
    auth_profile: tab.authProfile,
    request: req,
    assertions: [{ type: 'status_code', target: '', expected: tab.websocketEnabled ? 101 : 200 }],
    extract: [],
    pre_vars: JSON.parse(JSON.stringify(tab.preVars ?? [])),
    post_vars: JSON.parse(JSON.stringify(tab.postVars ?? [])),
    data_checks: JSON.parse(JSON.stringify(tab.dataChecks ?? [])),
  };
  saveDrawerOpen.value = true;
}

watch(tabs, persistTabs, { deep: true });
watch(pid, loadState);
onMounted(() => {
  void projectStore.loadProjectEnvironments(pid.value);
  loadState();
});
</script>

<template>
  <div class="ap-page">
    <PageHeader
      title="快速调试工作台"
      subtitle="多标签页实时发包、复用环境角色鉴权与只读数据校验，支持一键沉淀为标准化测试用例。"
    >
      <template #actions>
        <NSelect
          :value="projectStore.activeEnvId"
          :options="envOptions"
          size="small"
          placeholder="选择环境"
          style="width: 170px"
          @update:value="(v) => projectStore.setActiveEnvId(pid, v)"
        />
        <NButton size="small" type="primary" secondary @click="handleAddTab">
          <template #icon><Plus :size="13" /></template>
          新建 Tab
        </NButton>
      </template>
    </PageHeader>

    <div class="quick-debug-grid">
      <NCard title="最近调试历史" size="small" class="history-card">
        <template #header-extra>
          <NTag size="tiny" :bordered="false" class="mono-text">{{ history.length }}/30</NTag>
        </template>
        <NEmpty v-if="history.length === 0" description="暂无历史（已启用敏感脱敏）" />
        <NList v-else hoverable clickable bordered>
          <NListItem v-for="item in history" :key="item.id" @click="handleLoadHistory(item)">
            <div class="hist-row">
              <NSpace :size="6" align="center">
                <HttpMethodBadge :method="item.method" size="xs" />
                <NTag size="tiny" :bordered="false" :type="item.status === 'passed' ? 'success' : 'warning'" class="mono-text">
                  {{ item.statusCode ?? item.status }}
                </NTag>
                <span class="mono-text hist-ms">{{ item.durationMs }}ms</span>
              </NSpace>
              <div class="mono-text hist-path">{{ item.path }}</div>
            </div>
          </NListItem>
        </NList>
      </NCard>

      <div class="ap-surface">
        <NTabs
          v-model:value="activeTabId"
          type="card"
          closable
          @close="handleCloseTab"
        >
          <NTabPane
            v-for="tab in tabs"
            :key="tab.id"
            :name="tab.id"
            :tab="tab.title"
          >
            <div class="req-bar">
              <NSelect
                v-model:value="tab.method"
                :options="methodOptions"
                :disabled="Boolean(tab.websocketEnabled)"
                style="width: 112px"
              />
              <NInput
                v-model:value="tab.path"
                class="mono-text"
                placeholder="/api/v1/resource 或 @alias/path"
                style="flex: 1; min-width: 200px"
                @keyup.enter="handleSend"
              />
              <NSelect
                v-model:value="tab.authProfile"
                :options="authProfileOptions"
                clearable
                filterable
                tag
                placeholder="默认角色"
                style="width: 165px"
              />
              <NButton type="primary" :loading="running" @click="handleSend">
                <template #icon><Play :size="14" /></template>
                发送
              </NButton>
              <NButton secondary @click="handleSaveAsCase">
                <template #icon><Save :size="14" /></template>
                保存为用例
              </NButton>
            </div>

            <NForm label-placement="top" size="small" style="margin-top: 12px">
              <NCollapse style="margin-bottom: 10px">
                <NCollapseItem
                  :title="`前置变量预处理 (pre_vars · ${(tab.preVars ?? []).length} 步)`"
                  name="qd-pre-vars"
                >
                  <PreVarsEditor
                    :model-value="tab.preVars ?? []"
                    :available-variables="availableVariables"
                    :preset-options="preVarPresetOptions"
                    :helper-options="helperHookOptions"
                    @update:model-value="(v) => (tab.preVars = v)"
                  />
                </NCollapseItem>
                <NCollapseItem
                  :title="`后置变量加工 (post_vars · ${(tab.postVars ?? []).length} 步)`"
                  name="qd-post-vars"
                >
                  <NSpace vertical :size="8" style="width: 100%">
                    <NAlert type="info" size="small">
                      收到响应后、断言前执行，可使用 _resp_status / _resp_text / _resp_headers_json 对加密响应解密，并配合 var_jsonpath_eq 断言校验解密结果。
                    </NAlert>
                    <PreVarsEditor
                      :model-value="tab.postVars ?? []"
                      :available-variables="availableVariables"
                      :preset-options="preVarPresetOptions"
                      :helper-options="helperHookOptions"
                      @update:model-value="(v) => (tab.postVars = v)"
                    />
                  </NSpace>
                </NCollapseItem>
              </NCollapse>
              <div class="kv-grid">
                <NFormItem label="Headers（敏感值不写入 sessionStorage）">
                  <KeyValueEditor
                    :model-value="tab.headers"
                    raw-string
                    highlight-sensitive
                    :available-variables="availableVariables"
                    @update:model-value="
                      (v) => {
                        tab.headers = Object.fromEntries(
                          Object.entries(v).map(([k, val]) => [k, String(val ?? '')]),
                        );
                      }
                    "
                  />
                </NFormItem>
                <NFormItem label="Query Params">
                  <KeyValueEditor
                    v-model="tab.query"
                    highlight-sensitive
                    :available-variables="availableVariables"
                  />
                </NFormItem>
              </div>
              <NSpace align="center" :size="16" wrap style="margin-bottom: 10px">
                <NFormItem label="请求体模式" style="margin-bottom: 0">
                  <NRadioGroup
                    :value="tab.bodyMode"
                    size="small"
                    :disabled="Boolean(tab.websocketEnabled)"
                    @update:value="
                      (val) => {
                        tab.bodyMode = val;
                        if (val === 'graphql') tab.method = 'POST';
                      }
                    "
                  >
                    <NRadioButton value="none">无 Body</NRadioButton>
                    <NRadioButton value="json">JSON</NRadioButton>
                    <NRadioButton value="graphql">GraphQL</NRadioButton>
                    <NRadioButton value="raw">Raw</NRadioButton>
                  </NRadioGroup>
                </NFormItem>
                <NSpace align="center" :size="6" style="padding-top: 18px">
                  <NSwitch v-model:value="tab.sseEnabled" size="small" :disabled="Boolean(tab.websocketEnabled)" />
                  <span style="font-size: 12px">SSE 流式模式</span>
                </NSpace>
                <NSpace align="center" :size="6" style="padding-top: 18px">
                  <NSwitch
                    :value="Boolean(tab.websocketEnabled)"
                    size="small"
                    @update:value="(val) => handleToggleWebSocket(tab, val)"
                  />
                  <span style="font-size: 12px">WebSocket 模式</span>
                </NSpace>
              </NSpace>
              <NSpace
                v-if="tab.websocketEnabled"
                vertical
                :size="8"
                style="margin-bottom: 10px; width: 100%"
              >
                <NAlert type="info" size="small">
                  WebSocket 模式固定使用 GET 方法，与请求体、SSE 流式、异步轮询、并发压测、集合循环及重放次数 &gt; 1 互斥；切换时已自动清理冲突配置。
                </NAlert>
                <WebSocketSpecEditor
                  v-if="tab.websocket"
                  :model-value="tab.websocket ?? createDefaultWebSocketSpec()"
                  @update:model-value="(val) => (tab.websocket = val)"
                />
              </NSpace>
              <div v-if="tab.sseEnabled && !tab.websocketEnabled" class="kv-grid" style="margin-bottom: 10px">
                <NFormItem label="最大事件数 (max_events, 调试封顶 50)">
                  <NInputNumber
                    v-model:value="tab.sseMaxEvents"
                    :min="1"
                    :max="50"
                    style="width: 100%"
                  />
                </NFormItem>
                <NFormItem label="终止哨兵 (stop_on_data) / 流超时 ms">
                  <NSpace :size="6" :wrap="false" style="width: 100%">
                    <NInput
                      v-model:value="tab.sseStopOnData"
                      class="mono-text"
                      placeholder="[DONE]"
                    />
                    <NInputNumber
                      v-model:value="tab.sseStreamTimeoutMs"
                      :min="200"
                      :max="15000"
                      :step="1000"
                      style="width: 130px"
                    />
                  </NSpace>
                </NFormItem>
              </div>
              <NSpace v-if="!tab.websocketEnabled && tab.bodyMode === 'graphql'" vertical :size="8" style="width: 100%">
                <NFormItem label="Operation Name（可选）">
                  <NInput
                    v-model:value="tab.graphqlOperationName"
                    class="mono-text"
                    placeholder="如 products"
                  />
                </NFormItem>
                <NFormItem label="GraphQL Query / Mutation">
                  <NInput
                    v-model:value="tab.graphqlQuery"
                    type="textarea"
                    :rows="4"
                    class="mono-text"
                    placeholder="query { products { id name price } }"
                  />
                </NFormItem>
                <NFormItem label="GraphQL Variables (JSON)">
                  <CodeEditor
                    :model-value="tab.graphqlVariablesRaw ?? '{}'"
                    language="json"
                    min-height="90px"
                    max-height="200px"
                    @update:model-value="(v) => (tab.graphqlVariablesRaw = v)"
                  />
                </NFormItem>
              </NSpace>
              <CodeEditor
                v-else-if="!tab.websocketEnabled && tab.bodyMode === 'json'"
                v-model="tab.jsonBodyRaw"
                language="json"
                min-height="100px"
                max-height="220px"
              />
              <NInput
                v-else-if="!tab.websocketEnabled && tab.bodyMode === 'raw'"
                v-model:value="tab.rawBodyRaw"
                type="textarea"
                :rows="4"
                class="mono-text"
              />
              <NCollapse style="margin-top: 10px">
                <NCollapseItem
                  :title="`只读数据校验 (data_checks，可选 · ${(tab.dataChecks ?? []).length} 条)`"
                  name="qd-data-checks"
                >
                  <NSpace align="center" :size="8" style="margin-bottom: 8px">
                    <NSwitch
                      :value="Boolean(tab.runDataChecks)"
                      :disabled="(tab.dataChecks ?? []).length === 0"
                      @update:value="(v) => (tab.runDataChecks = v)"
                    />
                    <span style="font-size: 12px; color: var(--ap-text-2)">
                      本次试跑同时执行只读数据校验
                    </span>
                  </NSpace>
                  <CaseDataChecksEditor
                    :model-value="tab.dataChecks ?? []"
                    :data-source-options="dataSourceOptions"
                    :available-variables="[]"
                    @update:model-value="(v) => (tab.dataChecks = v)"
                  />
                </NCollapseItem>
              </NCollapse>
            </NForm>

            <div style="margin-top: 14px">
              <ResponseInspector :result="activeResult" :loading="running" />
            </div>
          </NTabPane>
        </NTabs>

        <div class="qd-security-note">
          <ShieldCheck :size="13" />
          <span>安全说明：历史与标签页仅暂存当前浏览器 sessionStorage，并自动剥离 Authorization、Cookie 与敏感密钥明文。</span>
        </div>
      </div>

      <CaseFormDrawer
        v-model:show="saveDrawerOpen"
        :project-id="pid"
        :editing-case="null"
        :initial-draft="saveDraft"
      />
    </div>
  </div>
</template>

<style scoped>
.quick-debug-grid {
  display: grid;
  grid-template-columns: 268px minmax(0, 1fr);
  gap: 14px;
  align-items: start;
}

.history-card {
  max-height: calc(100vh - 150px);
  overflow-y: auto;
}

.hist-row {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.hist-ms {
  font-size: 11px;
  color: var(--ap-text-3);
}

.hist-path {
  font-size: 12px;
  color: var(--ap-text-2);
  word-break: break-all;
}

.req-bar {
  display: flex;
  gap: 8px;
  align-items: center;
  flex-wrap: wrap;
}

.kv-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

.qd-security-note {
  margin-top: 12px;
  padding-top: 10px;
  border-top: 1px solid var(--ap-border);
  font-size: 12px;
  color: var(--ap-text-3);
  display: flex;
  align-items: center;
  gap: 6px;
}

@media (max-width: 960px) {
  .quick-debug-grid,
  .kv-grid {
    grid-template-columns: 1fr;
  }
}
</style>
