<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import { useRoute } from 'vue-router';
import {
  NButton,
  NCard,
  NCollapse,
  NCollapseItem,
  NEmpty,
  NForm,
  NFormItem,
  NInput,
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
import CodeEditor from '@/components/common/CodeEditor.vue';
import HttpMethodBadge from '@/components/common/HttpMethodBadge.vue';
import KeyValueEditor from '@/components/common/KeyValueEditor.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import { useProjectStore } from '@/stores/project';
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
    authProfile: null,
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

function loadState(): void {
  if (!Number.isInteger(pid.value) || pid.value <= 0) return;
  // 切项目立即作废上一项目的在途发包序号并复位 loading，避免按钮在目标项目永久卡死
  sendSeq += 1;
  running.value = false;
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
  let jsonBody: unknown = null;
  let rawBody: string | null = null;
  if (tab.bodyMode === 'json' && tab.jsonBodyRaw.trim()) {
    jsonBody = JSON.parse(tab.jsonBodyRaw);
  } else if (tab.bodyMode === 'raw') {
    rawBody = tab.rawBodyRaw;
  }
  return {
    method: tab.method,
    path: tab.path.trim() || '/',
    headers: { ...tab.headers },
    query: { ...tab.query },
    cookies: { ...tab.cookies },
    json_body: jsonBody,
    ...(rawBody !== null ? { raw_body: rawBody } : {}),
  };
}

async function handleSend(): Promise<void> {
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
  } catch {
    message.error('JSON Body 语法有误，请修正后重试');
    return;
  }
  const requestPid = pid.value;
  const requestTabId = tab.id;
  const requestMethod = tab.method;
  const requestAuthProfile = tab.authProfile;
  const reqSeq = ++sendSeq;
  const draftSnapshot = JSON.parse(JSON.stringify(tab)) as QuickDebugTabDraft;
  tab.title = `${tab.method} ${req.path.slice(0, 16)}`;
  persistTabs();
  running.value = true;
  try {
    const checks = tab.dataChecks ?? [];
    const res = await debugCase(requestPid, {
      env_id: envId,
      draft_case: {
        name: `快速调试 ${requestMethod} ${req.path}`,
        request: req,
        auth_profile: requestAuthProfile,
        assertions: [],
        extract: [],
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
    }
  }
}

function handleSaveAsCase(): void {
  const tab = activeTab.value;
  if (!tab) return;
  let req;
  try {
    req = buildRequestFromTab(tab);
  } catch {
    message.error('JSON Body 语法有误，无法保存为用例');
    return;
  }
  saveDraft.value = {
    name: `${tab.method} ${req.path}`,
    case_type: 'positive',
    priority: 'P1',
    auth_profile: tab.authProfile,
    request: req,
    assertions: [{ type: 'status_code', target: '', expected: 200 }],
    extract: [],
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
              <NSelect v-model:value="tab.method" :options="methodOptions" style="width: 112px" />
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
              <div class="kv-grid">
                <NFormItem label="Headers（敏感值不写入 sessionStorage）">
                  <KeyValueEditor
                    :model-value="tab.headers"
                    raw-string
                    highlight-sensitive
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
                  <KeyValueEditor v-model="tab.query" highlight-sensitive />
                </NFormItem>
              </div>
              <NFormItem label="请求体模式">
                <NRadioGroup v-model:value="tab.bodyMode" size="small">
                  <NRadioButton value="none">无 Body</NRadioButton>
                  <NRadioButton value="json">JSON</NRadioButton>
                  <NRadioButton value="raw">Raw</NRadioButton>
                </NRadioGroup>
              </NFormItem>
              <CodeEditor
                v-if="tab.bodyMode === 'json'"
                v-model="tab.jsonBodyRaw"
                language="json"
                min-height="100px"
                max-height="220px"
              />
              <NInput
                v-else-if="tab.bodyMode === 'raw'"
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
