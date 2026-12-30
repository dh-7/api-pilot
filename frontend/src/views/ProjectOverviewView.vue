<script lang="ts">
import { ref as vueRef } from 'vue';
import { extractApiErrorMessage } from '@/api/client';
import type {
  DomainContextSpec as DomainContextSpecRecord,
  ProjectDomainContextRead as ProjectDomainContextRecord,
  ProjectRead as ProjectReadRecord,
  TestRunRead as TestRunRecord,
} from '@/api/types';
import {
  cloneDomainContext,
  createEmptyDomainContext,
  normalizeDomainContext,
  validateDomainContextSpec,
} from '@/utils/domainContext';

export interface ProjectOverviewNotify {
  warning?: (message: string) => void;
  success?: (message: string) => void;
  error?: (message: string) => void;
}

export interface ProjectOverviewDeps {
  getPid: () => number;
  getProject: (pid: number) => Promise<ProjectReadRecord>;
  listEndpointsPaged: (pid: number, options: { limit: number; offset: number }) => Promise<{ total: number }>;
  listCasesPaged: (pid: number, options: { limit: number; offset: number }) => Promise<{ total: number }>;
  listSuitesPaged: (pid: number, options: { limit: number; offset: number }) => Promise<{ total: number }>;
  listProjectRunsPaged: (pid: number, options: { limit: number; offset: number }) => Promise<{ items: TestRunRecord[] }>;
  getDomainContext: (pid: number) => Promise<ProjectDomainContextRecord>;
  updateDomainContext: (pid: number, payload: DomainContextSpecRecord) => Promise<ProjectDomainContextRecord>;
  notify?: ProjectOverviewNotify;
}

/**
 * 项目概览与领域上下文抽屉守卫：概览与抽屉分别维护递增序号与目标 pid，
 * 切换项目立即关闭抽屉并清空旧概览/草稿，禁止将旧项目草稿保存到新项目。
 */
export function createProjectOverviewGuard(deps: ProjectOverviewDeps) {
  let overviewSeq = 0;
  let domainSeq = 0;
  const loading = vueRef(false);
  const project = vueRef<ProjectReadRecord | null>(null);
  const endpointCount = vueRef(0);
  const caseCount = vueRef(0);
  const suiteCount = vueRef(0);
  const runs = vueRef<TestRunRecord[]>([]);
  const domainDrawerVisible = vueRef(false);
  const domainLoading = vueRef(false);
  const domainSaving = vueRef(false);
  const domainDraft = vueRef<DomainContextSpecRecord>(createEmptyDomainContext());
  const domainTargetPid = vueRef<number | null>(null);

  function resetForProjectChange(): void {
    overviewSeq += 1;
    domainSeq += 1;
    loading.value = false;
    project.value = null;
    endpointCount.value = 0;
    caseCount.value = 0;
    suiteCount.value = 0;
    runs.value = [];
    domainDrawerVisible.value = false;
    domainLoading.value = false;
    domainSaving.value = false;
    domainTargetPid.value = null;
    domainDraft.value = createEmptyDomainContext();
  }

  async function loadOverview(): Promise<void> {
    const reqPid = deps.getPid();
    if (!Number.isInteger(reqPid) || reqPid <= 0) return;
    const seq = ++overviewSeq;
    const isStale = (): boolean => seq !== overviewSeq || deps.getPid() !== reqPid;
    loading.value = true;
    try {
      const [projRes, epRes, caseRes, suiteRes, runRes] = await Promise.all([
        deps.getProject(reqPid),
        deps.listEndpointsPaged(reqPid, { limit: 1, offset: 0 }),
        deps.listCasesPaged(reqPid, { limit: 1, offset: 0 }),
        deps.listSuitesPaged(reqPid, { limit: 1, offset: 0 }),
        deps.listProjectRunsPaged(reqPid, { limit: 10, offset: 0 }),
      ]);
      if (isStale()) return;
      project.value = projRes;
      endpointCount.value = epRes.total;
      caseCount.value = caseRes.total;
      suiteCount.value = suiteRes.total;
      runs.value = runRes.items;
    } catch (error) {
      if (!isStale()) deps.notify?.error?.(extractApiErrorMessage(error));
    } finally {
      if (seq === overviewSeq) loading.value = false;
    }
  }

  function handleProjectChange(): Promise<void> {
    resetForProjectChange();
    return loadOverview();
  }

  async function openDomainContextDrawer(): Promise<void> {
    const targetPid = deps.getPid();
    if (!Number.isInteger(targetPid) || targetPid <= 0) return;
    const seq = ++domainSeq;
    domainTargetPid.value = targetPid;
    domainDrawerVisible.value = true;
    domainDraft.value = cloneDomainContext(project.value?.domain_context);
    const isStale = (): boolean =>
      seq !== domainSeq || deps.getPid() !== targetPid || !domainDrawerVisible.value;
    domainLoading.value = true;
    try {
      const res = await deps.getDomainContext(targetPid);
      if (isStale()) return;
      domainDraft.value = cloneDomainContext(res.domain_context);
    } catch (error) {
      if (!isStale()) deps.notify?.error?.(extractApiErrorMessage(error));
    } finally {
      if (seq === domainSeq) domainLoading.value = false;
    }
  }

  async function handleSaveDomainContext(): Promise<boolean> {
    const targetPid = deps.getPid();
    if (domainLoading.value || domainSaving.value) return false;
    if (domainTargetPid.value !== targetPid) return false;
    const err = validateDomainContextSpec(domainDraft.value);
    if (err) {
      deps.notify?.warning?.(err);
      return false;
    }
    const payload = normalizeDomainContext(domainDraft.value);
    domainSaving.value = true;
    try {
      const res = await deps.updateDomainContext(targetPid, payload);
      if (deps.getPid() !== targetPid || domainTargetPid.value !== targetPid) return false;
      domainDraft.value = cloneDomainContext(res.domain_context);
      if (project.value) {
        project.value = { ...project.value, domain_context: res.domain_context };
      }
      domainDrawerVisible.value = false;
      deps.notify?.success?.('项目级领域业务上下文已保存，将自动注入 AI 生成、诊断与自愈');
      return true;
    } catch (error) {
      if (deps.getPid() === targetPid) deps.notify?.error?.(extractApiErrorMessage(error));
      return false;
    } finally {
      domainSaving.value = false;
    }
  }

  return {
    loading,
    project,
    endpointCount,
    caseCount,
    suiteCount,
    runs,
    domainDrawerVisible,
    domainLoading,
    domainSaving,
    domainDraft,
    domainTargetPid,
    loadOverview,
    resetForProjectChange,
    handleProjectChange,
    openDomainContextDrawer,
    handleSaveDomainContext,
  };
}
</script>

<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  NButton,
  NCard,
  NDataTable,
  NDrawer,
  NDrawerContent,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NSpace,
  NSpin,
  NTag,
  useMessage,
  type DataTableColumns,
} from 'naive-ui';
import {
  Activity,
  ArrowUpRight,
  BookOpen,
  Boxes,
  Download,
  FileCode2,
  Globe,
  ListChecks,
  Pencil,
  RefreshCw,
  Terminal,
  X,
} from 'lucide-vue-next';
import { listCasesPaged } from '@/api/cases';
import { listEndpointsPaged } from '@/api/endpoints';
import {
  exportProjectBundle,
  getProject,
  getProjectDomainContext,
  updateProject,
  updateProjectDomainContext,
} from '@/api/projects';
import { listProjectRunsPaged } from '@/api/runs';
import { listSuitesPaged } from '@/api/suites';
import type { TestRunRead } from '@/api/types';
import EmptyState from '@/components/common/EmptyState.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import DomainContextEditor from '@/components/domain/DomainContextEditor.vue';
import { useAsyncAction } from '@/composables/useAsyncAction';
import { useProjectStore } from '@/stores/project';
import { summarizeDomainContextCounts } from '@/utils/domainContext';
import {
  downloadTextFile,
  formatDateTime,
  formatRunStatusLabel,
  getRunStatusTagType,
} from '@/utils/format';

const route = useRoute();
const router = useRouter();
const message = useMessage();
const { runAction } = useAsyncAction(message);
const projectStore = useProjectStore();

const pid = computed(() => Number(route.params.pid));

const {
  loading,
  project,
  endpointCount,
  caseCount,
  suiteCount,
  runs,
  domainDrawerVisible,
  domainLoading,
  domainSaving,
  domainDraft,
  loadOverview,
  handleProjectChange,
  openDomainContextDrawer,
  handleSaveDomainContext,
} = createProjectOverviewGuard({
  getPid: () => pid.value,
  getProject,
  listEndpointsPaged,
  listCasesPaged,
  listSuitesPaged,
  listProjectRunsPaged,
  getDomainContext: getProjectDomainContext,
  updateDomainContext: updateProjectDomainContext,
  notify: {
    warning: (msg) => message.warning(msg),
    success: (msg) => message.success(msg),
    error: (msg) => message.error(msg),
  },
});

const editModalVisible = ref(false);
const saving = ref(false);
const editForm = reactive({ name: '', description: '' });
const guideDismissed = ref(false);

const domainCounts = computed(() => summarizeDomainContextCounts(project.value?.domain_context));

const showQuickStartGuide = computed(
  () =>
    !loading.value &&
    !guideDismissed.value &&
    endpointCount.value === 0 &&
    caseCount.value === 0,
);

function dismissGuide(): void {
  guideDismissed.value = true;
}

const latestPassRate = computed(() => {
  const finished = runs.value.find(
    (item) => item.status === 'completed' || item.status === 'failed',
  );
  if (!finished || finished.total === 0) {
    return '-';
  }
  return `${Math.round((finished.passed / finished.total) * 100)}%`;
});

const latestPassTone = computed<'is-success' | 'is-warning' | 'is-accent'>(() => {
  if (latestPassRate.value === '-') return 'is-accent';
  const num = Number.parseInt(latestPassRate.value, 10);
  return num >= 90 ? 'is-success' : 'is-warning';
});

function openEditModal(): void {
  if (!project.value) {
    return;
  }
  editForm.name = project.value.name;
  editForm.description = project.value.description ?? '';
  editModalVisible.value = true;
}

async function handleSaveProject(): Promise<void> {
  if (!editForm.name.trim()) {
    message.warning('项目名称不能为空');
    return;
  }
  await runAction(
    async () => {
      project.value = await updateProject(pid.value, {
        name: editForm.name.trim(),
        description: editForm.description.trim() || null,
      });
      editModalVisible.value = false;
      await projectStore.loadProjects();
    },
    { loadingRef: saving, successMessage: '项目信息已更新' },
  );
}

async function handleExportBundle(): Promise<void> {
  await runAction(
    async () => {
      downloadTextFile(
        `project_${pid.value}_bundle.yaml`,
        await exportProjectBundle(pid.value, true),
      );
    },
    { successMessage: '已导出脱敏项目 Bundle YAML' },
  );
}

const runColumns = computed<DataTableColumns<TestRunRead>>(() => [
  {
    title: 'Run ID',
    key: 'id',
    width: 86,
    render: (row) => h('span', { class: 'mono-text', style: { fontWeight: '600' } }, `#${row.id}`),
  },
  {
    title: 'Suite ID',
    key: 'suite_id',
    width: 96,
    render: (row) => h('span', { class: 'mono-text' }, `#${row.suite_id}`),
  },
  {
    title: '状态',
    key: 'status',
    width: 110,
    render: (row) =>
      h(
        NTag,
        { type: getRunStatusTagType(row.status), size: 'small', bordered: false },
        () => formatRunStatusLabel(row.status),
      ),
  },
  {
    title: '通过 / 总数',
    key: 'passed',
    width: 140,
    render: (row) => `${row.passed} / ${row.total} (失败 ${row.failed})`,
  },
  {
    title: '耗时',
    key: 'duration_ms',
    width: 100,
    render: (row) => h('span', { class: 'mono-text' }, `${row.duration_ms} ms`),
  },
  {
    title: '开始时间',
    key: 'started_at',
    render: (row) => h('span', { class: 'mono-text' }, formatDateTime(row.started_at)),
  },
  {
    title: '操作',
    key: 'actions',
    width: 100,
    render: (row) =>
      h(
        NButton,
        {
          size: 'tiny',
          type: 'primary',
          text: true,
          onClick: () => router.push(`/projects/${pid.value}/runs/${row.id}`),
        },
        () => '查看报告',
      ),
  },
]);

watch(pid, () => {
  void handleProjectChange();
});

onMounted(() => {
  void loadOverview();
});
</script>

<template>
  <NSpin :show="loading">
    <div class="ap-page">
      <PageHeader
        :title="project?.name ?? `项目 #${pid}`"
        :subtitle="project?.description || '项目接口资产、用例覆盖与最近回归批次总览。'"
      >
        <template #title-extra>
          <NTag size="small" :bordered="false" class="mono-text">#{{ pid }}</NTag>
          <NTag
            v-if="domainCounts.totalItems > 0"
            size="small"
            type="success"
            :bordered="false"
          >
            领域规则 {{ domainCounts.totalItems }} 项
          </NTag>
        </template>
        <template #actions>
          <NButton size="small" @click="loadOverview">
            <template #icon><RefreshCw :size="14" /></template>
            刷新
          </NButton>
          <NButton size="small" type="info" secondary @click="openDomainContextDrawer">
            <template #icon><BookOpen :size="14" /></template>
            领域业务规则
          </NButton>
          <NButton size="small" secondary @click="openEditModal">
            <template #icon><Pencil :size="14" /></template>
            编辑信息
          </NButton>
          <NButton size="small" secondary @click="handleExportBundle">
            <template #icon><Download :size="14" /></template>
            导出脱敏 Bundle
          </NButton>
        </template>
      </PageHeader>

      <div class="overview-kpi-grid">
        <div
          class="ap-kpi-card is-clickable"
          role="button"
          tabindex="0"
          @click="router.push(`/projects/${pid}/endpoints`)"
          @keyup.enter="router.push(`/projects/${pid}/endpoints`)"
        >
          <div class="ap-kpi-head">
            <span>接口资产</span>
            <span class="ap-kpi-icon is-accent"><Boxes :size="15" /></span>
          </div>
          <div class="ap-kpi-value">{{ endpointCount }}</div>
          <div class="ap-kpi-sub">OpenAPI / HAR / cURL 契约</div>
        </div>

        <div
          class="ap-kpi-card is-clickable"
          role="button"
          tabindex="0"
          @click="router.push(`/projects/${pid}/cases`)"
          @keyup.enter="router.push(`/projects/${pid}/cases`)"
        >
          <div class="ap-kpi-head">
            <span>测试用例</span>
            <span class="ap-kpi-icon"><FileCode2 :size="15" /></span>
          </div>
          <div class="ap-kpi-value">{{ caseCount }}</div>
          <div class="ap-kpi-sub">标准化八大要素与 DDT 用例</div>
        </div>

        <div
          class="ap-kpi-card is-clickable"
          role="button"
          tabindex="0"
          @click="router.push(`/projects/${pid}/suites`)"
          @keyup.enter="router.push(`/projects/${pid}/suites`)"
        >
          <div class="ap-kpi-head">
            <span>测试集</span>
            <span class="ap-kpi-icon"><ListChecks :size="15" /></span>
          </div>
          <div class="ap-kpi-value">{{ suiteCount }}</div>
          <div class="ap-kpi-sub">编排依赖链与并发套件</div>
        </div>

        <div
          class="ap-kpi-card is-clickable"
          role="button"
          tabindex="0"
          @click="router.push(`/projects/${pid}/runs`)"
          @keyup.enter="router.push(`/projects/${pid}/runs`)"
        >
          <div class="ap-kpi-head">
            <span>最近批次通过率</span>
            <span class="ap-kpi-icon" :class="latestPassTone"><Activity :size="15" /></span>
          </div>
          <div class="ap-kpi-value">{{ latestPassRate }}</div>
          <div class="ap-kpi-sub">最近一次已完成回归结果</div>
        </div>
      </div>

      <section v-if="showQuickStartGuide" class="quickstart-panel">
        <div class="quickstart-head">
          <div>
            <h2 class="quickstart-title">3 步快速上手当前项目</h2>
            <p class="quickstart-desc">
              按以下顺序配置目标环境、导入契约并生成或试跑用例，最快 3 分钟跑通首个回归闭环。
            </p>
          </div>
          <NButton
            size="tiny"
            quaternary
            circle
            aria-label="关闭新手引导"
            @click="dismissGuide"
          >
            <template #icon><X :size="14" /></template>
          </NButton>
        </div>

        <div class="quickstart-steps">
          <div class="quickstart-step">
            <span class="step-num mono-text">1</span>
            <div class="step-body">
              <div class="step-title">配置目标环境</div>
              <div class="step-text">填写 Base URL、自动登录鉴权与静态加密密钥变量。</div>
              <NButton
                size="tiny"
                type="primary"
                secondary
                @click="router.push(`/projects/${pid}/environments`)"
              >
                1. 去配置环境
              </NButton>
            </div>
          </div>

          <div class="quickstart-step">
            <span class="step-num mono-text">2</span>
            <div class="step-body">
              <div class="step-title">导入接口契约</div>
              <div class="step-text">支持上传 OpenAPI、Swagger、Postman、HAR 或 cURL。</div>
              <NButton
                size="tiny"
                type="primary"
                secondary
                @click="router.push(`/projects/${pid}/endpoints`)"
              >
                2. 去导入接口
              </NButton>
            </div>
          </div>

          <div class="quickstart-step">
            <span class="step-num mono-text">3</span>
            <div class="step-body">
              <div class="step-title">生成或试跑用例</div>
              <div class="step-text">一键 AI 生成全维度用例，或实时发包点选提取与断言。</div>
              <NButton
                size="tiny"
                secondary
                @click="router.push(`/projects/${pid}/cases`)"
              >
                3. 去新建/调试用例
              </NButton>
            </div>
          </div>
        </div>
      </section>

      <div class="shortcut-grid">
        <button
          type="button"
          class="shortcut-tile"
          @click="router.push(`/projects/${pid}/endpoints`)"
        >
          <Boxes :size="16" class="shortcut-icon" />
          <span class="shortcut-label">导入 OpenAPI / AI 生成</span>
          <ArrowUpRight :size="14" class="shortcut-arrow" />
        </button>
        <button
          type="button"
          class="shortcut-tile"
          @click="router.push(`/projects/${pid}/debug`)"
        >
          <Terminal :size="16" class="shortcut-icon" />
          <span class="shortcut-label">快速调试工作台</span>
          <ArrowUpRight :size="14" class="shortcut-arrow" />
        </button>
        <button
          type="button"
          class="shortcut-tile"
          @click="router.push(`/projects/${pid}/suites`)"
        >
          <ListChecks :size="16" class="shortcut-icon" />
          <span class="shortcut-label">测试集编排与运行</span>
          <ArrowUpRight :size="14" class="shortcut-arrow" />
        </button>
        <button
          type="button"
          class="shortcut-tile"
          @click="router.push(`/projects/${pid}/environments`)"
        >
          <Globe :size="16" class="shortcut-icon" />
          <span class="shortcut-label">配置环境与变量</span>
          <ArrowUpRight :size="14" class="shortcut-arrow" />
        </button>
      </div>

      <NCard title="最近执行批次" size="small">
        <template #header-extra>
          <NButton text type="primary" size="small" @click="router.push(`/projects/${pid}/runs`)">
            全部运行历史
          </NButton>
        </template>
        <NDataTable
          v-if="runs.length > 0"
          :columns="runColumns"
          :data="runs.slice(0, 5)"
          :row-key="(row: TestRunRead) => row.id"
          :scroll-x="720"
          size="small"
        />
        <EmptyState
          v-else
          compact
          :icon="Activity"
          title="尚无执行批次记录"
          description="将用例加入测试集并选择环境运行后，此处将实时汇总通过率与耗时。"
        >
          <template #actions>
            <NButton size="small" type="primary" secondary @click="router.push(`/projects/${pid}/suites`)">
              前往测试集编排
            </NButton>
          </template>
        </EmptyState>
      </NCard>

      <NModal
        v-model:show="editModalVisible"
        preset="card"
        title="编辑项目信息"
        style="width: 480px; max-width: 95vw"
      >
        <NForm label-placement="top">
          <NFormItem label="项目名称" required>
            <NInput v-model:value="editForm.name" />
          </NFormItem>
          <NFormItem label="项目描述">
            <NInput v-model:value="editForm.description" type="textarea" :rows="3" />
          </NFormItem>
        </NForm>
        <template #footer>
          <NSpace justify="end">
            <NButton @click="editModalVisible = false">取消</NButton>
            <NButton type="primary" :loading="saving" @click="handleSaveProject">保存</NButton>
          </NSpace>
        </template>
      </NModal>

      <NDrawer v-model:show="domainDrawerVisible" width="760" style="max-width: 96vw">
        <NDrawerContent title="项目级持久化领域业务上下文">
          <NSpin :show="domainLoading">
            <DomainContextEditor
              v-model="domainDraft"
              scope-label="项目级领域上下文"
            />
          </NSpin>
          <template #footer>
            <NSpace justify="end">
              <NButton @click="domainDrawerVisible = false">取消</NButton>
              <NButton
                type="primary"
                :loading="domainSaving"
                :disabled="domainLoading || domainSaving"
                @click="handleSaveDomainContext"
              >
                保存项目领域规则
              </NButton>
            </NSpace>
          </template>
        </NDrawerContent>
      </NDrawer>
    </div>
  </NSpin>
</template>

<style scoped>
.overview-kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}

.quickstart-panel {
  padding: 16px 18px;
  border-radius: var(--ap-radius-lg);
  background: var(--ap-bg-surface);
  border: 1px solid rgba(13, 148, 136, 0.28);
  box-shadow: var(--ap-shadow-sm);
}

.quickstart-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 14px;
}

.quickstart-title {
  margin: 0 0 4px;
  font-size: 15px;
  font-weight: 600;
  color: var(--ap-text-1);
}

.quickstart-desc {
  margin: 0;
  font-size: 12.5px;
  color: var(--ap-text-2);
}

.quickstart-steps {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}

.quickstart-step {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 12px;
  border-radius: var(--ap-radius-md);
  background: var(--ap-bg-subtle);
  border: 1px solid var(--ap-border);
}

.step-num {
  width: 22px;
  height: 22px;
  border-radius: 999px;
  background: var(--ap-accent);
  color: #ffffff;
  font-size: 11.5px;
  font-weight: 700;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.step-body {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 6px;
  min-width: 0;
}

.step-title {
  font-size: 13px;
  font-weight: 600;
  color: var(--ap-text-1);
}

.step-text {
  font-size: 12px;
  line-height: 1.5;
  color: var(--ap-text-2);
}

.shortcut-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
}

.shortcut-tile {
  border: 1px solid var(--ap-border);
  background: var(--ap-bg-surface);
  color: var(--ap-text-1);
  border-radius: var(--ap-radius-md);
  padding: 11px 14px;
  display: flex;
  align-items: center;
  gap: 9px;
  cursor: pointer;
  font-family: var(--ap-font-sans);
  font-size: 13px;
  font-weight: 500;
  transition:
    border-color var(--ap-duration-fast) var(--ap-ease),
    background-color var(--ap-duration-fast) var(--ap-ease);
}

.shortcut-tile:hover {
  border-color: var(--ap-accent);
  background: var(--ap-accent-soft);
}

.shortcut-icon {
  color: var(--ap-accent);
  flex-shrink: 0;
}

.shortcut-label {
  flex: 1;
  text-align: left;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.shortcut-arrow {
  color: var(--ap-text-3);
  flex-shrink: 0;
}

@media (max-width: 1024px) {
  .overview-kpi-grid,
  .shortcut-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .quickstart-steps {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 600px) {
  .overview-kpi-grid,
  .shortcut-grid {
    grid-template-columns: 1fr;
  }
}
</style>
