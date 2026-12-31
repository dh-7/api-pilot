<script lang="ts">
import { ref as vueRef, type Ref } from 'vue';
import type {
  SetupFailurePolicy as SuiteFailurePolicy,
  TestCaseRead as TestCaseRecord,
  TestSuiteCreate as TestSuiteCreateRecord,
  TestSuiteRead as TestSuiteReadRecord,
} from '@/api/types';

export interface SuiteFormState {
  name: string;
  case_ids: number[];
  setup_suite_id: number | null;
  persist_cookies: boolean;
  setup_failure_policy: SuiteFailurePolicy;
  parallelism: number;
}

export function createDefaultSuiteForm(): SuiteFormState {
  return {
    name: '',
    case_ids: [],
    setup_suite_id: null,
    persist_cookies: false,
    setup_failure_policy: 'fail_fast',
    parallelism: 1,
  };
}

export function hydrateSuiteFormFromRow(row: TestSuiteReadRecord): SuiteFormState {
  return {
    name: row.name,
    case_ids: [...row.case_ids],
    setup_suite_id: row.setup_suite_id ?? null,
    persist_cookies: row.persist_cookies ?? false,
    setup_failure_policy: row.setup_failure_policy ?? 'fail_fast',
    parallelism: row.parallelism ?? 1,
  };
}

export function buildSuiteSubmitPayload(form: SuiteFormState): TestSuiteCreateRecord {
  return {
    name: form.name.trim(),
    case_ids: [...form.case_ids],
    setup_suite_id: form.setup_suite_id,
    persist_cookies: form.persist_cookies,
    setup_failure_policy: form.setup_failure_policy,
    parallelism: form.parallelism,
  };
}

export interface HydrateCaseIdsGuardDeps {
  getPid: () => number;
  hasCachedCase: (id: number) => boolean;
  listCasesByIds: (pid: number, ids: number[]) => Promise<TestCaseRecord[]>;
  mergeCasesIntoCache: (items: TestCaseRecord[]) => void;
  onError?: (error: unknown) => void;
}

export interface HydrateCaseIdsGuard {
  hydratingCaseIds: Ref<boolean>;
  hydrateCaseIds: (ids: number[]) => Promise<void>;
  resetOnProjectChange: () => void;
}

/**
 * 用例 ID 补齐竞态守卫：
 * - 递增序号 hydrateSeq + targetPid 校验，仅当前项目最新请求可写入缓存；
 * - activeHydrateCount 记录同项目并发在途请求，较早请求先返回时不提前解锁保存按钮；
 * - 切换项目立即递增序号、清空在途计数并解除锁定，旧项目迟到响应既不写缓存也不影响新项目锁态。
 */
export function createHydrateCaseIdsGuard(deps: HydrateCaseIdsGuardDeps): HydrateCaseIdsGuard {
  let hydrateSeq = 0;
  let resetEpoch = 0;
  let activeHydrateCount = 0;
  let targetPid: number | null = null;
  const hydratingCaseIds = vueRef(false);

  function resetOnProjectChange(): void {
    hydrateSeq += 1;
    resetEpoch += 1;
    activeHydrateCount = 0;
    targetPid = null;
    hydratingCaseIds.value = false;
  }

  async function hydrateCaseIds(ids: number[]): Promise<void> {
    const currentPid = deps.getPid();
    if (!Number.isInteger(currentPid) || currentPid <= 0) {
      return;
    }
    const missing = Array.from(
      new Set(
        ids.filter(
          (id) => Number.isInteger(id) && id > 0 && !deps.hasCachedCase(id),
        ),
      ),
    );
    if (missing.length === 0) {
      return;
    }
    const seq = ++hydrateSeq;
    const epoch = resetEpoch;
    targetPid = currentPid;
    activeHydrateCount += 1;
    hydratingCaseIds.value = true;
    try {
      const fetched = await deps.listCasesByIds(currentPid, missing);
      if (seq === hydrateSeq && deps.getPid() === targetPid) {
        deps.mergeCasesIntoCache(fetched);
      }
    } catch (error) {
      if (seq === hydrateSeq && deps.getPid() === targetPid) {
        deps.onError?.(error);
      }
    } finally {
      if (epoch === resetEpoch) {
        activeHydrateCount = Math.max(0, activeHydrateCount - 1);
        if (activeHydrateCount === 0 || seq === hydrateSeq) {
          hydratingCaseIds.value = false;
        }
      }
    }
  }

  return { hydratingCaseIds, hydrateCaseIds, resetOnProjectChange };
}
</script>

<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  NButton,
  NDataTable,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NModal,
  NPopconfirm,
  NSelect,
  NSpace,
  NSwitch,
  NTag,
  NTooltip,
  NUpload,
  useMessage,
  type DataTableColumns,
  type SelectOption,
  type UploadCustomRequestOptions,
} from 'naive-ui';
import { Download, ListChecks, Play, Plus, RefreshCw, Upload } from 'lucide-vue-next';
import { listCasesByIds } from '@/api/cases';
import { useAsyncAction } from '@/composables/useAsyncAction';
import { useTablePage } from '@/composables/useTablePage';
import { useWindowWidth } from '@/composables/useWindowWidth';
import { extractApiErrorMessage } from '@/api/client';
import { listEnvironments } from '@/api/environments';
import {
  createSuite,
  deleteSuite,
  exportSuitePytest,
  exportSuitesYaml,
  getSuite,
  importSuitesYaml,
  listSuitesPaged,
  runSuite,
  updateSuite,
} from '@/api/suites';
import type { EnvironmentRead, TestCaseRead, TestSuiteRead } from '@/api/types';
import EmptyState from '@/components/common/EmptyState.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import SuiteCaseSorter from '@/components/suites/SuiteCaseSorter.vue';
import { useProjectStore } from '@/stores/project';
import { downloadBlobFile, downloadTextFile, formatDateTime } from '@/utils/format';

const route = useRoute();
const router = useRouter();
const message = useMessage();
const projectStore = useProjectStore();

const pid = computed(() => Number(route.params.pid));
const suites = ref<TestSuiteRead[]>([]);
const setupSuites = ref<TestSuiteRead[]>([]);
const setupSuitesLoading = ref(false);
const setupSuitesLoadedPid = ref<number | null>(null);
const referencedCasesMap = ref<Record<number, TestCaseRead>>({});
const environments = ref<EnvironmentRead[]>([]);

const { pagination, loading, offset, clampPageIfOutOfRange, bindHandlers } = useTablePage();
const { runAction } = useAsyncAction(message);
const loadError = ref(false);
let suitesLoadSeq = 0;
const windowWidth = useWindowWidth();
const isActionsFixed = computed(() => windowWidth.value >= 768);

const modalVisible = ref(false);
const saving = ref(false);
const editingSuiteId = ref<number | null>(null);
const suiteForm = reactive<SuiteFormState>(createDefaultSuiteForm());

const setupFailurePolicyOptions: SelectOption[] = [
  { label: 'fail_fast（快速失败，任一前置失败跳过后续）', value: 'fail_fast' },
  { label: 'dependents_only（仅跳过依赖失败前置的用例）', value: 'dependents_only' },
];

const runModalVisible = ref(false);
const runningSuite = ref(false);
const targetRunSuite = ref<TestSuiteRead | null>(null);
const selectedEnvId = ref<number | null>(null);
const includeDraft = ref(true);

const isEditMode = computed(() => editingSuiteId.value !== null);

const envOptions = computed<SelectOption[]>(() =>
  environments.value.map((env) => ({
    label: `${env.name} (${env.base_url})`,
    value: env.id,
  })),
);

const setupSuiteOptions = computed<SelectOption[]>(() =>
  setupSuites.value
    .filter((s) => s.id !== editingSuiteId.value)
    .map((s) => ({
      label: `#${s.id} ${s.name}`,
      value: s.id,
    })),
);

function mergeCasesIntoCache(items: TestCaseRead[]): void {
  if (items.length === 0) return;
  const next = { ...referencedCasesMap.value };
  for (const item of items) {
    next[item.id] = item;
  }
  referencedCasesMap.value = next;
}

const {
  hydratingCaseIds,
  hydrateCaseIds,
  resetOnProjectChange: resetHydrateCaseIdsGuard,
} = createHydrateCaseIdsGuard({
  getPid: () => pid.value,
  hasCachedCase: (id) => referencedCasesMap.value[id] !== undefined,
  listCasesByIds,
  mergeCasesIntoCache,
  onError: (error) => message.error(extractApiErrorMessage(error)),
});

async function ensureSetupSuitesLoaded(requiredSuiteId?: number | null): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) {
    return;
  }
  const targetPid = pid.value;
  if (setupSuitesLoadedPid.value !== targetPid) {
    setupSuitesLoading.value = true;
    try {
      const res = await listSuitesPaged(targetPid, { limit: 500, offset: 0 });
      if (pid.value === targetPid) {
        setupSuites.value = res.items;
        setupSuitesLoadedPid.value = targetPid;
      }
    } catch (error) {
      message.error(extractApiErrorMessage(error));
    } finally {
      if (pid.value === targetPid) {
        setupSuitesLoading.value = false;
      }
    }
  }
  if (
    requiredSuiteId &&
    !setupSuites.value.some((s) => s.id === requiredSuiteId)
  ) {
    try {
      const extra = await getSuite(requiredSuiteId);
      if (pid.value === targetPid && !setupSuites.value.some((s) => s.id === extra.id)) {
        setupSuites.value = [...setupSuites.value, extra];
      }
    } catch {
      // 保留原值由保存校验处理
    }
  }
}

function invalidateSetupSuitesCache(): void {
  setupSuitesLoadedPid.value = null;
}

async function _fetchSuitesPageOnly(allowFallback: boolean): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) return;
  const seq = ++suitesLoadSeq;
  const targetPid = pid.value;
  let needRefetch = false;
  const ok = await runAction(
    async () => {
      const suiteRes = await listSuitesPaged(targetPid, { limit: pagination.pageSize, offset: offset() });
      if (seq !== suitesLoadSeq || pid.value !== targetPid) {
        return true;
      }
      if (allowFallback && clampPageIfOutOfRange(suiteRes.total, suiteRes.items.length)) {
        needRefetch = true;
        return true;
      }
      suites.value = suiteRes.items;
      pagination.itemCount = suiteRes.total;
      await hydrateCaseIds(suiteRes.items.flatMap((s) => s.case_ids));
      return true;
    },
    { loadingRef: loading },
  );
  if (seq !== suitesLoadSeq || pid.value !== targetPid) {
    return;
  }
  loadError.value = ok === undefined;
  if (needRefetch) {
    await _fetchSuitesPageOnly(false);
  }
}

async function loadSuitesPageOnly(): Promise<void> {
  await _fetchSuitesPageOnly(true);
}

async function _fetchAllSuites(allowFallback: boolean): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) return;
  const seq = ++suitesLoadSeq;
  const targetPid = pid.value;
  let needRefetch = false;
  const ok = await runAction(
    async () => {
      const [suiteRes, envRes] = await Promise.all([
        listSuitesPaged(targetPid, { limit: pagination.pageSize, offset: offset() }),
        listEnvironments(targetPid),
      ]);
      if (seq !== suitesLoadSeq || pid.value !== targetPid) {
        return true;
      }
      if (allowFallback && clampPageIfOutOfRange(suiteRes.total, suiteRes.items.length)) {
        needRefetch = true;
        return true;
      }
      suites.value = suiteRes.items;
      pagination.itemCount = suiteRes.total;
      environments.value = envRes;
      await hydrateCaseIds(suiteRes.items.flatMap((s) => s.case_ids));
      return true;
    },
    { loadingRef: loading },
  );
  if (seq !== suitesLoadSeq || pid.value !== targetPid) {
    return;
  }
  loadError.value = ok === undefined;
  if (needRefetch) {
    await _fetchAllSuites(false);
  }
}

async function loadAll(): Promise<void> {
  await _fetchAllSuites(true);
}

const { handlePageChange, handlePageSizeChange } = bindHandlers(loadSuitesPageOnly);

function openCreateModal(): void {
  editingSuiteId.value = null;
  Object.assign(suiteForm, createDefaultSuiteForm());
  modalVisible.value = true;
  void ensureSetupSuitesLoaded(null);
}

function openEditModal(row: TestSuiteRead): void {
  editingSuiteId.value = row.id;
  Object.assign(suiteForm, hydrateSuiteFormFromRow(row));
  modalVisible.value = true;
  void ensureSetupSuitesLoaded(row.setup_suite_id ?? null);
  void hydrateCaseIds(suiteForm.case_ids);
}

async function handleSaveSuite(): Promise<void> {
  if (!suiteForm.name.trim()) {
    message.warning('请输入测试集名称');
    return;
  }
  const payload = buildSuiteSubmitPayload(suiteForm);
  saving.value = true;
  try {
    if (isEditMode.value && editingSuiteId.value !== null) {
      await updateSuite(editingSuiteId.value, payload);
      message.success('测试集已更新');
    } else {
      await createSuite(pid.value, payload);
      message.success('测试集已创建');
    }
    modalVisible.value = false;
    invalidateSetupSuitesCache();
    await loadAll();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    saving.value = false;
  }
}

async function handleDeleteSuite(row: TestSuiteRead): Promise<void> {
  await runAction(async () => {
    await deleteSuite(row.id);
    if (suites.value.length <= 1 && pagination.page > 1) {
      pagination.page -= 1;
    }
    invalidateSetupSuitesCache();
    await loadAll();
  }, { successMessage: `已删除测试集「${row.name}」` });
}

async function handleExportSuitePytest(row: TestSuiteRead): Promise<void> {
  await runAction(async () => {
    downloadBlobFile(
      `suite_${row.id}_pytest.zip`,
      await exportSuitePytest(row.id, projectStore.activeEnvId),
    );
  }, { successMessage: `已导出套件「${row.name}」独立 Pytest 代码包` });
}

function openRunModal(row: TestSuiteRead): void {
  targetRunSuite.value = row;
  selectedEnvId.value = projectStore.activeEnvId ?? environments.value[0]?.id ?? null;
  includeDraft.value = true;
  runModalVisible.value = true;
}

async function handleTriggerRun(): Promise<void> {
  if (!targetRunSuite.value || !selectedEnvId.value) {
    message.warning('请选择目标执行环境');
    return;
  }
  await runAction(
    async () => {
      const res = await runSuite(targetRunSuite.value!.id, {
        env_id: selectedEnvId.value!,
        include_draft: includeDraft.value,
      });
      message.success(`已提交执行批次 #${res.run_id}`);
      runModalVisible.value = false;
      void router.push(`/projects/${pid.value}/runs/${res.run_id}`);
    },
    { loadingRef: runningSuite },
  );
}

async function handleExportSuitesYaml(): Promise<void> {
  await runAction(async () => {
    downloadTextFile(`project_${pid.value}_suites.yaml`, await exportSuitesYaml(pid.value));
  }, { successMessage: '已导出 suites.yaml' });
}

async function handleImportSuitesYaml(options: UploadCustomRequestOptions): Promise<void> {
  const file = options.file.file;
  if (!file) {
    options.onError();
    return;
  }
  const ok = await runAction(async () => {
    const res = await importSuitesYaml(pid.value, file);
    message.success(`测试集导入完成：新增 ${res.created}、更新 ${res.updated}`);
    invalidateSetupSuitesCache();
    await loadAll();
    options.onFinish();
    return true;
  });
  if (!ok) options.onError();
}

const columns = computed<DataTableColumns<TestSuiteRead>>(() => [
  { title: 'ID', key: 'id', width: 64 },
  {
    title: '测试集名称',
    key: 'name',
    width: 220,
    render: (row) => h('span', { style: { fontWeight: '600' } }, row.name),
  },
  {
    title: '失败策略',
    key: 'setup_failure_policy',
    width: 120,
    render: (row) =>
      row.setup_failure_policy === 'dependents_only'
        ? h(NTag, { type: 'info', size: 'tiny', bordered: false }, () => '仅跳过依赖')
        : h(NTag, { size: 'tiny', bordered: false }, () => '快速失败'),
  },
  {
    title: '有序用例链路',
    key: 'case_ids',
    minWidth: 260,
    render: (row) => {
      if (row.case_ids.length === 0) {
        return h('span', { style: { color: 'var(--ap-text-3)' } }, '空测试集');
      }
      const previewCount = 4;
      const visibleIds = row.case_ids.slice(0, previewCount);
      const hiddenCount = row.case_ids.length - visibleIds.length;
      const allLabels = row.case_ids.map((cid, idx) => {
        const c = referencedCasesMap.value[cid];
        return c ? `${idx + 1}. ${c.case_code || c.name}` : `${idx + 1}. #${cid}`;
      });
      return h(NSpace, { size: 4, wrap: true }, () => [
        ...visibleIds.map((cid, idx) => {
          const c = referencedCasesMap.value[cid];
          const label = c ? `${idx + 1}. ${c.case_code || c.name}` : `${idx + 1}. #${cid}`;
          return h(NTag, { size: 'tiny', bordered: false, class: 'mono-text' }, () => label);
        }),
        hiddenCount > 0
          ? h(
              NTooltip,
              null,
              {
                trigger: () =>
                  h(
                    NTag,
                    { size: 'tiny', type: 'info', bordered: false, class: 'mono-text' },
                    () => `+${hiddenCount} 更多`,
                  ),
                default: () =>
                  h(
                    'div',
                    { class: 'mono-text', style: { maxWidth: '320px', whiteSpace: 'pre-line', fontSize: '12px' } },
                    allLabels.join('\n'),
                  ),
              },
            )
          : null,
      ]);
    },
  },
  {
    title: '创建时间',
    key: 'created_at',
    width: 170,
    render: (row) => formatDateTime(row.created_at),
  },
  {
    title: '操作',
    key: 'actions',
    width: 280,
    fixed: isActionsFixed.value ? 'right' : undefined,
    render: (row) =>
      h(NSpace, { size: 6 }, () => [
        h(
          NButton,
          {
            size: 'tiny',
            type: 'primary',
            onClick: () => openRunModal(row),
          },
          () => '运行',
        ),
        h(NButton, { size: 'tiny', onClick: () => openEditModal(row) }, () => '编排'),
        h(
          NButton,
          { size: 'tiny', secondary: true, onClick: () => handleExportSuitePytest(row) },
          () => '导出 Pytest',
        ),
        h(
          NPopconfirm,
          { onPositiveClick: () => handleDeleteSuite(row) },
          {
            trigger: () => h(NButton, { size: 'tiny', type: 'error', quaternary: true }, () => '删除'),
            default: () => `确定删除测试集「${row.name}」吗？`,
          },
        ),
      ]),
  },
]);

watch(pid, () => {
  pagination.page = 1;
  resetHydrateCaseIdsGuard();
  referencedCasesMap.value = {};
  setupSuites.value = [];
  setupSuitesLoadedPid.value = null;
  void loadAll();
});

onMounted(() => {
  void loadAll();
});
</script>

<template>
  <div class="ap-page">
    <PageHeader
      title="测试集编排与运行"
      subtitle="按依赖顺序组织回归链路、配置无状态并发度与前置初始化套件，支持导出独立 Pytest 代码包。"
    >
      <template #title-extra>
        <NTag size="small" :bordered="false" class="mono-text">
          共 {{ pagination.itemCount }} 个套件
        </NTag>
      </template>
      <template #actions>
        <NButton size="small" secondary @click="handleExportSuitesYaml">
          <template #icon><Download :size="14" /></template>
          导出 YAML
        </NButton>
        <NUpload accept=".yaml,.yml" :show-file-list="false" :custom-request="handleImportSuitesYaml">
          <NButton size="small" secondary>
            <template #icon><Upload :size="14" /></template>
            导入 YAML
          </NButton>
        </NUpload>
        <NButton
          size="small"
          quaternary
          :loading="loading"
          aria-label="刷新测试集列表"
          title="刷新"
          @click="loadAll"
        >
          <template #icon><RefreshCw :size="14" /></template>
        </NButton>
        <NButton size="small" type="primary" @click="openCreateModal">
          <template #icon><Plus :size="14" /></template>
          新建测试集
        </NButton>
      </template>
    </PageHeader>

    <div class="ap-surface">
      <EmptyState
        v-if="!loading && !loadError && suites.length === 0 && pagination.itemCount === 0"
        :icon="ListChecks"
        title="暂无测试集"
        description="将相关测试用例按执行顺序编排为测试集，即可一键在隔离子进程中运行并生成诊断报告。"
      >
        <template #actions>
          <NButton size="small" type="primary" @click="openCreateModal">
            <template #icon><Plus :size="14" /></template>
            新建测试集
          </NButton>
        </template>
      </EmptyState>

      <NDataTable
        v-else
        remote
        :columns="columns"
        :data="suites"
        :loading="loading"
        :pagination="pagination"
        :row-key="(row: TestSuiteRead) => row.id"
        :scroll-x="960"
        size="small"
        @update:page="handlePageChange"
        @update:page-size="handlePageSizeChange"
      />
    </div>

    <NModal
      v-model:show="modalVisible"
      preset="card"
      :title="isEditMode ? '拖拽编排测试集' : '新建测试集'"
      style="width: 920px; max-width: 96vw"
    >
      <NForm label-placement="top" size="small">
        <NFormItem label="测试集名称" required>
          <NInput v-model:value="suiteForm.name" placeholder="例如：电商下单回归套件" />
        </NFormItem>
        <div style="display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px">
          <NFormItem label="无状态独立用例并发度">
            <NInputNumber v-model:value="suiteForm.parallelism" :min="1" :max="20" style="width: 100%" />
          </NFormItem>
          <NFormItem label="前置认证/初始化测试集 (setup_suite_id)">
            <NSelect
              v-model:value="suiteForm.setup_suite_id"
              :options="setupSuiteOptions"
              :loading="setupSuitesLoading"
              clearable
              placeholder="可选：先执行前置 Suite"
            />
          </NFormItem>
          <NFormItem label="前置用例失败策略 (setup_failure_policy)">
            <NSelect
              v-model:value="suiteForm.setup_failure_policy"
              :options="setupFailurePolicyOptions"
            />
          </NFormItem>
          <NFormItem label="跨步保留服务端 Cookie (persist_cookies)">
            <NSwitch v-model:value="suiteForm.persist_cookies" />
          </NFormItem>
        </div>
        <NFormItem label="用例顺序与变量依赖校验">
          <SuiteCaseSorter
            v-model="suiteForm.case_ids"
            :project-id="pid"
            :selected-cases-map="referencedCasesMap"
            :loading-selected="hydratingCaseIds"
            :environments="environments"
            @cache-cases="mergeCasesIntoCache"
          />
        </NFormItem>
      </NForm>
      <template #footer>
        <NSpace justify="end">
          <NButton @click="modalVisible = false">取消</NButton>
          <NButton
            type="primary"
            :loading="saving"
            :disabled="hydratingCaseIds"
            @click="handleSaveSuite"
          >
            保存测试集
          </NButton>
        </NSpace>
      </template>
    </NModal>

    <NModal
      v-model:show="runModalVisible"
      preset="card"
      :title="`运行测试集 · ${targetRunSuite?.name ?? ''}`"
      style="width: 460px; max-width: 95vw"
    >
      <NForm label-placement="top">
        <NFormItem label="选择目标执行环境" required>
          <NSelect
            v-model:value="selectedEnvId"
            :options="envOptions"
            placeholder="请先在环境配置中创建环境"
          />
        </NFormItem>
        <NFormItem label="允许试跑待审核草稿用例（定时/Webhook 默认仅执行已通过用例）">
          <NSwitch v-model:value="includeDraft" />
        </NFormItem>
      </NForm>
      <template #footer>
        <NSpace justify="end">
          <NButton @click="runModalVisible = false">取消</NButton>
          <NButton
            type="primary"
            :loading="runningSuite"
            :disabled="!selectedEnvId"
            @click="handleTriggerRun"
          >
            <template #icon><Play :size="14" /></template>
            立即触发执行
          </NButton>
        </NSpace>
      </template>
    </NModal>
  </div>
</template>
