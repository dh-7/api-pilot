<script setup lang="ts">
import { computed, h, onMounted, reactive, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import {
  NButton,
  NCard,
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
  NUpload,
  useMessage,
  type DataTableColumns,
  type SelectOption,
  type UploadCustomRequestOptions,
} from 'naive-ui';
import { Download, Play, Plus, RefreshCw, Upload } from 'lucide-vue-next';
import { listCasesByIds } from '@/api/cases';
import { useAsyncAction } from '@/composables/useAsyncAction';
import { useTablePage } from '@/composables/useTablePage';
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
import type { EnvironmentRead, SetupFailurePolicy, TestCaseRead, TestSuiteRead } from '@/api/types';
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
const hydratingCaseIds = ref(false);
const environments = ref<EnvironmentRead[]>([]);

const { pagination, loading, offset, bindHandlers } = useTablePage();
const { runAction } = useAsyncAction(message);

const modalVisible = ref(false);
const saving = ref(false);
const editingSuiteId = ref<number | null>(null);
const suiteForm = reactive({
  name: '',
  case_ids: [] as number[],
  setup_suite_id: null as number | null,
  persist_cookies: false,
  setup_failure_policy: 'fail_fast' as SetupFailurePolicy,
  parallelism: 1,
});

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

async function hydrateCaseIds(ids: number[]): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) {
    return;
  }
  const missing = Array.from(
    new Set(
      ids.filter(
        (id) => Number.isInteger(id) && id > 0 && referencedCasesMap.value[id] === undefined,
      ),
    ),
  );
  if (missing.length === 0) {
    return;
  }
  const targetPid = pid.value;
  hydratingCaseIds.value = true;
  try {
    const fetched = await listCasesByIds(targetPid, missing);
    if (pid.value === targetPid) {
      mergeCasesIntoCache(fetched);
    }
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    if (pid.value === targetPid) {
      hydratingCaseIds.value = false;
    }
  }
}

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

async function loadSuitesPageOnly(): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) return;
  await runAction(
    async () => {
      const suiteRes = await listSuitesPaged(pid.value, { limit: pagination.pageSize, offset: offset() });
      suites.value = suiteRes.items;
      pagination.itemCount = suiteRes.total;
      await hydrateCaseIds(suiteRes.items.flatMap((s) => s.case_ids));
    },
    { loadingRef: loading },
  );
}

async function loadAll(): Promise<void> {
  if (!Number.isInteger(pid.value) || pid.value <= 0) return;
  await runAction(
    async () => {
      const [suiteRes, envRes] = await Promise.all([
        listSuitesPaged(pid.value, { limit: pagination.pageSize, offset: offset() }),
        listEnvironments(pid.value),
      ]);
      suites.value = suiteRes.items;
      pagination.itemCount = suiteRes.total;
      environments.value = envRes;
      await hydrateCaseIds(suiteRes.items.flatMap((s) => s.case_ids));
    },
    { loadingRef: loading },
  );
}

const { handlePageChange, handlePageSizeChange } = bindHandlers(loadSuitesPageOnly);

function openCreateModal(): void {
  editingSuiteId.value = null;
  suiteForm.name = '';
  suiteForm.case_ids = [];
  suiteForm.setup_suite_id = null;
  suiteForm.persist_cookies = false;
  suiteForm.setup_failure_policy = 'fail_fast';
  suiteForm.parallelism = 1;
  modalVisible.value = true;
  void ensureSetupSuitesLoaded(null);
}

function openEditModal(row: TestSuiteRead): void {
  editingSuiteId.value = row.id;
  suiteForm.name = row.name;
  suiteForm.case_ids = [...row.case_ids];
  suiteForm.setup_suite_id = row.setup_suite_id ?? null;
  suiteForm.persist_cookies = row.persist_cookies ?? false;
  suiteForm.setup_failure_policy = row.setup_failure_policy ?? 'fail_fast';
  suiteForm.parallelism = row.parallelism ?? 1;
  modalVisible.value = true;
  void ensureSetupSuitesLoaded(row.setup_suite_id ?? null);
  void hydrateCaseIds(suiteForm.case_ids);
}

async function handleSaveSuite(): Promise<void> {
  if (!suiteForm.name.trim()) {
    message.warning('请输入测试集名称');
    return;
  }
  saving.value = true;
  try {
    if (isEditMode.value && editingSuiteId.value !== null) {
      await updateSuite(editingSuiteId.value, {
        name: suiteForm.name.trim(),
        case_ids: suiteForm.case_ids,
        setup_suite_id: suiteForm.setup_suite_id,
        persist_cookies: suiteForm.persist_cookies,
        setup_failure_policy: suiteForm.setup_failure_policy,
        parallelism: suiteForm.parallelism,
      });
      message.success('测试集已更新');
    } else {
      await createSuite(pid.value, {
        name: suiteForm.name.trim(),
        case_ids: suiteForm.case_ids,
        setup_suite_id: suiteForm.setup_suite_id,
        persist_cookies: suiteForm.persist_cookies,
        setup_failure_policy: suiteForm.setup_failure_policy,
        parallelism: suiteForm.parallelism,
      });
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
        return h('span', { style: { opacity: '0.5' } }, '空测试集');
      }
      return h(
        NSpace,
        { size: 4, wrap: true },
        () =>
          row.case_ids.map((cid, idx) => {
            const c = referencedCasesMap.value[cid];
            const label = c ? `${idx + 1}. ${c.case_code || c.name}` : `${idx + 1}. #${cid}`;
            return h(NTag, { size: 'tiny', class: 'mono-text' }, () => label);
          }),
      );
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
    fixed: 'right',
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
  <NSpace vertical :size="16">
    <NCard title="测试集编排与运行" :header-style="{ flexWrap: 'wrap', gap: '8px' }">
      <template #header-extra>
        <NSpace :size="8" wrap>
          <NButton size="small" @click="handleExportSuitesYaml">
            <template #icon><Download :size="14" /></template>
            导出 YAML
          </NButton>
          <NUpload accept=".yaml,.yml" :show-file-list="false" :custom-request="handleImportSuitesYaml">
            <NButton size="small">
              <template #icon><Upload :size="14" /></template>
              导入 YAML
            </NButton>
          </NUpload>
          <NButton size="small" :loading="loading" @click="loadAll">
            <template #icon><RefreshCw :size="14" /></template>
            刷新
          </NButton>
          <NButton size="small" type="primary" @click="openCreateModal">
            <template #icon><Plus :size="14" /></template>
            新建测试集
          </NButton>
        </NSpace>
      </template>

      <NDataTable
        remote
        :columns="columns"
        :data="suites"
        :loading="loading"
        :pagination="pagination"
        :row-key="(row: TestSuiteRead) => row.id"
        :scroll-x="960"
        @update:page="handlePageChange"
        @update:page-size="handlePageSizeChange"
      />
    </NCard>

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
  </NSpace>
</template>
