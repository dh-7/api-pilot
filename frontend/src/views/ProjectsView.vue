<script setup lang="ts">
import { computed, reactive, ref } from 'vue';
import { useRouter } from 'vue-router';
import {
  NAlert,
  NButton,
  NCheckbox,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NPopconfirm,
  NSpace,
  NSpin,
  NTag,
  NTooltip,
  NUpload,
  useMessage,
  type UploadCustomRequestOptions,
} from 'naive-ui';
import {
  ArrowRight,
  Download,
  FolderKanban,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Trash2,
  Upload,
} from 'lucide-vue-next';
import {
  createProject,
  deleteProject,
  exportProjectBundle,
  importProjectBundle,
  updateProject,
} from '@/api/projects';
import type { ProjectBundleImportResult, ProjectRead } from '@/api/types';
import EmptyState from '@/components/common/EmptyState.vue';
import PageHeader from '@/components/common/PageHeader.vue';
import { useAsyncAction } from '@/composables/useAsyncAction';
import { useProjectStore } from '@/stores/project';
import { downloadTextFile, formatDateTime } from '@/utils/format';

const router = useRouter();
const message = useMessage();
const { runAction } = useAsyncAction(message);
const projectStore = useProjectStore();

const searchKeyword = ref('');
const formModalVisible = ref(false);
const saving = ref(false);
const editingProjectId = ref<number | null>(null);
const projectForm = reactive({
  name: '',
  description: '',
});

const exportModalVisible = ref(false);
const exportingProject = ref<ProjectRead | null>(null);
const maskSecretsOnExport = ref(true);
const exporting = ref(false);

const importModalVisible = ref(false);
const importingBundle = ref(false);
const importSummary = ref<ProjectBundleImportResult | null>(null);

const isEditMode = computed(() => editingProjectId.value !== null);

const filteredProjects = computed(() => {
  const kw = searchKeyword.value.trim().toLowerCase();
  if (!kw) return projectStore.projects;
  return projectStore.projects.filter((proj) => {
    const text = `${proj.name} ${proj.description ?? ''} #${proj.id}`.toLowerCase();
    return text.includes(kw);
  });
});

function enterProject(pid: number): void {
  projectStore.setActiveProjectId(pid);
  void router.push(`/projects/${pid}/overview`);
}

function openCreateModal(): void {
  editingProjectId.value = null;
  projectForm.name = '';
  projectForm.description = '';
  formModalVisible.value = true;
}

function openEditModal(proj: ProjectRead): void {
  editingProjectId.value = proj.id;
  projectForm.name = proj.name;
  projectForm.description = proj.description ?? '';
  formModalVisible.value = true;
}

async function handleSaveProject(): Promise<void> {
  if (!projectForm.name.trim()) {
    message.warning('请输入项目名称');
    return;
  }
  await runAction(
    async () => {
      const payload = {
        name: projectForm.name.trim(),
        description: projectForm.description.trim() || null,
      };
      if (isEditMode.value && editingProjectId.value !== null) {
        await updateProject(editingProjectId.value, payload);
        message.success('项目已更新');
        formModalVisible.value = false;
        await projectStore.loadProjects();
      } else {
        const created = await createProject(payload);
        message.success(`项目「${created.name}」已创建`);
        formModalVisible.value = false;
        await projectStore.loadProjects();
        enterProject(created.id);
      }
    },
    { loadingRef: saving },
  );
}

async function handleDeleteProject(proj: ProjectRead): Promise<void> {
  await runAction(
    async () => {
      await deleteProject(proj.id);
      if (projectStore.activeProjectId === proj.id) {
        projectStore.setActiveProjectId(null);
      }
      await projectStore.loadProjects();
    },
    { successMessage: `已删除项目「${proj.name}」` },
  );
}

function openExportModal(proj: ProjectRead): void {
  exportingProject.value = proj;
  maskSecretsOnExport.value = true;
  exportModalVisible.value = true;
}

async function handleExportBundle(): Promise<void> {
  if (!exportingProject.value) return;
  await runAction(
    async () => {
      const yamlContent = await exportProjectBundle(
        exportingProject.value!.id,
        maskSecretsOnExport.value,
      );
      downloadTextFile(`project_${exportingProject.value!.id}_bundle.yaml`, yamlContent);
      exportModalVisible.value = false;
    },
    { loadingRef: exporting, successMessage: '整项目 Bundle YAML 已导出' },
  );
}

function openImportModal(): void {
  importSummary.value = null;
  importModalVisible.value = true;
}

async function handleBundleUpload(options: UploadCustomRequestOptions): Promise<void> {
  const rawFile = options.file.file;
  if (!rawFile) {
    options.onError();
    return;
  }
  const ok = await runAction(
    async () => {
      const result = await importProjectBundle(rawFile);
      importSummary.value = result;
      message.success(`成功导入项目「${result.project_name}」`);
      await projectStore.loadProjects();
      options.onFinish();
      return true;
    },
    { loadingRef: importingBundle },
  );
  if (!ok) options.onError();
}
</script>

<template>
  <div class="ap-page">
    <PageHeader
      title="项目广场"
      subtitle="按业务服务隔离接口契约、测试环境、用例库与回归记录，支持整项目 YAML Bundle 迁移。"
    >
      <template #title-extra>
        <NTag size="small" :bordered="false" class="mono-text">
          {{ projectStore.projects.length }} 个项目
        </NTag>
      </template>
      <template #actions>
        <NButton size="small" :loading="projectStore.loading" @click="projectStore.loadProjects()">
          <template #icon><RefreshCw :size="14" /></template>
          刷新
        </NButton>
        <NButton size="small" secondary @click="openImportModal">
          <template #icon><Upload :size="14" /></template>
          导入 Bundle
        </NButton>
        <NButton size="small" type="primary" @click="openCreateModal">
          <template #icon><Plus :size="14" /></template>
          新建项目
        </NButton>
      </template>
    </PageHeader>

    <NAlert v-if="projectStore.loadError" type="error">
      加载项目失败：{{ projectStore.loadError }}
    </NAlert>

    <div v-if="projectStore.projects.length > 0" class="projects-filter-bar">
      <NInput
        v-model:value="searchKeyword"
        clearable
        placeholder="按项目名称、描述或 #ID 搜索..."
        style="max-width: 320px"
      >
        <template #prefix>
          <Search :size="14" style="color: var(--ap-text-3)" />
        </template>
      </NInput>
      <span v-if="searchKeyword.trim()" class="projects-filter-count mono-text">
        匹配 {{ filteredProjects.length }} / {{ projectStore.projects.length }}
      </span>
    </div>

    <NSpin :show="projectStore.loading">
      <div v-if="!projectStore.loading && projectStore.projects.length === 0" class="ap-surface">
        <EmptyState
          :icon="FolderKanban"
          title="还没有测试项目"
          description="新建一个项目以导入 OpenAPI / HAR 契约并开始自动化测试，或直接导入团队分享的 YAML Bundle。"
        >
          <template #actions>
            <NButton type="primary" size="small" @click="openCreateModal">
              <template #icon><Plus :size="14" /></template>
              新建项目
            </NButton>
            <NButton size="small" secondary @click="openImportModal">
              <template #icon><Upload :size="14" /></template>
              导入 Bundle
            </NButton>
          </template>
        </EmptyState>
      </div>

      <div v-else-if="!projectStore.loading && filteredProjects.length === 0" class="ap-surface">
        <EmptyState
          compact
          :icon="Search"
          :title="`未找到匹配「${searchKeyword}」的项目`"
          description="请尝试更简短的关键词，或清空搜索条件查看全部项目。"
        >
          <template #actions>
            <NButton size="small" secondary @click="searchKeyword = ''">清空搜索</NButton>
          </template>
        </EmptyState>
      </div>

      <div v-else class="projects-grid">
        <article
          v-for="proj in filteredProjects"
          :key="proj.id"
          class="project-card"
          tabindex="0"
          role="button"
          :aria-label="`进入项目 ${proj.name}`"
          @click="enterProject(proj.id)"
          @keyup.enter.self="enterProject(proj.id)"
        >
          <div class="project-card-head">
            <div class="project-card-title-wrap">
              <span class="project-icon">
                <FolderKanban :size="15" />
              </span>
              <h2 class="project-name">{{ proj.name }}</h2>
            </div>
            <span class="project-id mono-text">#{{ proj.id }}</span>
          </div>

          <p class="project-desc">
            {{ proj.description || '暂无项目描述，可点击编辑补充目标服务范围。' }}
          </p>

          <div class="project-footer" @click.stop>
            <span class="created-at mono-text">{{ formatDateTime(proj.created_at) }}</span>
            <NSpace :size="2" align="center">
              <NTooltip trigger="hover">
                <template #trigger>
                  <NButton
                    size="tiny"
                    quaternary
                    aria-label="编辑项目"
                    @click="openEditModal(proj)"
                  >
                    <template #icon><Pencil :size="13" /></template>
                  </NButton>
                </template>
                编辑项目信息
              </NTooltip>

              <NTooltip trigger="hover">
                <template #trigger>
                  <NButton
                    size="tiny"
                    quaternary
                    aria-label="导出 Bundle"
                    @click="openExportModal(proj)"
                  >
                    <template #icon><Download :size="13" /></template>
                  </NButton>
                </template>
                导出整项目 YAML Bundle
              </NTooltip>

              <NPopconfirm @positive-click="handleDeleteProject(proj)">
                <template #trigger>
                  <NButton
                    size="tiny"
                    type="error"
                    quaternary
                    aria-label="删除项目"
                    title="删除项目"
                  >
                    <template #icon><Trash2 :size="13" /></template>
                  </NButton>
                </template>
                确定删除项目「{{ proj.name }}」及其全部环境、接口、用例、测试集和磁盘 YAML 吗？
              </NPopconfirm>

              <NButton
                text
                type="primary"
                size="small"
                class="project-enter-btn"
                @click="enterProject(proj.id)"
              >
                进入
                <template #icon><ArrowRight :size="14" /></template>
              </NButton>
            </NSpace>
          </div>
        </article>
      </div>
    </NSpin>

    <NModal
      v-model:show="formModalVisible"
      preset="card"
      :title="isEditMode ? '编辑项目' : '新建项目'"
      style="width: 480px; max-width: 95vw"
    >
      <NForm label-placement="top">
        <NFormItem label="项目名称" required>
          <NInput v-model:value="projectForm.name" placeholder="例如：电商平台接口测试" />
        </NFormItem>
        <NFormItem label="项目描述">
          <NInput
            v-model:value="projectForm.description"
            type="textarea"
            :rows="3"
            placeholder="可选描述项目范围与目标服务"
          />
        </NFormItem>
      </NForm>
      <template #footer>
        <NSpace justify="end">
          <NButton @click="formModalVisible = false">取消</NButton>
          <NButton type="primary" :loading="saving" @click="handleSaveProject">
            {{ isEditMode ? '保存修改' : '创建并进入' }}
          </NButton>
        </NSpace>
      </template>
    </NModal>

    <NModal
      v-model:show="exportModalVisible"
      preset="card"
      title="导出整项目 YAML Bundle"
      style="width: 440px; max-width: 95vw"
    >
      <NSpace vertical :size="12">
        <div>
          将导出项目 <strong>{{ exportingProject?.name }}</strong> 的环境、DDT 数据文件、测试用例与测试集配置。
        </div>
        <NCheckbox v-model:checked="maskSecretsOnExport">
          对环境中包含 token / secret / password / key 的变量值执行脱敏（推荐用于分享）
        </NCheckbox>
      </NSpace>
      <template #footer>
        <NSpace justify="end">
          <NButton @click="exportModalVisible = false">取消</NButton>
          <NButton type="primary" :loading="exporting" @click="handleExportBundle">下载 YAML</NButton>
        </NSpace>
      </template>
    </NModal>

    <NModal
      v-model:show="importModalVisible"
      preset="card"
      title="导入整项目 YAML Bundle"
      style="width: 500px; max-width: 95vw"
    >
      <NSpace vertical :size="14">
        <NUpload
          accept=".yaml,.yml"
          :show-file-list="false"
          :custom-request="handleBundleUpload"
          :disabled="importingBundle"
        >
          <NButton type="primary" :loading="importingBundle">
            <template #icon><Upload :size="14" /></template>
            选择并上传 Bundle YAML 文件
          </NButton>
        </NUpload>

        <NAlert v-if="importSummary" type="success" title="导入成功">
          项目「{{ importSummary.project_name }}」(#{{ importSummary.project_id }}) 已新建：
          环境 {{ importSummary.environments_imported }} 个、数据文件
          {{ importSummary.data_files_imported }} 个、用例 {{ importSummary.cases_imported }} 条、测试集
          {{ importSummary.suites_imported }} 个。
          <div style="margin-top: 8px">
            <NButton size="tiny" type="primary" @click="enterProject(importSummary.project_id)">
              立即进入新项目
            </NButton>
          </div>
        </NAlert>
      </NSpace>
    </NModal>
  </div>
</template>

<style scoped>
.projects-filter-bar {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}

.projects-filter-count {
  font-size: 12px;
  color: var(--ap-text-3);
}

.projects-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(310px, 1fr));
  gap: 14px;
}

.project-card {
  display: flex;
  flex-direction: column;
  padding: 16px 18px 14px;
  border-radius: var(--ap-radius-lg);
  background: var(--ap-bg-surface);
  border: 1px solid var(--ap-border);
  box-shadow: var(--ap-shadow-sm);
  cursor: pointer;
  transition:
    border-color var(--ap-duration-fast) var(--ap-ease),
    box-shadow var(--ap-duration-fast) var(--ap-ease);
}

.project-card:hover {
  border-color: var(--ap-accent);
  box-shadow: var(--ap-shadow-hover);
}

.project-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 10px;
}

.project-card-title-wrap {
  display: flex;
  align-items: center;
  gap: 9px;
  min-width: 0;
}

.project-icon {
  width: 28px;
  height: 28px;
  border-radius: var(--ap-radius-md);
  background: var(--ap-accent-soft);
  color: var(--ap-accent);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.project-name {
  margin: 0;
  font-size: 15px;
  font-weight: 600;
  color: var(--ap-text-1);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.project-id {
  font-size: 11.5px;
  padding: 2px 6px;
  border-radius: var(--ap-radius-sm);
  background: var(--ap-bg-subtle);
  color: var(--ap-text-3);
  flex-shrink: 0;
}

.project-desc {
  margin: 0 0 14px;
  min-height: 40px;
  font-size: 13px;
  line-height: 1.55;
  color: var(--ap-text-2);
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
}

.project-footer {
  margin-top: auto;
  padding-top: 12px;
  border-top: 1px solid var(--ap-border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.created-at {
  font-size: 11.5px;
  color: var(--ap-text-3);
}

.project-enter-btn {
  margin-left: 4px;
  font-weight: 500;
}
</style>
