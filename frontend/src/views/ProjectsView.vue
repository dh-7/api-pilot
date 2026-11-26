<script setup lang="ts">
import { computed, reactive, ref } from 'vue';
import { useRouter } from 'vue-router';
import {
  NAlert,
  NButton,
  NCard,
  NCheckbox,
  NEmpty,
  NForm,
  NFormItem,
  NGi,
  NGrid,
  NInput,
  NModal,
  NPopconfirm,
  NSpace,
  NSpin,
  NTag,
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
import { extractApiErrorMessage } from '@/api/client';
import type { ProjectBundleImportResult, ProjectRead } from '@/api/types';
import { useProjectStore } from '@/stores/project';
import { downloadTextFile, formatDateTime } from '@/utils/format';

const router = useRouter();
const message = useMessage();
const projectStore = useProjectStore();

const formModalVisible = ref(false);
const saving = ref(false);
const editingProjectId = ref<number | null>(null);
const projectForm = reactive({
  name: '',
  description: '',
});

const exportModalVisible = ref(false);
const exportingProject = ref<ProjectRead | null>(null);
const maskSecretsOnExport = ref(false);
const exporting = ref(false);

const importModalVisible = ref(false);
const importingBundle = ref(false);
const importSummary = ref<ProjectBundleImportResult | null>(null);

const isEditMode = computed(() => editingProjectId.value !== null);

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
  saving.value = true;
  try {
    const desc = projectForm.description.trim() || null;
    if (isEditMode.value && editingProjectId.value !== null) {
      await updateProject(editingProjectId.value, {
        name: projectForm.name.trim(),
        description: desc,
      });
      message.success('项目已更新');
      formModalVisible.value = false;
      await projectStore.loadProjects();
    } else {
      const created = await createProject({
        name: projectForm.name.trim(),
        description: desc,
      });
      message.success(`项目「${created.name}」已创建`);
      formModalVisible.value = false;
      await projectStore.loadProjects();
      enterProject(created.id);
    }
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    saving.value = false;
  }
}

async function handleDeleteProject(proj: ProjectRead): Promise<void> {
  try {
    await deleteProject(proj.id);
    if (projectStore.activeProjectId === proj.id) {
      projectStore.setActiveProjectId(null);
    }
    message.success(`已删除项目「${proj.name}」`);
    await projectStore.loadProjects();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  }
}

function openExportModal(proj: ProjectRead): void {
  exportingProject.value = proj;
  maskSecretsOnExport.value = false;
  exportModalVisible.value = true;
}

async function handleExportBundle(): Promise<void> {
  if (!exportingProject.value) {
    return;
  }
  exporting.value = true;
  try {
    const yamlContent = await exportProjectBundle(
      exportingProject.value.id,
      maskSecretsOnExport.value,
    );
    downloadTextFile(`project_${exportingProject.value.id}_bundle.yaml`, yamlContent);
    message.success('整项目 Bundle YAML 已导出');
    exportModalVisible.value = false;
  } catch (error) {
    message.error(extractApiErrorMessage(error));
  } finally {
    exporting.value = false;
  }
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
  importingBundle.value = true;
  try {
    const result = await importProjectBundle(rawFile);
    importSummary.value = result;
    message.success(`成功导入项目「${result.project_name}」`);
    await projectStore.loadProjects();
    options.onFinish();
  } catch (error) {
    message.error(extractApiErrorMessage(error));
    options.onError();
  } finally {
    importingBundle.value = false;
  }
}
</script>

<template>
  <NSpace vertical :size="16">
    <NCard title="项目广场">
      <template #header-extra>
        <NSpace :size="8">
          <NButton size="small" :loading="projectStore.loading" @click="projectStore.loadProjects()">
            <template #icon>
              <RefreshCw :size="14" />
            </template>
            刷新
          </NButton>
          <NButton size="small" @click="openImportModal">
            <template #icon>
              <Upload :size="14" />
            </template>
            导入 Bundle
          </NButton>
          <NButton size="small" type="primary" @click="openCreateModal">
            <template #icon>
              <Plus :size="14" />
            </template>
            新建项目
          </NButton>
        </NSpace>
      </template>

      <NAlert v-if="projectStore.loadError" type="error" style="margin-bottom: 16px">
        加载项目失败：{{ projectStore.loadError }}
      </NAlert>

      <NSpin :show="projectStore.loading">
        <NEmpty
          v-if="!projectStore.loading && projectStore.projects.length === 0"
          description="暂无项目，点击右上角「新建项目」或「导入 Bundle」开始使用。"
          style="padding: 36px 0"
        />

        <NGrid v-else cols="1 s:2 l:3" :x-gap="16" :y-gap="16" responsive="screen">
          <NGi v-for="proj in projectStore.projects" :key="proj.id">
            <NCard hoverable size="small" class="project-card">
              <template #header>
                <NSpace align="center" :size="8" style="cursor: pointer" @click="enterProject(proj.id)">
                  <FolderKanban :size="16" />
                  <span>{{ proj.name }}</span>
                </NSpace>
              </template>
              <template #header-extra>
                <NTag size="tiny" class="mono-text">#{{ proj.id }}</NTag>
              </template>

              <p class="project-desc" @click="enterProject(proj.id)">
                {{ proj.description || '暂无项目描述' }}
              </p>

              <template #footer>
                <div class="project-footer">
                  <span class="created-at mono-text">{{ formatDateTime(proj.created_at) }}</span>
                  <NSpace :size="4" align="center">
                    <NButton size="tiny" quaternary @click="openEditModal(proj)">
                      <template #icon><Pencil :size="12" /></template>
                    </NButton>
                    <NButton size="tiny" quaternary @click="openExportModal(proj)">
                      <template #icon><Download :size="12" /></template>
                    </NButton>
                    <NPopconfirm @positive-click="handleDeleteProject(proj)">
                      <template #trigger>
                        <NButton size="tiny" type="error" quaternary>
                          <template #icon><Trash2 :size="12" /></template>
                        </NButton>
                      </template>
                      确定删除项目「{{ proj.name }}」及其全部环境、接口、用例、测试集和磁盘 YAML 吗？
                    </NPopconfirm>
                    <NButton text type="primary" size="small" @click="enterProject(proj.id)">
                      进入
                      <template #icon>
                        <ArrowRight :size="14" />
                      </template>
                    </NButton>
                  </NSpace>
                </div>
              </template>
            </NCard>
          </NGi>
        </NGrid>
      </NSpin>
    </NCard>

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
  </NSpace>
</template>

<style scoped>
.project-card {
  transition: transform 0.16s ease, box-shadow 0.16s ease;
}

.project-card:hover {
  transform: translateY(-2px);
  box-shadow: var(--ap-shadow-hover);
}

.project-desc {
  margin: 0;
  min-height: 40px;
  font-size: 13px;
  opacity: 0.78;
  cursor: pointer;
}

.project-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.created-at {
  font-size: 12px;
  opacity: 0.65;
}
</style>
