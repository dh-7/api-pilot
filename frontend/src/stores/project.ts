import { defineStore } from 'pinia';
import { computed, ref } from 'vue';
import { listProjects } from '@/api/projects';
import type { ProjectRead } from '@/api/types';

const ACTIVE_PROJECT_STORAGE_KEY = 'apipilot_active_project_id';

export const useProjectStore = defineStore('project', () => {
  const projects = ref<ProjectRead[]>([]);
  const loading = ref(false);
  const loadError = ref<string | null>(null);

  const storedId = Number(localStorage.getItem(ACTIVE_PROJECT_STORAGE_KEY));
  const activeProjectId = ref<number | null>(Number.isFinite(storedId) && storedId > 0 ? storedId : null);

  const activeProject = computed<ProjectRead | null>(() => {
    if (activeProjectId.value === null) {
      return null;
    }
    return projects.value.find((item) => item.id === activeProjectId.value) ?? null;
  });

  async function loadProjects(): Promise<void> {
    loading.value = true;
    loadError.value = null;
    try {
      projects.value = await listProjects();
    } catch (error) {
      loadError.value = error instanceof Error ? error.message : '加载项目列表失败';
    } finally {
      loading.value = false;
    }
  }

  function setActiveProjectId(pid: number | null): void {
    activeProjectId.value = pid;
    if (pid === null) {
      localStorage.removeItem(ACTIVE_PROJECT_STORAGE_KEY);
    } else {
      localStorage.setItem(ACTIVE_PROJECT_STORAGE_KEY, String(pid));
    }
  }

  return {
    projects,
    loading,
    loadError,
    activeProjectId,
    activeProject,
    loadProjects,
    setActiveProjectId,
  };
});
