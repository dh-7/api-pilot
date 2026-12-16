import { defineStore } from 'pinia';
import { computed, ref } from 'vue';
import { listProjects } from '@/api/projects';
import type { ProjectRead } from '@/api/types';

const ACTIVE_PROJECT_STORAGE_KEY = 'apipilot_active_project_id';

function resolveSafeStorage(): Storage | null {
  if (typeof window !== 'undefined' && window.localStorage) {
    return window.localStorage;
  }
  if (typeof globalThis.localStorage !== 'undefined') {
    return globalThis.localStorage;
  }
  return null;
}

export const useProjectStore = defineStore('project', () => {
  const projects = ref<ProjectRead[]>([]);
  const loading = ref(false);
  const loadError = ref<string | null>(null);

  const rawStored = resolveSafeStorage()?.getItem(ACTIVE_PROJECT_STORAGE_KEY) ?? null;
  const storedId = rawStored ? Number(rawStored) : NaN;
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
    const storage = resolveSafeStorage();
    if (!storage) {
      return;
    }
    if (pid === null) {
      storage.removeItem(ACTIVE_PROJECT_STORAGE_KEY);
    } else {
      storage.setItem(ACTIVE_PROJECT_STORAGE_KEY, String(pid));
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
