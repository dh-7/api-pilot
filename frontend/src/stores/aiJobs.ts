import { computed, ref } from 'vue';
import { defineStore } from 'pinia';
import { ApiClientError } from '@/api/client';
import {
  cancelAiJob,
  listProjectAiJobs,
  submitBatchEndpointsGenerationAsync,
  submitEndpointGenerationAsync,
  submitFlowGenerationAsync,
} from '@/api/aiJobs';
import { createRepairProposalAsync } from '@/api/repairs';
import type {
  AiGenerationJobRead,
  AiJobStatus,
  BatchGenerateEndpointsRequest,
  GenerateCasesRequest,
  GenerateFlowRequest,
} from '@/api/types';

const ACTIVE_STATUSES = new Set<AiJobStatus>(['pending', 'running']);
const POLL_BACKOFF_MS = [1500, 3000, 6000, 12000, 30000] as const;
const MAX_CONSECUTIVE_POLL_FAILURES = 5;

export function isAiJobActive(status: AiJobStatus): boolean {
  return ACTIVE_STATUSES.has(status);
}

export const useAiJobsStore = defineStore('aiJobs', () => {
  const activeProjectId = ref<number | null>(null);
  const jobs = ref<AiGenerationJobRead[]>([]);
  const loading = ref(false);
  const drawerOpen = ref(false);
  const unreadDoneCount = ref(0);
  const lastCompletedStamp = ref(0);
  const lastDiagnoseCompletedStamp = ref(0);
  const lastRepairCompletedStamp = ref(0);
  const lastCompletedRepairJob = ref<AiGenerationJobRead | null>(null);
  const pollError = ref<string | null>(null);
  const initialDiscoveryDone = ref(false);

  let generationSeq = 0;
  let pollTimer: ReturnType<typeof setTimeout> | null = null;
  let inFlight = false;
  let authStopped = false;
  let consecutiveFailures = 0;
  let visibilityListenerBound = false;

  const activeJobs = computed(() => jobs.value.filter((j) => isAiJobActive(j.status)));
  const activeCount = computed(() => activeJobs.value.length);
  const badgeCount = computed(() => activeCount.value + unreadDoneCount.value);

  function stopPolling(): void {
    if (pollTimer !== null) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
  }

  function resetPollCircuit(): void {
    authStopped = false;
    consecutiveFailures = 0;
    pollError.value = null;
  }

  function nextBackoffDelayMs(): number {
    const idx = Math.min(consecutiveFailures, POLL_BACKOFF_MS.length - 1);
    return POLL_BACKOFF_MS[idx] ?? 30000;
  }

  function handleVisibilityChange(): void {
    if (typeof document === 'undefined') return;
    if (document.visibilityState === 'hidden') {
      stopPolling();
    } else if (
      activeProjectId.value &&
      (activeCount.value > 0 || !initialDiscoveryDone.value) &&
      !authStopped &&
      !pollError.value
    ) {
      void refreshJobs();
      ensurePolling();
    }
  }

  function bindVisibilityListener(): void {
    if (visibilityListenerBound || typeof document === 'undefined') return;
    document.addEventListener('visibilitychange', handleVisibilityChange);
    visibilityListenerBound = true;
  }

  function scheduleNextPoll(delayMs: number): void {
    bindVisibilityListener();
    if (typeof document !== 'undefined' && document.visibilityState === 'hidden') {
      return;
    }
    if (
      (activeCount.value <= 0 && initialDiscoveryDone.value) ||
      !activeProjectId.value ||
      authStopped ||
      pollError.value
    ) {
      stopPolling();
      return;
    }
    if (pollTimer !== null) return;
    pollTimer = setTimeout(() => {
      pollTimer = null;
      if (
        (activeCount.value <= 0 && initialDiscoveryDone.value) ||
        !activeProjectId.value ||
        authStopped ||
        pollError.value
      ) {
        return;
      }
      void refreshJobs();
    }, delayMs);
  }

  function ensurePolling(): void {
    scheduleNextPoll(nextBackoffDelayMs());
  }

  function mergeJobsSnapshot(incoming: AiGenerationJobRead[]): void {
    const prevActiveIds = new Set(jobs.value.filter((j) => isAiJobActive(j.status)).map((j) => j.id));
    let newlyFinished = 0;
    let newlySaved = 0;
    let newlyDiagnosed = 0;
    let latestRepairDone: AiGenerationJobRead | null = null;
    for (const item of incoming) {
      if (prevActiveIds.has(item.id) && !isAiJobActive(item.status)) {
        newlyFinished += 1;
        if ((item.result_summary?.saved_case_ids?.length ?? 0) > 0) {
          newlySaved += 1;
        }
        if (item.job_type === 'diagnose_run') {
          newlyDiagnosed += 1;
        }
        if (item.job_type === 'repair_proposal') {
          latestRepairDone = item;
        }
      }
    }
    jobs.value = incoming;
    if (newlyFinished > 0 && !drawerOpen.value) {
      unreadDoneCount.value += newlyFinished;
    }
    if (newlySaved > 0) {
      lastCompletedStamp.value = Date.now();
    }
    if (newlyDiagnosed > 0) {
      lastDiagnoseCompletedStamp.value = Date.now();
    }
    if (latestRepairDone !== null) {
      lastCompletedRepairJob.value = latestRepairDone;
      lastRepairCompletedStamp.value = Date.now();
    }
    if (activeCount.value > 0) {
      ensurePolling();
    } else {
      stopPolling();
    }
  }

  function upsertJob(job: AiGenerationJobRead): void {
    if (activeProjectId.value !== null && job.project_id !== activeProjectId.value) {
      return;
    }
    const idx = jobs.value.findIndex((j) => j.id === job.id);
    const next = [...jobs.value];
    if (idx >= 0) {
      next[idx] = job;
    } else {
      next.unshift(job);
    }
    mergeJobsSnapshot(next);
  }

  async function refreshJobs(): Promise<void> {
    const pid = activeProjectId.value;
    if (!pid || inFlight) return;
    const reqSeq = generationSeq;
    const isInitial = jobs.value.length === 0;
    inFlight = true;
    if (isInitial) loading.value = true;
    try {
      const list = await listProjectAiJobs(pid, { limit: 30, offset: 0 });
      if (reqSeq !== generationSeq || activeProjectId.value !== pid) {
        return;
      }
      resetPollCircuit();
      initialDiscoveryDone.value = true;
      mergeJobsSnapshot(list);
    } catch (err) {
      if (reqSeq !== generationSeq || activeProjectId.value !== pid) {
        return;
      }
      const statusCode =
        err instanceof ApiClientError
          ? err.status
          : (err as { response?: { status?: number } } | null | undefined)?.response?.status;
      if (statusCode === 401 || statusCode === 403 || statusCode === 404) {
        authStopped = true;
        stopPolling();
      } else {
        consecutiveFailures += 1;
        stopPolling();
        if (consecutiveFailures >= MAX_CONSECUTIVE_POLL_FAILURES) {
          pollError.value = '后台任务状态同步连续失败，已暂停自动轮询';
        }
      }
    } finally {
      if (reqSeq === generationSeq) {
        inFlight = false;
        if (isInitial) {
          loading.value = false;
        }
        const discoveryRetryPending =
          !initialDiscoveryDone.value && consecutiveFailures < MAX_CONSECUTIVE_POLL_FAILURES;
        if (
          activeProjectId.value === pid &&
          (activeCount.value > 0 || discoveryRetryPending) &&
          !authStopped &&
          !pollError.value &&
          pollTimer === null
        ) {
          scheduleNextPoll(nextBackoffDelayMs());
        }
      }
    }
  }

  function bindProject(projectId: number | null): void {
    const normalized = projectId && Number.isInteger(projectId) && projectId > 0 ? projectId : null;
    if (normalized === activeProjectId.value) {
      return;
    }
    generationSeq += 1;
    inFlight = false;
    stopPolling();
    resetPollCircuit();
    initialDiscoveryDone.value = false;
    activeProjectId.value = normalized;
    jobs.value = [];
    unreadDoneCount.value = 0;
    if (normalized !== null) {
      void refreshJobs();
    }
  }

  function clear(): void {
    generationSeq += 1;
    inFlight = false;
    stopPolling();
    resetPollCircuit();
    initialDiscoveryDone.value = false;
    activeProjectId.value = null;
    jobs.value = [];
    unreadDoneCount.value = 0;
    drawerOpen.value = false;
  }

  function openDrawer(): void {
    drawerOpen.value = true;
    unreadDoneCount.value = 0;
    resetPollCircuit();
    if (activeProjectId.value) {
      void refreshJobs();
    }
  }

  function closeDrawer(): void {
    drawerOpen.value = false;
  }

  async function submitEndpointJob(
    endpointId: number,
    payload: GenerateCasesRequest,
  ): Promise<AiGenerationJobRead> {
    resetPollCircuit();
    const job = await submitEndpointGenerationAsync(endpointId, payload);
    if (activeProjectId.value === null) {
      activeProjectId.value = job.project_id;
    }
    upsertJob(job);
    openDrawer();
    return job;
  }

  async function submitFlowJob(
    projectId: number,
    payload: GenerateFlowRequest,
  ): Promise<AiGenerationJobRead> {
    resetPollCircuit();
    const job = await submitFlowGenerationAsync(projectId, payload);
    if (activeProjectId.value === null) {
      activeProjectId.value = job.project_id;
    }
    upsertJob(job);
    openDrawer();
    return job;
  }

  async function submitBatchJob(
    projectId: number,
    payload: BatchGenerateEndpointsRequest,
  ): Promise<AiGenerationJobRead> {
    resetPollCircuit();
    const job = await submitBatchEndpointsGenerationAsync(projectId, payload);
    if (activeProjectId.value === null) {
      activeProjectId.value = job.project_id;
    }
    upsertJob(job);
    openDrawer();
    return job;
  }

  async function submitRepairProposalJob(
    caseResultId: number,
    payload: { llm_config_id?: number | null } = {},
    options: { openDrawer?: boolean } = {},
  ): Promise<AiGenerationJobRead> {
    resetPollCircuit();
    const job = await createRepairProposalAsync(caseResultId, payload);
    if (activeProjectId.value === null) {
      activeProjectId.value = job.project_id;
    }
    upsertJob(job);
    if (options.openDrawer) {
      openDrawer();
    }
    return job;
  }

  async function cancelJob(jobId: number): Promise<AiGenerationJobRead> {
    const updated = await cancelAiJob(jobId);
    upsertJob(updated);
    return updated;
  }

  return {
    activeProjectId,
    jobs,
    loading,
    drawerOpen,
    unreadDoneCount,
    lastCompletedStamp,
    lastDiagnoseCompletedStamp,
    lastRepairCompletedStamp,
    lastCompletedRepairJob,
    pollError,
    initialDiscoveryDone,
    activeJobs,
    activeCount,
    badgeCount,
    bindProject,
    clear,
    openDrawer,
    closeDrawer,
    refreshJobs,
    upsertJob,
    submitEndpointJob,
    submitFlowJob,
    submitBatchJob,
    submitRepairProposalJob,
    cancelJob,
  };
});
