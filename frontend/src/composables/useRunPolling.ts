import { computed, onScopeDispose, ref, watch, type Ref } from 'vue';
import { ApiClientError } from '@/api/client';
import { getRunDetail } from '@/api/runs';
import type { TestRunDetailRead } from '@/api/types';

const ACTIVE_POLL_INTERVAL_MS = 1500;
const MAX_CONSECUTIVE_ERRORS = 5;
const MAX_BACKOFF_MS = 12000;
const NON_RETRYABLE_STATUSES = new Set([401, 403, 404]);

function isActiveStatus(status: string | undefined): boolean {
  return status === 'pending' || status === 'running';
}

function resolveNextPollDelay(status: string | undefined): number | false {
  if (isActiveStatus(status)) {
    return ACTIVE_POLL_INTERVAL_MS;
  }
  return false;
}

/** 轻量级原生运行详情轮询器：活跃态每 1.5s 刷新，瞬时故障退避重试，终态/权限异常停表，切 ID 防竞态。 */
export function useRunPolling(runId: Ref<number>) {
  const data = ref<TestRunDetailRead | undefined>(undefined);
  const error = ref<unknown>(null);
  const isFetching = ref(false);
  const pollingActive = ref(false);
  const enabled = computed(() => Number.isInteger(runId.value) && runId.value > 0);
  const isLoading = computed(() => enabled.value && isFetching.value && data.value === undefined);
  const isPolling = computed(() => pollingActive.value && isActiveStatus(data.value?.status));

  let timer: ReturnType<typeof setTimeout> | null = null;
  let seq = 0;
  let consecutiveErrors = 0;
  let disposed = false;

  function clearTimer(): void {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
  }

  async function refetch(): Promise<void> {
    clearTimer();
    const targetId = runId.value;
    if (disposed || !Number.isInteger(targetId) || targetId <= 0) {
      return;
    }
    const reqId = ++seq;
    isFetching.value = true;
    try {
      const detail = await getRunDetail(targetId, { includeResults: false });
      if (disposed || reqId !== seq) return;
      consecutiveErrors = 0;
      data.value = detail;
      error.value = null;
      const delay = resolveNextPollDelay(detail.status);
      if (delay !== false) {
        pollingActive.value = true;
        timer = setTimeout(() => {
          void refetch();
        }, delay);
      } else {
        pollingActive.value = false;
      }
    } catch (err) {
      if (disposed || reqId !== seq) return;
      error.value = err;
      const nonRetryable =
        err instanceof ApiClientError && NON_RETRYABLE_STATUSES.has(err.status);
      if (
        !nonRetryable &&
        isActiveStatus(data.value?.status) &&
        consecutiveErrors < MAX_CONSECUTIVE_ERRORS
      ) {
        consecutiveErrors += 1;
        pollingActive.value = true;
        const backoffDelay = Math.min(
          ACTIVE_POLL_INTERVAL_MS * 2 ** (consecutiveErrors - 1),
          MAX_BACKOFF_MS,
        );
        timer = setTimeout(() => {
          void refetch();
        }, backoffDelay);
      } else {
        pollingActive.value = false;
      }
    } finally {
      if (!disposed && reqId === seq) {
        isFetching.value = false;
      }
    }
  }

  watch(
    runId,
    () => {
      clearTimer();
      seq += 1;
      consecutiveErrors = 0;
      pollingActive.value = false;
      data.value = undefined;
      error.value = null;
      isFetching.value = false;
      if (enabled.value) {
        void refetch();
      }
    },
    { immediate: true },
  );

  onScopeDispose(() => {
    disposed = true;
    pollingActive.value = false;
    clearTimer();
  });

  return { data, isLoading, isFetching, isPolling, error, refetch };
}
