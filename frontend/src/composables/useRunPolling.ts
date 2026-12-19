import { computed, type Ref } from 'vue';
import { useQuery } from '@tanstack/vue-query';
import { getRunDetail } from '@/api/runs';
import type { TestRunDetailRead } from '@/api/types';

export function useRunPolling(runId: Ref<number>) {
  const enabled = computed(() => Number.isInteger(runId.value) && runId.value > 0);

  const query = useQuery<TestRunDetailRead>({
    queryKey: computed(() => ['run-detail', runId.value]),
    queryFn: () => getRunDetail(runId.value, { includeResults: false }),
    enabled,
    refetchInterval: (q) => {
      const status = q.state.data?.status;
      if (status === 'pending' || status === 'running') {
        return 1500;
      }
      return false;
    },
    refetchOnWindowFocus: false,
  });

  const isPolling = computed(() => {
    const status = query.data.value?.status;
    return status === 'pending' || status === 'running';
  });

  return {
    ...query,
    isPolling,
  };
}
