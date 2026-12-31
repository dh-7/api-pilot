import type {
  DraftTriageItem,
  DraftTriageResponse,
  TriageBucket,
  TriageTrialStatus,
} from '@/api/types';

export type TriageBucketFilter = 'all' | TriageBucket;

export function filterTriageItems(
  items: DraftTriageItem[],
  filter: TriageBucketFilter,
): DraftTriageItem[] {
  if (filter === 'all') return items;
  return items.filter((item) => item.bucket === filter);
}

/**
 * 严格收集「低风险 + 试跑全过 + 无严重告警 + 尚未通过」的一键批准用例 ID。
 * R1~R3 高危用例永不进入此集合。
 */
export function collectApprovableSafeCaseIds(resp: DraftTriageResponse | null): number[] {
  if (!resp) return [];
  const ids: number[] = [];
  const seen = new Set<number>();
  for (const item of resp.items) {
    if (
      item.bucket === 'ready_to_approve' &&
      item.risk_level !== 'high' &&
      item.review_status !== 'approved' &&
      item.trial_status === 'passed' &&
      !(item.quality_warnings ?? []).some((warning) => warning.severity === 'severe') &&
      !seen.has(item.case_id)
    ) {
      seen.add(item.case_id);
      ids.push(item.case_id);
    }
  }
  return ids;
}

export function getTriageBucketLabel(bucket: TriageBucket): string {
  if (bucket === 'ready_to_approve') return '安全可批准';
  if (bucket === 'needs_review') return '需重点核查';
  return '高危人工确认';
}

export function getTriageBucketTagType(bucket: TriageBucket): 'success' | 'warning' | 'error' {
  if (bucket === 'ready_to_approve') return 'success';
  if (bucket === 'needs_review') return 'warning';
  return 'error';
}

export function getTrialStatusLabel(status: TriageTrialStatus): string {
  if (status === 'passed') return '试跑通过';
  if (status === 'failed') return '试跑失败';
  if (status === 'error') return '执行异常';
  if (status === 'skipped') return '已跳过';
  return '未执行';
}

export function getTrialStatusTagType(
  status: TriageTrialStatus,
): 'success' | 'error' | 'warning' | 'default' {
  if (status === 'passed') return 'success';
  if (status === 'failed' || status === 'error') return 'error';
  if (status === 'skipped') return 'warning';
  return 'default';
}
