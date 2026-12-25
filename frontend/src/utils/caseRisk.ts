import { ApiClientError } from '@/api/client';

export interface HighRiskReviewCaseItem {
  id: number;
  case_code: string;
  name: string;
  risk_reasons: string[];
}

export interface HighRiskReviewErrorDetail {
  code: 'HIGH_RISK_CASES_REQUIRE_ACK';
  message: string;
  high_risk_cases: HighRiskReviewCaseItem[];
}

export function extractHighRiskReviewDetail(error: unknown): HighRiskReviewErrorDetail | null {
  if (!(error instanceof ApiClientError) || error.status !== 409) {
    return null;
  }
  const raw = error.data;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return null;
  }
  const record = raw as Record<string, unknown>;
  if (record.code !== 'HIGH_RISK_CASES_REQUIRE_ACK') {
    return null;
  }
  const itemsRaw = Array.isArray(record.high_risk_cases) ? record.high_risk_cases : [];
  const high_risk_cases: HighRiskReviewCaseItem[] = itemsRaw
    .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === 'object'))
    .map((item) => ({
      id: Number(item.id ?? 0),
      case_code: String(item.case_code ?? ''),
      name: String(item.name ?? ''),
      risk_reasons: Array.isArray(item.risk_reasons)
        ? item.risk_reasons.map((r) => String(r))
        : [],
    }))
    .filter((item) => item.id > 0);
  return {
    code: 'HIGH_RISK_CASES_REQUIRE_ACK',
    message:
      typeof record.message === 'string' && record.message.trim()
        ? record.message
        : '所选待审批用例包含高危破坏性写操作，请确认风险后再继续。',
    high_risk_cases,
  };
}
