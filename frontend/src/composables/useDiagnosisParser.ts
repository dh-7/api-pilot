import { computed, type Ref } from 'vue';
import { formatJsonPretty } from '@/utils/format';

export interface ParsedDiagnosis {
  isStructured: boolean;
  category: string | null;
  confidence: number | null;
  isRepairable: boolean;
  rootCause: string;
  evidence: string;
  suggestion: string;
  rawText: string;
}

const CATEGORY_LABELS: Record<string, string> = {
  real_bug: '真实服务端缺陷',
  outdated_case: '过时测试用例',
  invalid_test_data: '测试数据异常',
  env_issue: '环境配置问题',
  network_error: '网络/超时故障',
  contract_change: 'OpenAPI 契约漂移',
  indeterminate: '无法判定',
};

export function formatDiagnosisCategoryLabel(category: string | null | undefined): string {
  if (!category) return '未分类';
  return CATEGORY_LABELS[category] ?? category;
}

export function getDiagnosisCategoryTagType(
  category: string | null | undefined,
): 'error' | 'warning' | 'info' | 'default' {
  if (category === 'real_bug') return 'error';
  if (category === 'contract_change' || category === 'outdated_case' || category === 'invalid_test_data') {
    return 'warning';
  }
  if (category === 'env_issue' || category === 'network_error') return 'info';
  return 'default';
}

function stripMarkdownFences(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith('```') && trimmed.endsWith('```')) {
    const lines = trimmed.split(/\r?\n/);
    if (lines.length >= 3) {
      return lines.slice(1, -1).join('\n').trim();
    }
  }
  return trimmed;
}

function toDisplayString(val: unknown): string {
  if (val === null || val === undefined) {
    return '';
  }
  if (typeof val === 'string') {
    return val;
  }
  if (
    Array.isArray(val) &&
    val.every((item) => typeof item === 'string' || typeof item === 'number' || typeof item === 'boolean')
  ) {
    return val.map((item) => `• ${String(item)}`).join('\n');
  }
  return formatJsonPretty(val);
}

export function parseDiagnosisText(text: string | null | undefined): ParsedDiagnosis | null {
  if (!text || !text.trim()) {
    return null;
  }
  const cleaned = stripMarkdownFences(text);
  try {
    const parsed: unknown = JSON.parse(cleaned);
    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
      const obj = parsed as Record<string, unknown>;
      if ('root_cause' in obj || 'evidence' in obj || 'suggestion' in obj) {
        const category = typeof obj.category === 'string' ? obj.category : null;
        const confidence =
          typeof obj.confidence === 'number' && !Number.isNaN(obj.confidence)
            ? obj.confidence
            : null;
        const repairableCategories = new Set([
          'outdated_case',
          'contract_change',
          'invalid_test_data',
        ]);
        const isRepairable =
          category !== null &&
          repairableCategories.has(category) &&
          obj.is_repairable_by_case_update !== false;
        return {
          isStructured: true,
          category,
          confidence,
          isRepairable,
          rootCause: toDisplayString(obj.root_cause),
          evidence: toDisplayString(obj.evidence),
          suggestion: toDisplayString(obj.suggestion),
          rawText: cleaned,
        };
      }
    }
  } catch {
    // Fallback to raw text when diagnosis is not JSON.
  }
  return {
    isStructured: false,
    category: null,
    confidence: null,
    isRepairable: false,
    rootCause: '',
    evidence: '',
    suggestion: '',
    rawText: text.trim(),
  };
}

export function useDiagnosisParser(rawDiagnosis: Ref<string | null | undefined>) {
  return computed(() => parseDiagnosisText(rawDiagnosis.value));
}
