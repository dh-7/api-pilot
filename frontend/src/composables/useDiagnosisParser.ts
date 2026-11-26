import { computed, type Ref } from 'vue';
import { formatJsonPretty } from '@/utils/format';

export interface ParsedDiagnosis {
  isStructured: boolean;
  rootCause: string;
  evidence: string;
  suggestion: string;
  rawText: string;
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
        return {
          isStructured: true,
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
    rootCause: '',
    evidence: '',
    suggestion: '',
    rawText: text.trim(),
  };
}

export function useDiagnosisParser(rawDiagnosis: Ref<string | null | undefined>) {
  return computed(() => parseDiagnosisText(rawDiagnosis.value));
}
