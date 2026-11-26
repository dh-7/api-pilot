import type { TestCaseRead, TestCaseSpec } from '@/api/types';

const PLACEHOLDER_RE = /\{\{\s*([^}]+?)\s*\}\}/g;

export function collectPlaceholdersFromValue(value: unknown, result: Set<string>): void {
  if (typeof value === 'string') {
    for (const match of value.matchAll(PLACEHOLDER_RE)) {
      const token = match[1]?.trim();
      if (token && !token.startsWith('$random_')) {
        result.add(token);
      }
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      collectPlaceholdersFromValue(item, result);
    }
    return;
  }
  if (value && typeof value === 'object') {
    for (const val of Object.values(value)) {
      collectPlaceholdersFromValue(val, result);
    }
  }
}

export function extractReferencedVars(tc: Pick<TestCaseRead | TestCaseSpec, 'request' | 'assertions'>): string[] {
  const vars = new Set<string>();
  collectPlaceholdersFromValue(tc.request, vars);
  collectPlaceholdersFromValue(tc.assertions, vars);
  return Array.from(vars);
}

export interface SuiteStepDependencyInfo {
  producedVars: string[];
  requiredVars: string[];
  missingVars: string[];
}

export function analyzeSuiteDependencies(
  orderedCases: Array<Pick<TestCaseRead | TestCaseSpec, 'request' | 'extract' | 'assertions' | 'parameters'>>,
  globalVarKeys: string[] = [],
): SuiteStepDependencyInfo[] {
  const available = new Set<string>(globalVarKeys);
  return orderedCases.map((tc) => {
    const requiredVars = extractReferencedVars(tc);
    const rowKeys = new Set<string>();
    for (const row of tc.parameters ?? []) {
      for (const k of Object.keys(row)) {
        rowKeys.add(k);
      }
    }
    const missingVars = requiredVars.filter((v) => !available.has(v) && !rowKeys.has(v));
    const producedVars = (tc.extract ?? []).map((rule) => rule.var_name).filter(Boolean);
    for (const prod of producedVars) {
      available.add(prod);
    }
    return {
      producedVars,
      requiredVars,
      missingVars,
    };
  });
}
