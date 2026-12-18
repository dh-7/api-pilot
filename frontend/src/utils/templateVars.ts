import type { TestCaseRead, TestCaseSpec } from '@/api/types';

const PLACEHOLDER_RE = /\{\{\s*([^}]+?)\s*\}\}/g;

export function collectPlaceholdersFromValue(value: unknown, result: Set<string>): void {
  if (typeof value === 'string') {
    for (const match of value.matchAll(PLACEHOLDER_RE)) {
      const token = match[1]?.trim();
      // 忽略全部以 $ 开头的动态内建函数（如 $random_*、$calc(...)、$hmac_sha256(...) 等）
      if (token && !token.startsWith('$')) {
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

export function extractReferencedVars(
  tc: Pick<TestCaseRead | TestCaseSpec, 'request' | 'assertions' | 'skip_if' | 'for_each'>,
): string[] {
  const vars = new Set<string>();
  collectPlaceholdersFromValue(tc.request, vars);
  collectPlaceholdersFromValue(tc.assertions, vars);
  const skipLeft = tc.skip_if?.left?.trim();
  if (skipLeft) {
    if (skipLeft.includes('{{')) {
      collectPlaceholdersFromValue(skipLeft, vars);
    } else if (!skipLeft.startsWith('$')) {
      vars.add(skipLeft);
    }
  }
  const forEachVar = tc.for_each?.items_var?.trim();
  if (forEachVar) {
    vars.add(forEachVar);
  }
  return Array.from(vars);
}

export interface SuiteStepDependencyInfo {
  producedVars: string[];
  requiredVars: string[];
  missingVars: string[];
}

export function analyzeSuiteDependencies(
  orderedCases: Array<
    Pick<
      TestCaseRead | TestCaseSpec,
      'request' | 'extract' | 'assertions' | 'parameters' | 'skip_if' | 'for_each'
    >
  >,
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
    // for_each 局部循环变量在当前用例作用域内由平台自动绑定，不视为缺失全局变量
    const loopVars = new Set<string>();
    if (tc.for_each?.items_var) {
      loopVars.add(tc.for_each.item_alias?.trim() || 'item');
      loopVars.add(tc.for_each.index_alias?.trim() || 'loop_index');
    }
    const missingVars = requiredVars.filter(
      (v) => !available.has(v) && !rowKeys.has(v) && !loopVars.has(v),
    );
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
