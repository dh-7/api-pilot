import type {
  PreVarPresetConfig,
  PreVarStep,
  SkipCondition,
  TestCaseRead,
  TestCaseSpec,
} from '@/api/types';

const PLACEHOLDER_RE = /\{\{\s*([^{}]+?)\s*\}\}/g;
const IDENTIFIER_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
// 对齐后端 _REF_PATH_BRACE_RE：单花括号路径参数，先剥离已由 PLACEHOLDER_RE 处理的 {{...}}
const DOUBLE_BRACE_RE = /\{\{[^{}]*\}\}/g;
const PATH_BRACE_RE = /\{([a-zA-Z_][a-zA-Z0-9_]*)\}/g;
const VAR_TARGET_ASSERTION_TYPES: ReadonlySet<string> = new Set([
  'var_eq',
  'var_contains',
  'var_jsonpath_eq',
]);

/** 引擎运行期注入的只读元变量，不属于用户可配置外部依赖。 */
const RUNTIME_META_VARS: ReadonlySet<string> = new Set([
  '_req_method',
  '_req_path',
  '_resp_status',
  '_resp_text',
  '_resp_headers_json',
]);

function extractRootVarName(token: string): string {
  const trimmed = token.trim();
  // 忽略全部以 $ 开头的动态内建函数（如 $random_*、$calc(...)、$hmac_sha256(...) 等），
  // 其参数内的嵌套 {{var}} 会由正则单独匹配提取。
  if (!trimmed || trimmed.startsWith('$')) return '';
  const root = trimmed.split('.', 1)[0]?.trim() ?? '';
  if (!root || !IDENTIFIER_RE.test(root) || RUNTIME_META_VARS.has(root)) return '';
  return root;
}

export function collectPlaceholdersFromValue(value: unknown, result: Set<string>): void {
  if (typeof value === 'string') {
    for (const match of value.matchAll(PLACEHOLDER_RE)) {
      const root = extractRootVarName(match[1] ?? '');
      if (root) result.add(root);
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

function collectConditionRefs(
  cond: SkipCondition | null | undefined,
  result: Set<string>,
): void {
  if (!cond || typeof cond !== 'object') return;
  const left = typeof cond.left === 'string' ? cond.left.trim() : '';
  if (left) {
    if (left.includes('{{')) {
      collectPlaceholdersFromValue(left, result);
    } else {
      const root = left.split('.', 1)[0]?.trim() ?? '';
      if (root && IDENTIFIER_RE.test(root) && !RUNTIME_META_VARS.has(root)) {
        result.add(root);
      }
    }
  }
  collectPlaceholdersFromValue(cond.right, result);
}

function inheritWhen(step: PreVarStep, when: SkipCondition | null | undefined): PreVarStep {
  if (!when || step.when) return step;
  if ('expr' in step) return { ...step, when };
  if ('helper' in step) return { ...step, when };
  return step;
}

/** 按后端 `expand_case_pre_var_steps` / `expand_case_post_var_steps` 口径展开预设步骤。 */
function expandPreVarSteps(
  steps: PreVarStep[] | undefined,
  envPresets: Record<string, PreVarPresetConfig> | null | undefined,
  includeAutoApply: boolean,
): PreVarStep[] {
  const expanded: PreVarStep[] = [];
  const presets = envPresets ?? {};
  if (includeAutoApply) {
    for (const presetName of Object.keys(presets).sort()) {
      const cfg = presets[presetName];
      if (!cfg?.auto_apply || !Array.isArray(cfg.steps)) continue;
      for (const sub of cfg.steps) {
        if (sub && sub.kind !== 'preset') expanded.push(sub);
      }
    }
  }
  for (const step of steps ?? []) {
    if (!step || typeof step !== 'object') continue;
    const kind = step.kind ?? ('preset' in step ? 'preset' : 'helper' in step ? 'helper' : 'expr');
    if (kind === 'preset' && 'preset' in step) {
      const pname = (step.preset ?? '').trim();
      const cfg = pname ? presets[pname] : undefined;
      for (const sub of cfg?.steps ?? []) {
        if (!sub || sub.kind === 'preset') continue;
        expanded.push(inheritWhen(sub, step.when));
      }
      continue;
    }
    expanded.push(step);
  }
  return expanded;
}

export function collectPreVarsExternalRefs(
  preVars: PreVarStep[] | undefined,
  envPresets?: Record<string, PreVarPresetConfig> | null,
): { externalRefs: Set<string>; produced: Set<string> } {
  const externalRefs = new Set<string>();
  const produced = new Set<string>();
  const steps = expandPreVarSteps(preVars, envPresets, true);
  for (const step of steps) {
    if (!step || typeof step !== 'object') continue;
    const kind = step.kind ?? ('preset' in step ? 'preset' : 'helper' in step ? 'helper' : 'expr');
    const hasCondition = Boolean(step.when);
    const stepRefs = new Set<string>();
    if (step.when) collectConditionRefs(step.when, stepRefs);
    const producedNames: string[] = [];
    if (kind === 'expr' && 'expr' in step) {
      collectPlaceholdersFromValue(step.expr, stepRefs);
      const vname = (step.name ?? '').trim();
      if (vname) producedNames.push(vname);
    } else if (kind === 'helper' && 'helper' in step) {
      collectPlaceholdersFromValue(step.query, stepRefs);
      collectPlaceholdersFromValue(step.json_body, stepRefs);
      for (const ext of step.extract ?? []) {
        const vname = (ext.var_name ?? '').trim();
        if (vname) producedNames.push(vname);
      }
    } else {
      continue;
    }
    for (const ref of stepRefs) {
      if (!produced.has(ref)) externalRefs.add(ref);
    }
    // 带执行条件的步骤可能被跳过，不视为稳定产出（与后端依赖分析口径一致）
    if (!hasCondition) {
      for (const name of producedNames) produced.add(name);
    }
  }
  return { externalRefs, produced };
}

export type DependencyCaseInput = Pick<
  TestCaseRead | TestCaseSpec,
  'request' | 'assertions' | 'skip_if' | 'for_each' | 'pre_vars'
> &
  Partial<
    Pick<TestCaseRead | TestCaseSpec, 'extract' | 'post_vars' | 'data_checks' | 'parameters'>
  >;

function addValueRefs(
  value: unknown,
  exclude: ReadonlySet<string>,
  target: Set<string>,
): void {
  const found = new Set<string>();
  collectPlaceholdersFromValue(value, found);
  for (const ref of found) {
    if (!exclude.has(ref)) target.add(ref);
  }
}

/** 扫描路径中的单花括号参数 `{order_id}`（跳过 `{{...}}` 占位符），对齐后端路径依赖口径。 */
function addPathBraceRefs(
  path: unknown,
  exclude: ReadonlySet<string>,
  target: Set<string>,
): void {
  if (typeof path !== 'string' || !path) return;
  const stripped = path.replace(DOUBLE_BRACE_RE, '');
  for (const match of stripped.matchAll(PATH_BRACE_RE)) {
    const name = match[1];
    if (!name || RUNTIME_META_VARS.has(name) || exclude.has(name)) continue;
    target.add(name);
  }
}

/** var_eq/var_contains/var_jsonpath_eq 的 target 裸变量引用，对齐后端 suite_runner 依赖提取口径。 */
function addVarAssertionRefs(
  assertions: unknown,
  exclude: ReadonlySet<string>,
  target: Set<string>,
): void {
  if (!Array.isArray(assertions)) return;
  for (const rule of assertions) {
    if (!rule || typeof rule !== 'object') continue;
    const record = rule as Record<string, unknown>;
    const ruleType = typeof record.type === 'string' ? record.type.trim() : '';
    if (!VAR_TARGET_ASSERTION_TYPES.has(ruleType)) continue;
    const rawTarget = typeof record.target === 'string' ? record.target.trim() : '';
    if (!rawTarget || rawTarget.includes('{{') || rawTarget.includes('}}')) continue;
    const varPart =
      ruleType === 'var_jsonpath_eq' && rawTarget.includes(':')
        ? rawTarget.split(':', 1)[0]?.trim() ?? ''
        : rawTarget;
    if (!varPart || varPart.includes('{{') || varPart.includes('}}')) continue;
    const candidates = [varPart];
    if (varPart.includes('.')) {
      const head = varPart.split('.', 1)[0]?.trim() ?? '';
      if (head && head !== varPart) candidates.push(head);
    }
    for (const candidate of candidates) {
      if (!candidate || candidate.includes('{{') || candidate.includes('}}')) continue;
      if (candidate.startsWith('_resp_') || RUNTIME_META_VARS.has(candidate)) continue;
      if (exclude.has(candidate)) continue;
      target.add(candidate);
    }
  }
}

export function extractReferencedVars(
  tc: DependencyCaseInput,
  envPresets?: Record<string, PreVarPresetConfig> | null,
): string[] {
  const { externalRefs, produced } = collectPreVarsExternalRefs(tc.pre_vars, envPresets);
  const vars = new Set<string>(externalRefs);
  const bodyRefs = new Set<string>();

  // 请求在 pre_vars 之后、post_vars 之前执行，仅排除 pre_vars 已产出变量
  addValueRefs(tc.request, produced, bodyRefs);
  addPathBraceRefs(tc.request?.path, produced, bodyRefs);

  // 按序扫描 post_vars，允许后续步骤引用前序无条件步骤的产出
  for (const step of expandPreVarSteps(tc.post_vars, envPresets, false)) {
    if (!step || typeof step !== 'object') continue;
    const kind = step.kind ?? ('preset' in step ? 'preset' : 'helper' in step ? 'helper' : 'expr');
    const stepRefs = new Set<string>();
    if (step.when) collectConditionRefs(step.when, stepRefs);
    const producedNames: string[] = [];
    if (kind === 'expr' && 'expr' in step) {
      collectPlaceholdersFromValue(step.expr, stepRefs);
      const vname = (step.name ?? '').trim();
      if (vname) producedNames.push(vname);
    } else if (kind === 'helper' && 'helper' in step) {
      collectPlaceholdersFromValue(step.query, stepRefs);
      collectPlaceholdersFromValue(step.json_body, stepRefs);
      for (const ext of step.extract ?? []) {
        const vname = (ext.var_name ?? '').trim();
        if (vname) producedNames.push(vname);
      }
    } else {
      continue;
    }
    for (const ref of stepRefs) {
      if (!produced.has(ref)) bodyRefs.add(ref);
    }
    if (!step.when) {
      for (const name of producedNames) produced.add(name);
    }
  }

  addValueRefs(tc.assertions, produced, bodyRefs);
  addVarAssertionRefs(tc.assertions, produced, bodyRefs);
  addValueRefs(tc.data_checks, produced, bodyRefs);
  for (const row of tc.parameters ?? []) {
    addValueRefs(row, produced, bodyRefs);
  }

  if (tc.skip_if) {
    const skipRefs = new Set<string>();
    collectConditionRefs(tc.skip_if, skipRefs);
    for (const ref of skipRefs) {
      if (!produced.has(ref)) bodyRefs.add(ref);
    }
  }

  const forEachVar = tc.for_each?.items_var?.trim();
  if (forEachVar) {
    const root = forEachVar.split('.', 1)[0]?.trim() ?? '';
    if (root && IDENTIFIER_RE.test(root) && !RUNTIME_META_VARS.has(root) && !produced.has(root)) {
      bodyRefs.add(root);
    }
  }

  for (const v of bodyRefs) {
    vars.add(v);
  }
  return Array.from(vars);
}

export interface SuiteStepDependencyInfo {
  producedVars: string[];
  requiredVars: string[];
  missingVars: string[];
}

function collectDeclaredProducedVars(
  tc: DependencyCaseInput,
  envPresets?: Record<string, PreVarPresetConfig> | null,
): string[] {
  const names: string[] = [];
  const seen = new Set<string>();
  const push = (raw: unknown): void => {
    const name = typeof raw === 'string' ? raw.trim() : '';
    if (!name || seen.has(name)) return;
    seen.add(name);
    names.push(name);
  };
  for (const rule of tc.extract ?? []) push(rule.var_name);
  for (const dc of tc.data_checks ?? []) {
    for (const rule of dc?.extract ?? []) push(rule.var_name);
  }
  for (const step of expandPreVarSteps(tc.post_vars, envPresets, false)) {
    if (!step || typeof step !== 'object') continue;
    const kind = step.kind ?? ('preset' in step ? 'preset' : 'helper' in step ? 'helper' : 'expr');
    if (kind === 'expr' && 'name' in step) {
      push(step.name);
    } else if (kind === 'helper' && 'helper' in step) {
      for (const ext of step.extract ?? []) push(ext.var_name);
    }
  }
  return names;
}

export function analyzeSuiteDependencies(
  orderedCases: Array<DependencyCaseInput>,
  globalVarKeys: string[] = [],
  envPresets?: Record<string, PreVarPresetConfig> | null,
): SuiteStepDependencyInfo[] {
  const available = new Set<string>(globalVarKeys);
  return orderedCases.map((tc) => {
    const requiredVars = extractReferencedVars(tc, envPresets);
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
    const producedVars = collectDeclaredProducedVars(tc, envPresets);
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
