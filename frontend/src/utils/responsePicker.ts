import type {
  AssertionType,
  EndpointRead,
  ExtractRule,
  HttpMethod,
  TestCaseCreate,
} from '@/api/types';
import { formatExpectedForInput } from '@/utils/caseFormHelpers';

const IDENTIFIER_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const SENSITIVE_VAR_NAME_RE =
  /(token|password|passwd|secret|api_?key|authorization|cookie|credential|jwt)/i;

export function buildJsonPathFromSegments(segments: Array<string | number>): string {
  let out = '$';
  for (const seg of segments) {
    if (typeof seg === 'number' && Number.isInteger(seg) && seg >= 0) {
      out += `[${seg}]`;
    } else {
      const key = String(seg);
      if (IDENTIFIER_KEY_RE.test(key)) {
        out += `.${key}`;
      } else {
        const escaped = key.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
        out += `['${escaped}']`;
      }
    }
  }
  return out;
}

function toSnakeCase(raw: string): string {
  const step1 = raw
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^A-Za-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toLowerCase();
  if (!step1) return 'extracted_var';
  return /^\d/.test(step1) ? `v_${step1}` : step1;
}

export function deriveVarNameFromPath(
  path: string,
  existingNames: ReadonlySet<string>,
): string {
  const cleanedParts = path
    .replace(/^\$\.?/, '')
    .replace(/\[(\d+)\]/g, '')
    .replace(/\['([^']+)'\]/g, '.$1')
    .split('.')
    .map((p) => p.trim())
    .filter((p) => p && p !== '*');

  const leaf = cleanedParts[cleanedParts.length - 1] ?? 'value';
  const parent = cleanedParts.length >= 2 ? cleanedParts[cleanedParts.length - 2] : '';
  const base = toSnakeCase(leaf);
  if (!existingNames.has(base)) {
    return base;
  }
  let candidateBase = base;
  if (parent) {
    const withParent = toSnakeCase(`${parent}_${leaf}`);
    if (!existingNames.has(withParent)) {
      return withParent;
    }
    candidateBase = withParent;
  }
  let idx = 2;
  while (existingNames.has(`${candidateBase}_${idx}`)) {
    idx += 1;
  }
  return `${candidateBase}_${idx}`;
}

export function buildExtractRuleFromNode(
  path: string,
  existingNames: ReadonlySet<string>,
): ExtractRule {
  const varName = deriveVarNameFromPath(path, existingNames);
  return {
    var_name: varName,
    source: 'json',
    expression: path,
    jsonpath: path,
    match_mode: 'first',
    sensitive: SENSITIVE_VAR_NAME_RE.test(varName),
  };
}

export interface AssertionDraftSpec {
  type: AssertionType;
  target: string;
  expectedRaw: string;
}

export function buildAssertionRuleFromNode(
  path: string,
  value: unknown,
): AssertionDraftSpec {
  if (Array.isArray(value)) {
    return {
      type: 'jsonpath_len_eq',
      target: path,
      expectedRaw: String(value.length),
    };
  }
  if (value === null || typeof value === 'object') {
    return {
      type: 'jsonpath_exists',
      target: path,
      expectedRaw: 'true',
    };
  }
  return {
    type: 'jsonpath_eq',
    target: path,
    expectedRaw: formatExpectedForInput(value, 'jsonpath_eq'),
  };
}

export function buildHeaderExtractRule(
  headerName: string,
  existingNames: ReadonlySet<string>,
): ExtractRule {
  const varName = deriveVarNameFromPath(headerName, existingNames);
  return {
    var_name: varName,
    source: 'header',
    expression: headerName,
    match_mode: 'first',
    sensitive: SENSITIVE_VAR_NAME_RE.test(headerName) || SENSITIVE_VAR_NAME_RE.test(varName),
  };
}

export function buildHeaderAssertionRule(
  headerName: string,
  headerValue: string,
): AssertionDraftSpec {
  return {
    type: 'header_eq',
    target: headerName,
    expectedRaw: headerValue,
  };
}

function synthesizeExampleFromSchema(schema: unknown, depth = 0): unknown {
  if (depth >= 6 || !schema || typeof schema !== 'object' || Array.isArray(schema)) {
    return undefined;
  }
  const s = schema as Record<string, unknown>;
  if (s.example !== undefined) return s.example;
  if (s.default !== undefined) return s.default;
  if (Array.isArray(s.enum) && s.enum.length > 0) return s.enum[0];

  const typ = typeof s.type === 'string' ? s.type.toLowerCase() : '';
  if (typ === 'object' || (s.properties && typeof s.properties === 'object')) {
    const out: Record<string, unknown> = {};
    const props = (s.properties as Record<string, unknown>) || {};
    for (const [key, propSchema] of Object.entries(props)) {
      const val = synthesizeExampleFromSchema(propSchema, depth + 1);
      out[key] = val !== undefined ? val : '';
    }
    return out;
  }
  if (typ === 'array') {
    const itemVal = synthesizeExampleFromSchema(s.items, depth + 1);
    return itemVal !== undefined ? [itemVal] : [];
  }
  if (typ === 'integer' || typ === 'number') return 1;
  if (typ === 'boolean') return true;
  if (typ === 'string') {
    const fmt = typeof s.format === 'string' ? s.format.toLowerCase() : '';
    if (fmt === 'email') return 'qa@example.com';
    if (fmt === 'uuid') return '00000000-0000-4000-8000-000000000001';
    if (fmt === 'date') return '2026-01-01';
    if (fmt === 'date-time') return '2026-01-01T00:00:00Z';
    return 'example';
  }
  return undefined;
}

function readParamSeed(paramItem: unknown): unknown {
  if (!paramItem || typeof paramItem !== 'object') return undefined;
  const p = paramItem as Record<string, unknown>;
  if (p.example !== undefined) return p.example;
  if (p.default !== undefined) return p.default;
  if (p.schema) return synthesizeExampleFromSchema(p.schema, 1);
  return undefined;
}

export function buildDraftFromEndpoint(endpoint: EndpointRead): Partial<TestCaseCreate> {
  const reqSchema = (endpoint.request_schema ?? {}) as Record<string, unknown>;

  // 1. 将 OpenAPI 单括号路径参数替换为 {{var}}，以便调试器主动识别未填变量；若有 example/default 可直接回填
  const pathParamSeeds: Record<string, string> = {};
  const rawPathParams = reqSchema.path_params;
  if (Array.isArray(rawPathParams)) {
    for (const item of rawPathParams) {
      if (item && typeof item === 'object') {
        const name = String((item as Record<string, unknown>).name ?? '').trim();
        const seed = readParamSeed(item);
        if (name && seed !== undefined && seed !== '') {
          pathParamSeeds[name] = String(seed);
        }
      }
    }
  } else if (rawPathParams && typeof rawPathParams === 'object') {
    for (const [k, v] of Object.entries(rawPathParams)) {
      const seed = readParamSeed(v);
      if (seed !== undefined && seed !== '') {
        pathParamSeeds[k] = String(seed);
      }
    }
  }

  const normalizedPath = endpoint.path.replace(/(?<!\{)\{([A-Za-z_][A-Za-z0-9_]*)\}(?!\})/g, (_m, key: string) => {
    return pathParamSeeds[key] ?? `{{${key}}}`;
  });

  // 2. Query / Headers / Cookies 默认值
  const query: Record<string, unknown> = {};
  const rawQuery = reqSchema.query_params;
  if (Array.isArray(rawQuery)) {
    for (const item of rawQuery) {
      if (item && typeof item === 'object') {
        const obj = item as Record<string, unknown>;
        const k = String(obj.name ?? '').trim();
        if (k && (obj.required || obj.example !== undefined || obj.default !== undefined)) {
          const seed = readParamSeed(obj);
          query[k] = seed !== undefined ? seed : '';
        }
      }
    }
  } else if (rawQuery && typeof rawQuery === 'object') {
    for (const [k, v] of Object.entries(rawQuery)) {
      const seed = readParamSeed(v);
      if (seed !== undefined) {
        query[k] = seed;
      } else if (v && typeof v === 'object' && (v as Record<string, unknown>).required === true) {
        query[k] = '';
      }
    }
  }

  const headers: Record<string, unknown> = {};
  const rawHeaders = reqSchema.header_params;
  if (Array.isArray(rawHeaders)) {
    for (const item of rawHeaders) {
      if (item && typeof item === 'object') {
        const obj = item as Record<string, unknown>;
        const k = String(obj.name ?? '').trim();
        if (k) {
          const seed = readParamSeed(obj);
          headers[k] = seed !== undefined ? seed : `{{${k}}}`;
        }
      }
    }
  } else if (rawHeaders && typeof rawHeaders === 'object') {
    for (const [k, v] of Object.entries(rawHeaders)) {
      const cleanKey = k.trim();
      if (!cleanKey) continue;
      const seed = readParamSeed(v);
      headers[cleanKey] = seed !== undefined ? seed : `{{${cleanKey}}}`;
    }
  }

  const cookies: Record<string, unknown> = {};
  const rawCookies = reqSchema.cookie_params;
  if (Array.isArray(rawCookies)) {
    for (const item of rawCookies) {
      if (item && typeof item === 'object') {
        const obj = item as Record<string, unknown>;
        const k = String(obj.name ?? '').trim();
        if (k) {
          const seed = readParamSeed(obj);
          cookies[k] = seed !== undefined ? seed : '';
        }
      }
    }
  } else if (rawCookies && typeof rawCookies === 'object') {
    for (const [k, v] of Object.entries(rawCookies)) {
      const cleanKey = k.trim();
      if (!cleanKey) continue;
      const seed = readParamSeed(v);
      cookies[cleanKey] = seed !== undefined ? seed : '';
    }
  }

  // 3. 按 request_schema.body.content_type 映射 bodyMode
  const bodyObj = (reqSchema.body && typeof reqSchema.body === 'object'
    ? reqSchema.body
    : {}) as Record<string, unknown>;
  const contentType = String(bodyObj.content_type ?? '').toLowerCase();
  const bodySeed =
    bodyObj.example !== undefined
      ? bodyObj.example
      : synthesizeExampleFromSchema(bodyObj.schema);

  let jsonBody: unknown = null;
  let formBody: Record<string, unknown> | null = null;
  let multipartBody: Record<string, unknown> | null = null;
  let rawBody: string | null = null;

  if (contentType.includes('multipart/form-data')) {
    multipartBody =
      bodySeed && typeof bodySeed === 'object' && !Array.isArray(bodySeed)
        ? (bodySeed as Record<string, unknown>)
        : {};
  } else if (contentType.includes('application/x-www-form-urlencoded')) {
    formBody =
      bodySeed && typeof bodySeed === 'object' && !Array.isArray(bodySeed)
        ? (bodySeed as Record<string, unknown>)
        : {};
  } else if (contentType.startsWith('text/') || contentType.includes('xml')) {
    rawBody = typeof bodySeed === 'string' ? bodySeed : '';
  } else if (bodySeed !== undefined) {
    jsonBody = bodySeed;
  }

  const inferredModule =
    endpoint.tags?.[0]?.trim() ||
    endpoint.path.split('/').filter((s) => s && !s.startsWith('{'))[0] ||
    'default';

  return {
    endpoint_id: endpoint.id,
    module: inferredModule,
    name: endpoint.summary?.trim() || `${endpoint.method} ${endpoint.path}`,
    case_type: 'positive',
    priority: 'P1',
    request: {
      method: (endpoint.method.toUpperCase() || 'GET') as HttpMethod,
      path: normalizedPath,
      headers,
      ...(Object.keys(cookies).length > 0 ? { cookies } : {}),
      query,
      json_body: jsonBody,
      ...(formBody !== null ? { form_body: formBody } : {}),
      ...(multipartBody !== null ? { multipart_body: multipartBody } : {}),
      ...(rawBody !== null ? { raw_body: rawBody } : {}),
    },
    extract: [],
    assertions: [{ type: 'status_code', target: '', expected: 200 }],
  };
}
