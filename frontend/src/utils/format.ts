export function downloadBlobFile(filename: string, blob: Blob): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

export function downloadTextFile(
  filename: string,
  content: string,
  mimeType = 'text/yaml;charset=utf-8',
): void {
  downloadBlobFile(filename, new Blob([content], { type: mimeType }));
}

// 后端 SQLite 返回无时区偏移的 UTC 时间串，需要补 'Z' 按 UTC 而非本地时间解析
const NAIVE_ISO_DATETIME_RE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?$/;

export function formatDateTime(value: string | null | undefined): string {
  if (!value) {
    return '-';
  }
  const normalized = NAIVE_ISO_DATETIME_RE.test(value) ? `${value.replace(' ', 'T')}Z` : value;
  const parsed = new Date(normalized);
  if (Number.isNaN(parsed.getTime())) {
    return value;
  }
  return parsed.toLocaleString('zh-CN', { hour12: false });
}

export function formatJsonPretty(value: unknown): string {
  if (value === undefined) {
    return '';
  }
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export function getHttpMethodTagType(
  method: string,
): 'info' | 'success' | 'warning' | 'error' | 'default' {
  switch (method.toUpperCase()) {
    case 'GET':
      return 'info';
    case 'POST':
      return 'success';
    case 'PUT':
    case 'PATCH':
      return 'warning';
    case 'DELETE':
      return 'error';
    default:
      return 'default';
  }
}

export function getPriorityTagType(
  priority: string,
): 'error' | 'warning' | 'info' | 'default' {
  switch (priority) {
    case 'P0':
      return 'error';
    case 'P1':
      return 'warning';
    case 'P2':
      return 'info';
    default:
      return 'default';
  }
}

const CASE_TYPE_LABEL_MAP: Record<string, string> = {
  positive: '正向',
  boundary: '边界',
  negative: '异常',
  security: '安全',
  performance: '性能',
  idempotency: '幂等',
};

const CASE_TYPE_TAG_MAP: Record<string, 'success' | 'warning' | 'error' | 'info' | 'default'> = {
  positive: 'success',
  boundary: 'warning',
  negative: 'error',
  security: 'info',
  performance: 'warning',
  idempotency: 'default',
};

const COVERAGE_CATEGORY_LABEL_MAP: Record<string, string> = {
  positive: '功能正向',
  param_validation: '参数校验',
  boundary: '边界极值',
  negative: '异常容错',
  error_code: '错误码',
  security: '安全防护',
  performance: '性能与压测',
  idempotency: '幂等与并发',
  business: '业务规则',
  flow: '串联链路',
};

const MODULE_OR_TAG_LABEL_MAP: Record<string, string> = {
  default: '默认模块',
  system: '系统健康',
  health: '系统健康',
  auth: '认证鉴权',
  users: '用户管理',
  user: '用户管理',
  products: '商品管理',
  product: '商品管理',
  orders: '订单管理',
  order: '订单管理',
  items: '条目管理',
  item: '条目管理',
  checkout: '结算中心',
};

const ENDPOINT_SUMMARY_LABEL_MAP: Record<string, string> = {
  'Target service health check': '目标服务健康检查',
  'Register a new user account': '注册新用户账号',
  'Authenticate user and issue JWT': '用户登录并签发 JWT',
  'List available products': '查询商品列表',
  'Get product details': '查询商品详情',
  'Create a new order': '创建新订单',
  'List orders': '查询订单列表',
  'Get order details by ID': '根据 ID 查询订单详情',
};

const RUN_STATUS_LABEL_MAP: Record<string, string> = {
  pending: '排队中',
  running: '执行中',
  completed: '已完成',
  passed: '通过',
  failed: '失败',
  error: '异常',
  skipped: '已跳过',
  cancelled: '已取消',
  timed_out: '已超时',
  interrupted: '已中断',
};

const REVIEW_STATUS_LABEL_MAP: Record<string, string> = {
  draft: '待审核草稿',
  approved: '已通过',
  rejected: '已驳回',
};

const ASSERTION_TYPE_LABEL_MAP: Record<string, string> = {
  status_code: '状态码校验 (status_code)',
  jsonpath_eq: 'JSONPath 等于 (jsonpath_eq)',
  jsonpath_ne: 'JSONPath 不等于 (jsonpath_ne)',
  jsonpath_contains: 'JSONPath 包含 (jsonpath_contains)',
  jsonpath_exists: 'JSONPath 存在性 (jsonpath_exists)',
  jsonpath_all_eq: '列表全部等于 (jsonpath_all_eq)',
  jsonpath_any_eq: '列表任一等于 (jsonpath_any_eq)',
  jsonpath_in: '取值属于候选集 (jsonpath_in)',
  jsonpath_len_eq: '集合长度等于 (jsonpath_len_eq)',
  jsonpath_len_gte: '集合长度大于等于 (jsonpath_len_gte)',
  jsonpath_len_lte: '集合长度小于等于 (jsonpath_len_lte)',
  jsonpath_regex: 'JSONPath 正则匹配 (jsonpath_regex)',
  jsonpath_type: 'JSON 类型校验 (jsonpath_type)',
  response_time_lt: '响应耗时上限 (response_time_lt)',
  json_schema: 'JSON Schema 契约 (json_schema)',
  header_eq: '响应头等于 (header_eq)',
  header_exists: '响应头存在性 (header_exists)',
  header_contains: '响应头包含 (header_contains)',
  body_contains: '响应体包含关键字 (body_contains)',
  body_not_contains: '响应体不含敏感词 (body_not_contains)',
  binary_sha256_eq: '文件 SHA-256 校验 (binary_sha256_eq)',
  binary_size_gte: '文件字节大小下限 (binary_size_gte)',
  jsonpath_gt: '数值大于 (jsonpath_gt)',
  jsonpath_gte: '数值大于等于 (jsonpath_gte)',
  jsonpath_lt: '数值小于 (jsonpath_lt)',
  jsonpath_lte: '数值小于等于 (jsonpath_lte)',
  p95_latency_lt: '并发 P95 耗时上限 (p95_latency_lt)',
  p99_latency_lt: '并发 P99 耗时上限 (p99_latency_lt)',
  error_rate_lt: '并发错误率上限 (error_rate_lt)',
  rps_gt: '吞吐量 RPS 下限 (rps_gt)',
  success_count_lte: '并发成功数上限 (success_count_lte)',
  repeat_statuses_eq: '重放状态码序列 (repeat_statuses_eq)',
  repeat_consistent_jsonpath: '重放结果一致性 (repeat_consistent_jsonpath)',
  ttfb_lt: 'SSE 首字节耗时上限 (ttfb_lt)',
  sse_event_count_gte: 'SSE 事件数下限 (sse_event_count_gte)',
  sse_any_data_contains: 'SSE 任一事件包含 (sse_any_data_contains)',
  sse_concat_contains: 'SSE 聚合文本包含 (sse_concat_contains)',
  sse_last_jsonpath_eq: 'SSE 末帧 JSONPath 等于 (sse_last_jsonpath_eq)',
  ws_message_count_gte: 'WebSocket 消息数下限 (ws_message_count_gte)',
  ws_any_message_contains: 'WebSocket 任意消息包含 (ws_any_message_contains)',
  ws_last_jsonpath_eq: 'WebSocket 末帧 JSONPath 等于 (ws_last_jsonpath_eq)',
  ws_close_code_eq: 'WebSocket 关闭码等于 (ws_close_code_eq)',
  var_eq: '变量等于 (var_eq)',
  var_contains: '变量包含 (var_contains)',
  var_jsonpath_eq: '变量 JSONPath 等于 (var_jsonpath_eq)',
};

const ASSERTION_TYPE_DESCRIPTION_MAP: Record<string, string> = {
  ws_message_count_gte: '校验 WebSocket 会话累计接收的消息帧数量不少于期望整数阈值。',
  ws_any_message_contains: '校验任意一条已接收的 WebSocket 文本/JSON 消息包含期望关键字。',
  ws_last_jsonpath_eq: '对 WebSocket 末帧可解析 JSON 执行 JSONPath 取值并与期望值严格比较。',
  ws_close_code_eq: '校验 WebSocket 会话结束时的关闭码（close_code），默认正常关闭为 1000。',
  var_eq: '将前置/后置变量或提取变量的值与期望字符串严格比较。',
  var_contains: '校验变量值包含期望关键字子串。',
  var_jsonpath_eq: '将变量中的 JSON 文本按 JSONPath 取值并与期望值严格比较。',
};

export function formatCaseTypeLabel(caseType: string): string {
  return CASE_TYPE_LABEL_MAP[caseType] ?? caseType;
}

export function getCaseTypeTagType(
  caseType: string,
): 'success' | 'warning' | 'error' | 'info' | 'default' {
  return CASE_TYPE_TAG_MAP[caseType] ?? 'default';
}

export function formatCoverageCategoryLabel(category: string): string {
  return COVERAGE_CATEGORY_LABEL_MAP[category] ?? category;
}

export function formatModuleLabel(moduleName: string | null | undefined): string {
  const cleaned = (moduleName ?? '').trim();
  if (!cleaned) {
    return '默认模块';
  }
  return MODULE_OR_TAG_LABEL_MAP[cleaned.toLowerCase()] ?? cleaned;
}

export function formatTagLabel(tag: string): string {
  const cleaned = tag.trim();
  if (!cleaned) {
    return tag;
  }
  return MODULE_OR_TAG_LABEL_MAP[cleaned.toLowerCase()] ?? cleaned;
}

export function formatEndpointSummary(summary: string | null | undefined): string {
  const cleaned = (summary ?? '').trim();
  if (!cleaned) {
    return '-';
  }
  return ENDPOINT_SUMMARY_LABEL_MAP[cleaned] ?? cleaned;
}

export function formatRunStatusLabel(status: string): string {
  return RUN_STATUS_LABEL_MAP[status] ?? status;
}

export function getRunStatusTagType(
  status: string,
): 'success' | 'error' | 'info' | 'warning' | 'default' {
  switch (status) {
    case 'completed':
    case 'passed':
      return 'success';
    case 'failed':
    case 'error':
    case 'timed_out':
      return 'error';
    case 'running':
      return 'info';
    case 'pending':
    case 'interrupted':
      return 'warning';
    case 'cancelled':
      return 'default';
    default:
      return 'default';
  }
}

export function formatReviewStatusLabel(status: string | null | undefined): string {
  if (!status) {
    return '已通过';
  }
  return REVIEW_STATUS_LABEL_MAP[status] ?? status;
}

export function formatAssertionTypeLabel(type: string): string {
  return ASSERTION_TYPE_LABEL_MAP[type] ?? type;
}

export function formatAssertionTypeDescription(type: string): string {
  return ASSERTION_TYPE_DESCRIPTION_MAP[type] ?? '';
}

export function getReviewStatusTagType(
  status: string | null | undefined,
): 'success' | 'warning' | 'error' | 'default' {
  switch (status) {
    case 'approved':
      return 'success';
    case 'rejected':
      return 'error';
    case 'draft':
      return 'warning';
    default:
      return 'success';
  }
}
