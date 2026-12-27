#!/usr/bin/env node
/**
 * ApiPilot README 高清 UI 截图自动采集脚本（Phase 35-A）。
 *
 * 设计意图：
 * - 完全离线隔离：自行拉起 scripts/e2e_server_runner.py（临时 SQLite / cases / runs，不触碰仓库 api_pilot.db）；
 * - 通过真实 REST API 播种演示项目、领域上下文、环境、OpenAPI、AI 用例、WS/SSE 用例、多轮测试集执行与 AI 诊断；
 * - 使用仓库已安装的 Playwright Chromium 以 1440x900 @2x 截取 5 张核心页面 PNG 至 docs/assets/。
 *
 * 用法：在仓库根目录执行 `node scripts/capture_readme_screenshots.mjs`
 */

import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const ASSETS_DIR = path.join(REPO_ROOT, 'docs', 'assets');

// 默认使用 18100/18101 端口，避免与本地开发端口或 E2E 默认端口冲突。
const API_PORT = Number(process.env.E2E_API_PORT || 18100);
const TARGET_PORT = Number(process.env.E2E_TARGET_PORT || 18101);
const API_BASE = `http://127.0.0.1:${API_PORT}`;
const TARGET_BASE = `http://127.0.0.1:${TARGET_PORT}`;

// 以下账号和口令为 e2e_server_runner.py 在隔离临时库中初始化的本地演示凭据，并非真实生产密钥。
const ADMIN_USERNAME = 'admin';
const ADMIN_PASSWORD = 'E2eAdminPass2026';

const PROJECT_NAME = 'ApiPilot 电商与实时网关演示';
const PROJECT_DESCRIPTION =
  '内置电商靶场与实时流式网关演示：覆盖 REST、SSE、WebSocket、持久化领域状态机与 AI 根因诊断闭环。';
const ENV_NAME = '本地靶场 target_app';

const SCREENSHOT_FILES = {
  overview: '01-workbench-command-palette.png',
  debug: '02-case-debug-json-picker.png',
  diagnosis: '03-ai-diagnosis-repair-diff.png',
  qualityOps: '04-run-report-flaky-radar.png',
  domainContext: '05-streaming-ws-domain-context.png',
};

const GEN_ENDPOINTS = [
  ['GET', '/health'],
  ['POST', '/auth/register'],
  ['POST', '/auth/login'],
  ['GET', '/products'],
  ['GET', '/products/{product_id}'],
  ['POST', '/orders'],
  ['GET', '/orders'],
  ['GET', '/orders/{order_id}'],
];

const WS_CASE_PAYLOAD = {
  case_code: 'TC_WS_ECHO_001',
  module: 'realtime/websocket',
  name: 'WebSocket /ws/echo - 正向 - 多步回显、关闭码与会话断言',
  case_type: 'positive',
  priority: 'P1',
  review_status: 'draft',
  request: {
    method: 'GET',
    path: '/ws/echo',
    headers: {},
    query: {},
    json_body: null,
    websocket: {
      steps: [
        { action: 'send_text', data: 'hello-apipilot' },
        { action: 'recv', timeout_ms: 3000, expect_contains: 'hello-apipilot' },
        { action: 'send_json', data: { value: 'keyboard' } },
        { action: 'recv', timeout_ms: 3000, expect_contains: 'keyboard' },
        { action: 'send_text', data: 'close' },
        { action: 'recv', timeout_ms: 3000 },
      ],
      connect_timeout_ms: 3000,
      max_messages: 20,
    },
  },
  extract: [
    { var_name: 'ws_keyword', source: 'json', jsonpath: '$.echo.value' },
    { var_name: 'ws_all_text', source: 'text', expression: 'ws_concat' },
  ],
  assertions: [
    { type: 'status_code', target: '', expected: 101 },
    { type: 'ws_message_count_gte', target: '', expected: 2 },
    { type: 'ws_any_message_contains', target: '', expected: 'hello-apipilot' },
    { type: 'ws_last_jsonpath_eq', target: '$.seq', expected: 2 },
    { type: 'ws_close_code_eq', target: '', expected: 1000 },
    { type: 'ttfb_lt', target: '', expected: 3000 },
  ],
  expected_result: '握手返回 HTTP 101，完成 2 帧回显后以关闭码 1000 优雅结束',
};

const SSE_CASE_PAYLOAD = {
  case_code: 'TC_SSE_STREAM_001',
  module: 'realtime/sse',
  name: 'SSE /events/stream - 正向 - 流式事件帧、TTFB 与末帧 JSON 断言',
  case_type: 'positive',
  priority: 'P1',
  review_status: 'draft',
  request: {
    method: 'POST',
    path: '/events/stream',
    headers: {},
    query: {},
    json_body: {
      prompt: 'apipilot',
      chunks: 3,
      delay_ms: 5,
      emit_done: true,
    },
    stream_mode: 'sse',
    max_events: 20,
    stream_timeout_ms: 5000,
    stop_on_data: '[DONE]',
  },
  extract: [
    { var_name: 'sse_concat', source: 'text', expression: 'sse_concat' },
    { var_name: 'sse_finish_reason', source: 'json', jsonpath: '$.finish_reason' },
  ],
  assertions: [
    { type: 'status_code', target: '', expected: 200 },
    { type: 'ttfb_lt', target: '', expected: 3000 },
    { type: 'sse_event_count_gte', target: '', expected: 4 },
    { type: 'sse_any_data_contains', target: '', expected: 'apipilot-2' },
    { type: 'sse_concat_contains', target: '', expected: 'apipilot-3' },
    { type: 'sse_last_jsonpath_eq', target: '$.finish_reason', expected: 'stop' },
  ],
  expected_result: '流式返回不少于 4 个有效事件，聚合文本包含 apipilot-3 且末帧 finish_reason 为 stop',
};

const STABILITY_CASES = [
  {
    case_code: 'TC_STABILITY_A_001',
    name: 'GET /products - 稳定性观察 A - 商品总数动态断言',
  },
  {
    case_code: 'TC_STABILITY_B_001',
    name: 'GET /products - 稳定性观察 B - 商品总数动态断言',
  },
  {
    case_code: 'TC_STABILITY_C_001',
    name: 'GET /products - 稳定性观察 C - 商品总数动态断言',
  },
];

let serverLogTail = '';

function appendServerLog(chunk) {
  serverLogTail = `${serverLogTail}${chunk}`.slice(-8000);
}

/** 从 frontend/node_modules 加载 Playwright Chromium（零新增依赖）。 */
function loadChromium() {
  const requireFromScript = createRequire(import.meta.url);
  const frontendRequire = createRequire(requireFromScript.resolve('../frontend/package.json'));
  for (const moduleName of ['playwright-core', '@playwright/test']) {
    try {
      const loaded = frontendRequire(moduleName);
      if (loaded && loaded.chromium) {
        return loaded.chromium;
      }
    } catch {
      // 继续尝试下一个已安装入口
    }
  }
  throw new Error(
    '未在 frontend/node_modules 找到 playwright-core 或 @playwright/test，请先在 frontend 目录安装依赖。',
  );
}

async function fetchWithTimeout(url, timeoutMs = 3000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { cache: 'no-store', signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function startDemoServer() {
  const distIndex = path.join(REPO_ROOT, 'frontend', 'dist', 'index.html');
  if (!fs.existsSync(distIndex)) {
    throw new Error('未找到 frontend/dist/index.html，请先在 frontend 目录执行 npm run build。');
  }

  const child = spawn('uv', ['run', 'python', 'scripts/e2e_server_runner.py'], {
    cwd: REPO_ROOT,
    env: {
      ...process.env,
      E2E_API_PORT: String(API_PORT),
      E2E_TARGET_PORT: String(TARGET_PORT),
      PYTHONUTF8: '1',
      PYTHONUNBUFFERED: '1',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  });

  let spawnError = null;
  child.on('error', (error) => {
    spawnError = error;
    appendServerLog(`[spawn error] ${error.message}\n`);
  });
  child.stdout?.on('data', (chunk) => {
    const text = chunk.toString('utf8');
    appendServerLog(text);
    if (text.trim()) {
      process.stdout.write(`[server] ${text}`);
    }
  });
  child.stderr?.on('data', (chunk) => {
    const text = chunk.toString('utf8');
    appendServerLog(text);
    if (text.trim()) {
      process.stderr.write(`[server] ${text}`);
    }
  });

  return { child, getSpawnError: () => spawnError };
}

async function waitForHealth(url, label, timeoutMs, serverHandle) {
  const deadline = Date.now() + timeoutMs;
  let lastError = '';
  while (Date.now() < deadline) {
    if (serverHandle.getSpawnError()) {
      throw new Error(`无法启动演示服务：${serverHandle.getSpawnError().message}`);
    }
    if (serverHandle.child.exitCode !== null) {
      throw new Error(`${label} 服务提前退出（exitCode=${serverHandle.child.exitCode}）：\n${serverLogTail}`);
    }
    try {
      const response = await fetchWithTimeout(url, 2500);
      if (response.ok) {
        return;
      }
      lastError = `HTTP ${response.status}`;
    } catch (error) {
      lastError = error instanceof Error ? error.message : String(error);
    }
    await delay(300);
  }
  throw new Error(`等待 ${label} 就绪超时（${url}）：${lastError}\n${serverLogTail}`);
}

async function stopDemoServer(serverHandle) {
  const child = serverHandle?.child;
  if (!child || child.exitCode !== null) {
    return;
  }
  let exited = false;
  const exitPromise = new Promise((resolve) => {
    child.once('exit', () => {
      exited = true;
      resolve();
    });
  });

  if (process.platform === 'win32') {
    // Windows 下 uv 会派生 python/uvicorn 子进程树，使用 taskkill /T /F 保证整棵进程树回收，避免端口残留。
    spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], {
      stdio: 'ignore',
      windowsHide: true,
    });
    await Promise.race([exitPromise, delay(3000)]);
    return;
  }

  child.kill('SIGTERM');
  await Promise.race([exitPromise, delay(5000)]);
  if (!exited && child.exitCode === null) {
    try {
      child.kill('SIGKILL');
    } catch {
      // 忽略已退出时的终止异常
    }
    await Promise.race([exitPromise, delay(2000)]);
  }
}

async function requestJson(method, apiPath, { token = '', body, timeoutMs = 120000 } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const headers = { Accept: 'application/json' };
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }
    let payload;
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      payload = JSON.stringify(body);
    }
    const response = await fetch(`${API_BASE}${apiPath}`, {
      method,
      headers,
      body: payload,
      signal: controller.signal,
    });
    const text = await response.text();
    if (!response.ok) {
      throw new Error(`API ${method} ${apiPath} 失败: HTTP ${response.status} ${text.slice(0, 1500)}`);
    }
    if (!text) {
      return null;
    }
    try {
      return JSON.parse(text);
    } catch {
      return text;
    }
  } catch (error) {
    if (error instanceof Error && error.name === 'AbortError') {
      throw new Error(`API ${method} ${apiPath} 超时（${timeoutMs}ms）`);
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

function buildDomainContext() {
  return {
    business_rules: [
      '订单下单数量 quantity 必须为正整数且不得超过商品当前库存 stock，非法请求必须返回 400/422 或 409。',
      '用户仅可查询与操作本人订单，禁止通过 user_id 或订单 ID 越权读取他人订单，越权必须返回 403/404。',
      '订单状态流转必须遵循状态机，delivered 与 cancelled 为不可逆终态，非法回退必须返回 409 Conflict。',
    ],
    state_machines: [
      {
        entity: 'Order',
        states: ['created', 'paid', 'shipped', 'delivered', 'cancelled'],
        transitions: [
          'created -> paid',
          'paid -> shipped',
          'shipped -> delivered',
          'created -> cancelled',
        ],
        forbidden_transitions: [
          'delivered -> cancelled (409)',
          'cancelled -> paid (409)',
          'delivered -> created (409)',
        ],
        notes: 'delivered / cancelled 为不可逆终态，任何非法流转必须返回 409 Conflict。',
      },
    ],
    error_codes: [
      {
        code: 'INVALID_QUANTITY',
        http_status: 422,
        meaning: '下单数量必须大于 0',
        when: 'POST /orders 请求体 quantity <= 0',
      },
      {
        code: 'INSUFFICIENT_STOCK',
        http_status: 409,
        meaning: '商品库存不足',
        when: '下单 quantity 超过 product.stock',
      },
      {
        code: 'FORBIDDEN_ORDER_ACCESS',
        http_status: 403,
        meaning: '无权访问他人订单资源',
        when: '查询 user_id 与当前登录用户不一致',
      },
      {
        code: 'INVALID_TRANSITION',
        http_status: 409,
        meaning: '非法订单状态流转',
        when: '命中 forbidden_transitions 或不在合法 transitions 中',
      },
    ],
    role_matrix: [
      'admin: 可管理全部商品、库存与订单，禁止绕过状态机终态约束。',
      'buyer: 仅可查看与操作本账号订单，禁止通过 user_id 参数越权查询他人订单。',
      'anonymous: 仅可访问公开商品与健康检查接口，写操作必须返回 401。',
    ],
    code_summary:
      'OrderService.create_order 需校验 quantity > 0 与 stock 充足性；GET /orders 与 GET /orders/{id} 需绑定 current_user.id 归属校验；状态流转校验 forbidden_transitions 并返回 409。',
  };
}

async function runSuiteAndWait(api, suiteId, envId) {
  const accepted = await api('POST', `/api/v1/suites/${suiteId}/run`, {
    env_id: envId,
    include_draft: false,
  });
  const runId = accepted.run_id;
  const terminalStatuses = new Set(['completed', 'failed', 'cancelled', 'timed_out', 'interrupted']);
  const deadline = Date.now() + 240000;
  let detail = null;
  while (Date.now() < deadline) {
    detail = await api('GET', `/api/v1/runs/${runId}`);
    if (detail && terminalStatuses.has(detail.status)) {
      break;
    }
    await delay(350);
  }
  if (!detail || !terminalStatuses.has(detail.status)) {
    throw new Error(`等待测试运行 #${runId} 结束超时`);
  }
  return detail;
}

async function setStabilityExpectedTotal(api, casesToUpdate, expectedTotal) {
  for (const testCase of casesToUpdate) {
    await api('PUT', `/api/v1/cases/${testCase.id}`, {
      assertions: [
        { type: 'status_code', target: '', expected: 200 },
        { type: 'jsonpath_eq', target: '$.data.total', expected: expectedTotal },
      ],
    });
  }
}

async function seedDemoData() {
  const login = await requestJson('POST', '/api/v1/auth/login', {
    body: { username: ADMIN_USERNAME, password: ADMIN_PASSWORD },
  });
  const token = login?.access_token;
  if (!token) {
    throw new Error('管理员登录响应缺少 access_token');
  }
  const api = (method, apiPath, body) => requestJson(method, apiPath, { token, body });

  // 1) 项目 + 持久化领域业务上下文
  const project = await api('POST', '/api/v1/projects', {
    name: PROJECT_NAME,
    description: PROJECT_DESCRIPTION,
  });
  const pid = project.id;
  await api('PUT', `/api/v1/projects/${pid}/domain-context`, buildDomainContext());

  // 2) 本地靶场环境（指向隔离 target_app）
  const environment = await api('POST', `/api/v1/projects/${pid}/environments`, {
    name: ENV_NAME,
    base_url: TARGET_BASE,
    verify_tls: false,
    global_vars: {
      demo_prompt: 'apipilot',
      demo_channel: 'web',
      demo_currency: 'CNY',
    },
    service_urls: {
      gateway: TARGET_BASE,
    },
  });
  const envId = environment.id;

  // 3) 导入 target_app OpenAPI 契约
  const importResult = await api('POST', `/api/v1/projects/${pid}/openapi/import-url`, {
    url: `${TARGET_BASE}/openapi.json`,
  });
  const endpoints = Array.isArray(importResult?.endpoints)
    ? importResult.endpoints
    : await api('GET', `/api/v1/projects/${pid}/endpoints?limit=500&offset=0`);
  const endpointByKey = new Map(
    endpoints.map((endpoint) => [`${String(endpoint.method).toUpperCase()} ${endpoint.path}`, endpoint]),
  );

  // 4) 使用 Mock LLM 为全部接口生成多类用例（保存为待审核草稿）
  const generatedByKey = new Map();
  const allCaseIds = [];
  for (const [method, endpointPath] of GEN_ENDPOINTS) {
    const endpoint = endpointByKey.get(`${method} ${endpointPath}`);
    if (!endpoint) {
      throw new Error(`OpenAPI 导入后缺少接口 ${method} ${endpointPath}`);
    }
    const generated = await api('POST', `/api/v1/endpoints/${endpoint.id}/generate-cases`, {
      strategies: ['positive', 'boundary', 'negative', 'security'],
      coverage_level: 'standard',
      env_id: envId,
      probe: false,
      use_ddt_matrix: true,
      save: true,
    });
    for (const testCase of generated?.cases ?? []) {
      if (typeof testCase?.id === 'number') {
        const caseKey = `${method} ${endpointPath} ${testCase.case_type}`;
        // 项目级领域规则会追加同类业务规则/RBAC 用例；仅保留最先出现的契约模板用例用于有序执行链。
        if (!generatedByKey.has(caseKey)) {
          generatedByKey.set(caseKey, testCase);
        }
        allCaseIds.push(testCase.id);
      }
    }
  }

  // 5) 手工新增 WS / SSE 实时协议用例与 3 条用于 Flaky 雷达演示的稳定性观察用例
  const wsCase = await api('POST', `/api/v1/projects/${pid}/cases`, WS_CASE_PAYLOAD);
  const sseCase = await api('POST', `/api/v1/projects/${pid}/cases`, SSE_CASE_PAYLOAD);
  allCaseIds.push(wsCase.id, sseCase.id);

  const stabilityCases = [];
  for (const item of STABILITY_CASES) {
    const created = await api('POST', `/api/v1/projects/${pid}/cases`, {
      case_code: item.case_code,
      module: 'products/stability',
      name: item.name,
      case_type: 'positive',
      priority: 'P2',
      review_status: 'draft',
      request: {
        method: 'GET',
        path: '/products',
        headers: {},
        query: {},
        json_body: null,
      },
      assertions: [
        { type: 'status_code', target: '', expected: 200 },
        { type: 'jsonpath_eq', target: '$.data.total', expected: 0 },
      ],
      expected_result: 'HTTP 状态码为 200 且商品总数符合校验预期',
    });
    stabilityCases.push(created);
    allCaseIds.push(created.id);
  }

  // 批量批准所有 AI 生成与手工用例，供测试集真实执行
  const uniqueCaseIds = [...new Set(allCaseIds)];
  await api('POST', `/api/v1/projects/${pid}/cases/batch-review`, {
    case_ids: uniqueCaseIds,
    review_status: 'approved',
    acknowledge_high_risk: true,
  });

  const pickGenerated = (method, endpointPath, caseType) => {
    const found = generatedByKey.get(`${method} ${endpointPath} ${caseType}`);
    if (!found) {
      throw new Error(`缺少 AI 生成用例：${method} ${endpointPath} [${caseType}]`);
    }
    return found.id;
  };

  // 6) 编排有序测试集：正向变量串联链 + target_app 预埋缺陷探测 + 实时协议 + 稳定性观察
  const orderedCaseIds = [
    pickGenerated('POST', '/auth/register', 'positive'),
    pickGenerated('POST', '/auth/login', 'positive'),
    pickGenerated('GET', '/health', 'positive'),
    pickGenerated('GET', '/products', 'positive'),
    pickGenerated('GET', '/products/{product_id}', 'positive'),
    pickGenerated('POST', '/orders', 'positive'),
    pickGenerated('GET', '/orders/{order_id}', 'positive'),
    pickGenerated('GET', '/orders', 'positive'),
    pickGenerated('POST', '/orders', 'boundary'),
    pickGenerated('POST', '/orders', 'negative'),
    pickGenerated('GET', '/orders', 'security'),
    wsCase.id,
    sseCase.id,
    ...stabilityCases.map((testCase) => testCase.id),
  ];
  const suite = await api('POST', `/api/v1/projects/${pid}/suites`, {
    name: '电商全链路 · 实时协议与缺陷探测',
    case_ids: orderedCaseIds,
    parallelism: 1,
  });

  // 7) 第一轮：命中 target_app 预埋缺陷，同时稳定性观察用例失败
  const run1 = await runSuiteAndWait(api, suite.id, envId);
  if (!(run1.passed > 0 && run1.failed > 0)) {
    throw new Error(
      `Run #${run1.id} 预期同时包含通过与失败结果，实际 passed=${run1.passed}, failed=${run1.failed}`,
    );
  }

  // 第二轮：修正稳定性用例断言为商品总数 4，使其恢复通过，构造 Flaky 状态翻转轨迹
  await setStabilityExpectedTotal(api, stabilityCases, 4);
  const run2 = await runSuiteAndWait(api, suite.id, envId);

  // 第三轮：A/B 再次改为错误预期 999，C 保持通过，形成 F->P->F / F->P->P 轨迹
  await setStabilityExpectedTotal(api, stabilityCases.slice(0, 2), 999);
  const run3 = await runSuiteAndWait(api, suite.id, envId);

  // 8) 对最终批次全部失败结果执行 AI 根因诊断，并确认存在 real_bug 结果供截图使用
  const diagnoseSummary = await api('POST', `/api/v1/runs/${run3.id}/diagnose-failed`, {
    force: true,
  });
  console.log(
    `[capture] Run #${run3.id} 批量诊断完成：total_failed=${diagnoseSummary.total_failed}, diagnosed=${diagnoseSummary.diagnosed}`,
  );
  const run3Detail = await api('GET', `/api/v1/runs/${run3.id}`);
  const realBugResults = (run3Detail.case_results ?? []).filter(
    (result) => typeof result.ai_diagnosis === 'string' && result.ai_diagnosis.includes('real_bug'),
  );
  if (realBugResults.length === 0) {
    throw new Error('Run 3 中未找到 real_bug AI 诊断结果，无法生成根因诊断截图');
  }
  const targetDiagnosisResult =
    realBugResults.find((result) => String(result.case_name).includes('越权')) ?? realBugResults[0];

  // 9) 创建定时回归任务与校验 Flaky 雷达样本
  await api('POST', `/api/v1/projects/${pid}/schedules`, {
    name: '每日凌晨核心回归',
    suite_id: suite.id,
    env_id: envId,
    cron_expr: '0 2 * * *',
    timezone: 'Asia/Shanghai',
    enabled: true,
  });
  await api('POST', `/api/v1/projects/${pid}/schedules`, {
    name: '每 30 分钟冒烟巡检',
    suite_id: suite.id,
    env_id: envId,
    cron_expr: '*/30 * * * *',
    timezone: 'Asia/Shanghai',
    enabled: true,
  });

  const flakyReport = await api('GET', `/api/v1/projects/${pid}/analytics/flaky`);
  if (!flakyReport || flakyReport.flaky_count < 1) {
    throw new Error(`Flaky 雷达未生成不稳定用例样本：${JSON.stringify(flakyReport)}`);
  }
  console.log(
    `[capture] Flaky 雷达样本：flaky_count=${flakyReport.flaky_count}, analyzed_cases=${flakyReport.analyzed_cases}`,
  );

  return {
    token,
    pid,
    envId,
    suiteId: suite.id,
    runIds: [run1.id, run2.id, run3.id],
    finalRun: run3Detail,
    targetDiagnosisResult,
  };
}

async function settlePage(page) {
  await page.waitForLoadState('networkidle', { timeout: 12000 }).catch(() => {});
  await page
    .evaluate(async () => {
      if (document.fonts && document.fonts.ready) {
        await document.fonts.ready;
      }
    })
    .catch(() => {});
  await page.waitForTimeout(450);
}

async function assertNoErrorToast(page) {
  const errorMessages = page.locator('.n-message--error-type, .n-notification--error-type');
  const count = await errorMessages.count();
  if (count > 0) {
    const texts = await errorMessages.allInnerTexts();
    throw new Error(`截图前检测到错误提示弹窗：${texts.join(' | ').trim()}`);
  }
}

async function takeScreenshot(page, fileName) {
  await assertNoErrorToast(page);
  const outputPath = path.join(ASSETS_DIR, fileName);
  await page.screenshot({
    path: outputPath,
    type: 'png',
    fullPage: false,
    animations: 'disabled',
  });
  const stat = fs.statSync(outputPath);
  console.log(`[capture] 已输出 ${path.relative(REPO_ROOT, outputPath)} (${stat.size} bytes)`);
}

async function captureScreenshots(browser, seed) {
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 2,
    locale: 'zh-CN',
    timezoneId: 'Asia/Shanghai',
    colorScheme: 'light',
  });
  const page = await context.newPage();
  page.setDefaultTimeout(30000);
  page.setDefaultNavigationTimeout(60000);

  const pageErrors = [];
  page.on('pageerror', (error) => pageErrors.push(String(error)));

  try {
    // 登录隔离演示实例，并写入当前项目/环境记忆便于调试工作台自动选中环境
    await page.goto(`${API_BASE}/login`, { waitUntil: 'domcontentloaded' });
    await page.getByPlaceholder(/用户名|admin/i).fill(ADMIN_USERNAME);
    await page.locator('input[type="password"]').first().fill(ADMIN_PASSWORD);
    await page.getByRole('button', { name: /登\s*录/ }).click();
    await page.waitForURL(/\/projects$/, { timeout: 20000 });
    await page.evaluate(
      ({ pid, envId }) => {
        localStorage.setItem('apipilot_active_project_id', String(pid));
        localStorage.setItem('apipilot_active_env_map', JSON.stringify({ [String(pid)]: envId }));
      },
      { pid: seed.pid, envId: seed.envId },
    );

    // 1) 项目总览工作台 + 四大生命周期侧边栏 + 全局 Ctrl+K 命令面板
    console.log('[capture] 1/5 采集项目总览与 Ctrl+K 命令面板...');
    await page.goto(`${API_BASE}/projects/${seed.pid}/overview`, { waitUntil: 'domcontentloaded' });
    await page.locator('.ap-page-title').filter({ hasText: PROJECT_NAME }).first().waitFor({ timeout: 20000 });
    await page.waitForFunction(
      () => {
        const vals = Array.from(document.querySelectorAll('.overview-kpi-grid .ap-kpi-value')).map(
          (el) => (el.textContent || '').trim(),
        );
        return (
          vals.length === 4 &&
          vals.every(Boolean) &&
          Number.parseInt(vals[0], 10) >= 1 &&
          Number.parseInt(vals[1], 10) >= 10
        );
      },
      null,
      { timeout: 20000 },
    );
    await settlePage(page);
    await page.keyboard.press('Control+k');
    await page.locator('.ap-palette-backdrop').waitFor({ state: 'visible', timeout: 10000 });
    await page.locator('.ap-palette-item').first().waitFor({ timeout: 10000 });
    await page.waitForTimeout(250);
    await takeScreenshot(page, SCREENSHOT_FILES.overview);
    await page.keyboard.press('Escape');
    await page.locator('.ap-palette-backdrop').waitFor({ state: 'hidden', timeout: 5000 }).catch(() => {});

    // 2) 用例库双栏调试：真实 Ctrl+Enter 试跑 target_app，展示响应树点选与断言面板
    console.log('[capture] 2/5 采集用例双栏调试与响应 JSON 树点选...');
    await page.goto(`${API_BASE}/projects/${seed.pid}/cases`, { waitUntil: 'domcontentloaded' });
    await page.locator('.n-data-table').first().waitFor({ timeout: 20000 });
    const searchInput = page.getByPlaceholder('搜索编号 / 模块 / 标题');
    await searchInput.fill('获取商品列表并提取商品ID');
    await page.waitForTimeout(550);
    const targetCaseRow = page
      .locator('tbody .n-data-table-tr')
      .filter({ hasText: '获取商品列表并提取商品ID' })
      .first();
    await targetCaseRow.waitFor({ timeout: 20000 });
    await targetCaseRow.getByRole('button', { name: '编辑', exact: true }).click();

    const caseDrawer = page.locator('.n-drawer').filter({ hasText: /编辑用例/ }).last();
    await caseDrawer.waitFor({ state: 'visible', timeout: 15000 });
    await caseDrawer.locator('.debug-toolbar-card').getByText(ENV_NAME).first().waitFor({ timeout: 20000 });
    await caseDrawer.getByRole('button', { name: /立即试跑/ }).waitFor({ timeout: 10000 });

    await page.keyboard.press('Control+Enter');
    const responsePane = caseDrawer.locator('.workbench-right');
    await responsePane.waitFor({ state: 'visible', timeout: 20000 });
    await responsePane.getByText('HTTP 200', { exact: true }).waitFor({ timeout: 30000 });
    await responsePane.locator('.json-line').first().waitFor({ timeout: 15000 });

    // 切到「断言与 DDT」面板，同时展开右侧响应 JSON 树并悬停展示点选提取/断言操作
    await caseDrawer.locator('.n-tabs-tab').filter({ hasText: '断言与 DDT' }).first().click();
    await caseDrawer.locator('.assertion-row').first().waitFor({ timeout: 10000 });

    const itemsLine = responsePane.locator('.json-line').filter({ hasText: 'items' }).first();
    await itemsLine.locator('.toggle-btn').click();
    const firstItemLine = responsePane.locator('.json-line').filter({ hasText: '[0]' }).first();
    await firstItemLine.waitFor({ timeout: 5000 });
    await firstItemLine.locator('.toggle-btn').click();
    await responsePane
      .locator('.json-line')
      .filter({ hasText: 'Mechanical Keyboard Pro' })
      .first()
      .hover();
    await page.waitForTimeout(350);
    await takeScreenshot(page, SCREENSHOT_FILES.debug);

    await page.keyboard.press('Escape');
    await caseDrawer.waitFor({ state: 'hidden', timeout: 5000 }).catch(() => {});

    // 3) 运行详情页 + 预埋缺陷命中后的 real_bug 结构化 AI 根因诊断抽屉
    console.log('[capture] 3/5 采集运行详情与 AI 根因诊断卡片...');
    await page.goto(`${API_BASE}/projects/${seed.pid}/runs/${seed.finalRun.id}`, {
      waitUntil: 'domcontentloaded',
    });
    await page
      .getByText(`执行报告 · Run #${seed.finalRun.id}`, { exact: true })
      .first()
      .waitFor({ timeout: 20000 });
    const targetCaseName = String(seed.targetDiagnosisResult.case_name || '');
    const diagnoseRowMatcher = targetCaseName.includes('越权') ? '越权' : targetCaseName.slice(0, 24);
    const diagnoseRow = page
      .locator('tbody .n-data-table-tr')
      .filter({ hasText: diagnoseRowMatcher })
      .first();
    await diagnoseRow.waitFor({ timeout: 20000 });
    await diagnoseRow.getByRole('button', { name: '快照', exact: true }).click();

    const runDrawer = page.locator('.n-drawer').filter({ hasText: '快照与诊断' }).last();
    await runDrawer.waitFor({ state: 'visible', timeout: 15000 });
    await runDrawer.getByText('真实服务端缺陷', { exact: true }).first().waitFor({ timeout: 20000 });
    await runDrawer.getByText('根因分析', { exact: true }).first().waitFor({ timeout: 10000 });
    await runDrawer.getByText('关键证据', { exact: true }).first().waitFor({ timeout: 10000 });
    await runDrawer.getByText('修复建议', { exact: true }).first().waitFor({ timeout: 10000 });
    await settlePage(page);
    await takeScreenshot(page, SCREENSHOT_FILES.diagnosis);

    // 4) 质量运营页：历史执行趋势 KPI + Flaky 不稳定用例雷达
    console.log('[capture] 4/5 采集质量运营与 Flaky 雷达...');
    await page.goto(`${API_BASE}/projects/${seed.pid}/quality-ops`, { waitUntil: 'domcontentloaded' });
    await page.getByText('质量运营与定时回归', { exact: true }).first().waitFor({ timeout: 20000 });
    await page.waitForFunction(
      () => {
        const vals = Array.from(document.querySelectorAll('.ops-kpi-grid .ap-kpi-value')).map((el) =>
          Number.parseFloat((el.textContent || '').trim()),
        );
        return vals.length === 4 && Number.isFinite(vals[0]) && vals[0] >= 3 && vals[2] >= 1;
      },
      null,
      { timeout: 20000 },
    );
    await page.locator('.n-tabs-tab').filter({ hasText: 'Flaky 不稳定用例雷达' }).first().click();
    await page.locator('tbody .n-data-table-tr').filter({ hasText: 'Flaky' }).first().waitFor({ timeout: 15000 });
    await settlePage(page);
    await takeScreenshot(page, SCREENSHOT_FILES.qualityOps);

    // 5) 项目总览抽屉：持久化领域业务上下文规则编辑器（Order 状态机、禁止流转与错误码规范）
    console.log('[capture] 5/5 采集持久化领域业务上下文规则编辑器...');
    await page.goto(`${API_BASE}/projects/${seed.pid}/overview`, { waitUntil: 'domcontentloaded' });
    await page.locator('.ap-page-title').filter({ hasText: PROJECT_NAME }).first().waitFor({ timeout: 20000 });
    await page.getByRole('button', { name: '领域业务规则', exact: true }).click();

    const domainDrawer = page
      .locator('.n-drawer')
      .filter({ hasText: '项目级持久化领域业务上下文' })
      .last();
    await domainDrawer.waitFor({ state: 'visible', timeout: 15000 });
    await domainDrawer.getByText('实体：Order', { exact: true }).first().waitFor({ timeout: 20000 });
    const forbiddenTag = domainDrawer.getByText(/delivered -> cancelled \(409\)/).first();
    await forbiddenTag.waitFor({ timeout: 10000 });
    await forbiddenTag.scrollIntoViewIfNeeded();
    await settlePage(page);
    await takeScreenshot(page, SCREENSHOT_FILES.domainContext);

    if (pageErrors.length > 0) {
      console.warn(`[capture] 页面运行期存在 ${pageErrors.length} 条 pageerror（供排查）：${pageErrors.join(' | ')}`);
    }
  } finally {
    await context.close().catch(() => {});
  }
}

async function main() {
  console.log(`[capture] 启动隔离演示双服务（API :${API_PORT} / target_app :${TARGET_PORT}）...`);
  let serverHandle = null;
  let browser = null;
  try {
    const chromium = loadChromium();
    fs.mkdirSync(ASSETS_DIR, { recursive: true });
    serverHandle = startDemoServer();
    await waitForHealth(`${TARGET_BASE}/health`, 'target_app', 60000, serverHandle);
    await waitForHealth(`${API_BASE}/health`, 'api_pilot', 90000, serverHandle);
    console.log('[capture] 双服务已就绪，开始通过 HTTP API 播种演示数据...');

    const seed = await seedDemoData();
    console.log(
      `[capture] 演示数据播种完成：project=#${seed.pid}, runs=${seed.runIds.map((id) => `#${id}`).join(' / ')}`,
    );

    browser = await chromium.launch({ headless: true });
    await captureScreenshots(browser, seed);
    console.log('[capture] 全部 5 张 1440x900 @2x 高清 UI 截图生成完成。');
  } catch (error) {
    console.error('[capture] 执行失败:', error);
    if (serverLogTail.trim()) {
      console.error(`[capture] 演示服务日志尾部:\n${serverLogTail}`);
    }
    process.exitCode = 1;
  } finally {
    if (browser) {
      await browser.close().catch(() => {});
    }
    if (serverHandle) {
      await stopDemoServer(serverHandle).catch(() => {});
    }
    console.log('[capture] 子进程与浏览器资源已清理。');
  }
}

main();
