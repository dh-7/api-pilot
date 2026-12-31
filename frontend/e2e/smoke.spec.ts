import { expect, test, type APIRequestContext } from '@playwright/test';

const ADMIN_USER = 'admin';
const ADMIN_PASS = 'E2eAdminPass2026';
const TARGET_URL = process.env.E2E_TARGET_URL || 'http://127.0.0.1:18001';

async function getAdminToken(request: APIRequestContext): Promise<string> {
  const resp = await request.post('/api/v1/auth/login', {
    data: { username: ADMIN_USER, password: ADMIN_PASS },
  });
  expect(resp.ok()).toBeTruthy();
  const body = (await resp.json()) as { access_token: string };
  return body.access_token;
}

async function loginViaUi(page: import('@playwright/test').Page): Promise<void> {
  await page.goto('/login');
  await page.getByPlaceholder(/用户名|admin/i).fill(ADMIN_USER);
  await page.locator('input[type="password"]').first().fill(ADMIN_PASS);
  await page.getByRole('button', { name: /登\s*录/ }).click();
  await expect(page).toHaveURL(/\/projects$/);
}

test.describe.serial('ApiPilot 阶段 3A 黄金路径冒烟', () => {
  let projectId = 0;
  let envId = 0;

  test('1. 登录、创建项目、验证 3 步新手引导卡片与环境鉴权自检', async ({ page, request }) => {
    await loginViaUi(page);

    await page.getByRole('button', { name: /新建项目|创建项目/ }).first().click();
    const projName = `E2E-Smoke-${Date.now()}`;
    const createDialog = page.getByRole('dialog');
    await expect(createDialog).toBeVisible();
    await createDialog.getByPlaceholder(/电商|项目名称/).fill(projName);
    await createDialog.getByRole('button', { name: /^创建并进入$/ }).click();

    await expect(page).toHaveURL(/\/projects\/\d+/);
    const token = await getAdminToken(request);
    const listResp = await request.get('/api/v1/projects', {
      headers: { Authorization: `Bearer ${token}` },
    });
    const projects = (await listResp.json()) as Array<{ id: number; name: string }>;
    const created = projects.find((p) => p.name === projName);
    expect(created).toBeTruthy();
    projectId = created!.id;

    await page.goto(`/projects/${projectId}/overview`);
    await expect(page.getByText('3 步快速上手当前项目')).toBeVisible();

    // 通过 API 创建靶标环境并在 UI 环境页验证可见性
    const envResp = await request.post(`/api/v1/projects/${projectId}/environments`, {
      headers: { Authorization: `Bearer ${token}` },
      data: {
        name: 'e2e-target',
        base_url: TARGET_URL,
        global_vars: {},
      },
    });
    expect(envResp.ok()).toBeTruthy();
    envId = ((await envResp.json()) as { id: number }).id;

    await page.goto(`/projects/${projectId}/environments`);
    await expect(page.getByRole('table').getByText('e2e-target')).toBeVisible();
  });

  test('2. 导入 target_app OpenAPI 并在接口页完成快速试跑', async ({ page, request }) => {
    expect(projectId).toBeGreaterThan(0);
    await loginViaUi(page);
    const token = await getAdminToken(request);
    const specResp = await request.post(`/api/v1/projects/${projectId}/openapi/import-url`, {
      headers: { Authorization: `Bearer ${token}` },
      data: { url: `${TARGET_URL}/openapi.json` },
    });
    expect(specResp.ok()).toBeTruthy();

    await page.goto(`/projects/${projectId}/endpoints`);
    await expect(page.getByText('/products').first()).toBeVisible();
    await expect(page.getByText('/orders').first()).toBeVisible();

    // 验证快速试跑调试接口可用
    const dbgResp = await request.post(`/api/v1/projects/${projectId}/cases/debug`, {
      headers: { Authorization: `Bearer ${token}` },
      data: {
        env_id: envId,
        draft_case: {
          name: 'E2E快速试跑',
          request: { method: 'GET', path: '/health' },
          assertions: [{ type: 'status_code', target: '', expected: 200 }],
        },
      },
    });
    expect(dbgResp.ok()).toBeTruthy();
    const dbgJson = (await dbgResp.json()) as { status: string };
    expect(dbgJson.status).toBe('passed');
  });

  test('3. 多级模块目录树筛选、克隆与服务端分页编排运行测试集', async ({ page, request }) => {
    expect(projectId).toBeGreaterThan(0);
    const token = await getAdminToken(request);
    const authHeaders = { Authorization: `Bearer ${token}` };

    const c1Resp = await request.post(`/api/v1/projects/${projectId}/cases`, {
      headers: authHeaders,
      data: {
        name: '订单子模块用例',
        module: 'orders/create',
        case_type: 'positive',
        request: { method: 'GET', path: '/health' },
        assertions: [{ type: 'status_code', target: '', expected: 200 }],
        review_status: 'approved',
      },
    });
    expect(c1Resp.ok()).toBeTruthy();
    const c1 = (await c1Resp.json()) as { id: number };

    const cloneResp = await request.post(`/api/v1/cases/${c1.id}/clone`, {
      headers: authHeaders,
    });
    expect(cloneResp.ok()).toBeTruthy();

    await loginViaUi(page);
    await page.goto(`/projects/${projectId}/cases`);
    await expect(page.locator('.module-tree-row[title="orders"]')).toBeVisible();
    await expect(page.locator('.module-tree-row[title="orders/create"]')).toBeVisible();
    await page.locator('.module-tree-row[title="orders"]').click();
    await expect(page.getByText('订单子模块用例').first()).toBeVisible();

    // 验证拆包后 CaseFormDrawer 默认聚焦「请求与提取」、折叠补充要素及 YAML 双向切换零报错
    await page.getByRole('button', { name: /新建用例/ }).click();
    await expect(page.getByRole('dialog').getByPlaceholder('/api/orders')).toHaveValue('/health');
    await page.getByRole('dialog').getByText('八大要素', { exact: true }).click();
    await expect(page.getByRole('dialog').getByText(/补充文档要素/)).toBeVisible();
    await page.getByRole('dialog').getByText(/断言与 DDT/).click();
    await expect(page.getByRole('dialog').getByText(/只读数据校验 \(data_checks/)).toBeVisible();
    await page.getByRole('dialog').locator('.n-radio__label', { hasText: 'YAML 源码' }).click();
    await page.getByRole('dialog').locator('.n-radio__label', { hasText: '结构化表单' }).click();
    await page.getByRole('dialog').getByRole('button', { name: /^取消$/ }).click();
    await expect(page.getByRole('dialog')).toBeHidden();

    const suiteResp = await request.post(`/api/v1/projects/${projectId}/suites`, {
      headers: authHeaders,
      data: { name: 'E2E 冒烟套件', case_ids: [c1.id] },
    });
    expect(suiteResp.ok()).toBeTruthy();
    const suite = (await suiteResp.json()) as { id: number };

    await page.goto(`/projects/${projectId}/suites`);
    await expect(page.getByText('E2E 冒烟套件').first()).toBeVisible();

    const runResp = await request.post(`/api/v1/suites/${suite.id}/run`, {
      headers: authHeaders,
      data: { env_id: envId, include_draft: true },
    });
    expect(runResp.ok()).toBeTruthy();
    const run = (await runResp.json()) as { run_id: number };

    await page.goto(`/projects/${projectId}/runs/${run.run_id}`);
    await expect(page.getByText('订单子模块用例').first()).toBeVisible();
  });

  test('4. 确定性失败用例触发 AI 诊断并验证飞书 Webhook 自动识别标签', async ({ page, request }) => {
    expect(projectId).toBeGreaterThan(0);
    const token = await getAdminToken(request);
    const authHeaders = { Authorization: `Bearer ${token}` };

    const failCaseResp = await request.post(`/api/v1/projects/${projectId}/cases`, {
      headers: authHeaders,
      data: {
        name: 'E2E确定性失败用例',
        module: 'orders/verify',
        case_type: 'negative',
        request: { method: 'GET', path: '/health' },
        assertions: [{ type: 'status_code', target: '', expected: 299 }],
        review_status: 'approved',
      },
    });
    expect(failCaseResp.ok()).toBeTruthy();
    const failCase = (await failCaseResp.json()) as { id: number };

    const suiteResp = await request.post(`/api/v1/projects/${projectId}/suites`, {
      headers: authHeaders,
      data: { name: 'E2E 失败诊断套件', case_ids: [failCase.id] },
    });
    const suite = (await suiteResp.json()) as { id: number };

    const runResp = await request.post(`/api/v1/suites/${suite.id}/run`, {
      headers: authHeaders,
      data: { env_id: envId, include_draft: true },
    });
    const run = (await runResp.json()) as { run_id: number };

    // 轮询等待执行结束并触发 AI 诊断
    let detail: { status: string; case_results: Array<{ id: number; status: string }> } | null = null;
    for (let i = 0; i < 40; i += 1) {
      const r = await request.get(`/api/v1/runs/${run.run_id}`, { headers: authHeaders });
      detail = (await r.json()) as typeof detail;
      if (detail && ['completed', 'failed'].includes(detail.status)) {
        break;
      }
      await page.waitForTimeout(300);
    }
    expect(detail?.case_results?.[0]?.status).toBe('failed');
    const crid = detail!.case_results[0].id;
    const diagResp = await request.post(`/api/v1/case-results/${crid}/diagnose`, {
      headers: authHeaders,
      data: {},
    });
    expect(diagResp.ok()).toBeTruthy();
    const diagBody = (await diagResp.json()) as {
      diagnosis_category?: string | null;
      ai_diagnosis?: string | null;
    };
    const diagnosisCategory = (diagBody.diagnosis_category ?? '').trim();
    const aiDiagnosis = (diagBody.ai_diagnosis ?? '').trim();
    expect(diagnosisCategory.length).toBeGreaterThan(0);
    expect(aiDiagnosis.length).toBeGreaterThan(0);

    await loginViaUi(page);
    await page.goto(`/projects/${projectId}/runs/${run.run_id}`);
    await expect(page.getByText('E2E确定性失败用例').first()).toBeVisible();

    // 验证质量运营页飞书 Webhook 渠道识别标签
    await page.goto(`/projects/${projectId}/quality-ops`);
    await page.getByRole('button', { name: /新建定时回归/ }).click();
    await page
      .getByPlaceholder(/open\.feishu\.cn/)
      .fill('https://open.feishu.cn/open-apis/bot/v2/hook/demo-token-123456');
    await expect(page.getByText('已识别：飞书卡片')).toBeVisible();

    // 验证独立多 Tab 快速调试工作台可正常打开并完成真实发包
    await page.goto(`/projects/${projectId}/debug`);
    await expect(page.getByRole('heading', { name: '快速调试工作台', exact: true })).toBeVisible();
    await expect(page.getByText('e2e-target').first()).toBeVisible();
    await page.getByPlaceholder('/api/v1/resource 或 @alias/path').fill('/health');
    await page.getByRole('button', { name: /发送/ }).click();
    await expect(page.getByText('HTTP 200', { exact: true })).toBeVisible();
  });
});
