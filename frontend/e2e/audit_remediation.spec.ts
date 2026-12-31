import { expect, test, type APIRequestContext } from '@playwright/test';

const ADMIN_USER = 'admin';
const ADMIN_PASS = 'E2eAdminPass2026';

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

test.describe('全栈审计修复浏览器 E2E 回归（P0-4 / P0-5 / P1-21 / P2-13）', () => {
  test('P0-4: 慢速 /auth/status 冷启动 /login?oidc_code=... 不闪现 AppShell/admin 且完整保留 oidc_code', async ({
    page,
  }) => {
    let prematureProjectsCalls = 0;
    let exchangedCode: string | null = null;

    // 导航前注入 MutationObserver 持续追踪 .ap-shell 瞬时出现次数，封堵两次采样间的闪烁漏检
    await page.addInitScript(() => {
      const flashGlobal = window as Window & { __apShellFlashCount?: number };
      flashGlobal.__apShellFlashCount = 0;

      const hasShellInNode = (node: Node): boolean => {
        if (node.nodeType !== Node.ELEMENT_NODE) return false;
        const element = node as Element;
        return element.matches('.ap-shell') || element.querySelector('.ap-shell') !== null;
      };

      const bumpFlashCount = (): void => {
        flashGlobal.__apShellFlashCount = (flashGlobal.__apShellFlashCount ?? 0) + 1;
      };

      let observer: MutationObserver | null = null;

      const installObserver = (): boolean => {
        const root = document.documentElement;
        if (!root) return false;
        if (observer) return true;
        observer = new MutationObserver((records) => {
          let sawShell = false;
          for (const record of records) {
            if (record.type === 'childList') {
              for (const addedNode of record.addedNodes) {
                if (hasShellInNode(addedNode)) {
                  sawShell = true;
                  break;
                }
              }
            } else if (
              record.type === 'attributes' &&
              record.target instanceof Element &&
              (record.target.matches('.ap-shell') ||
                record.target.closest('.ap-shell') !== null)
            ) {
              sawShell = true;
            }
            if (sawShell) break;
          }
          if (sawShell || root.querySelector('.ap-shell') !== null) {
            bumpFlashCount();
          }
        });
        observer.observe(root, {
          childList: true,
          subtree: true,
          attributes: true,
          attributeFilter: ['class'],
        });
        // 初始 DOM 若已存在 AppShell 同样计入瞬时出现
        if (root.querySelector('.ap-shell') !== null) {
          bumpFlashCount();
        }
        return true;
      };

      if (installObserver()) return;

      // <html> 尚未解析时先监听 document，待 documentElement 就绪后立即挂载观察器
      const bootstrapObserver = new MutationObserver(() => {
        if (installObserver()) {
          bootstrapObserver.disconnect();
        }
      });
      bootstrapObserver.observe(document, { childList: true, subtree: true });
    });

    await page.route('**/api/v1/projects**', async (route) => {
      prematureProjectsCalls += 1;
      await route.continue();
    });

    await page.route('**/api/v1/auth/status', async (route) => {
      await new Promise((r) => setTimeout(r, 400));
      await route.continue();
    });

    await page.route('**/api/v1/auth/oidc/exchange', async (route) => {
      const body = route.request().postDataJSON() as { code?: string } | null;
      exchangedCode = body?.code ?? null;
      await route.fulfill({
        status: 400,
        contentType: 'application/json',
        body: JSON.stringify({ detail: 'mock oidc exchange captured' }),
      });
    });

    const navPromise = page.goto('/login?oidc_code=test_oidc_code_999', {
      waitUntil: 'domcontentloaded',
    });
    await navPromise;

    await expect.poll(() => exchangedCode, { timeout: 10_000 }).toBe('test_oidc_code_999');
    expect(prematureProjectsCalls).toBe(0);
    await expect(page.locator('.ap-shell')).toHaveCount(0);
    const apShellFlashCount = await page.evaluate(
      () => (window as Window & { __apShellFlashCount?: number }).__apShellFlashCount,
    );
    expect(apShellFlashCount).toBe(0);
  });

  test('P0-5 & P1-21 & P2-13: 尾页删空自动回退第 1 页、命令面板防 IME 误执行、重置筛选零双发', async ({
    page,
    request,
  }) => {
    const token = await getAdminToken(request);
    const authHeaders = { Authorization: `Bearer ${token}` };

    // 创建独立测试项目与 21 条用例（每页 20 条 => 第 2 页仅 1 条尾页用例）
    const projResp = await request.post('/api/v1/projects', {
      headers: authHeaders,
      data: { name: `E2E-Audit-Reg-${Date.now()}` },
    });
    expect(projResp.ok()).toBeTruthy();
    const projectId = ((await projResp.json()) as { id: number }).id;

    for (let i = 1; i <= 21; i += 1) {
      const r = await request.post(`/api/v1/projects/${projectId}/cases`, {
        headers: authHeaders,
        data: {
          name: `分页回归用例_${String(i).padStart(2, '0')}`,
          module: 'pagination',
          case_type: 'positive',
          request: { method: 'GET', path: '/health' },
          assertions: [{ type: 'status_code', target: '', expected: 200 }],
          review_status: 'approved',
        },
      });
      expect(r.ok()).toBeTruthy();
    }

    await loginViaUi(page);
    await page.goto(`/projects/${projectId}/cases`);
    await expect(page.locator('.n-data-table')).toBeVisible();

    // 1. P0-5: 翻至第 2 页 -> 勾选尾页唯一条目 -> 批量删除 -> 自动回退第 1 页且表格/分页器完好
    await page.locator('.n-pagination-item', { hasText: /^2$/ }).click();
    await expect(page.locator('tbody .n-data-table-tr')).toHaveCount(1);

    await page.locator('tbody .n-data-table-tr .n-checkbox').first().click();
    await page.getByRole('button', { name: /批量删除/ }).click();
    const deleteConfirm = page.locator('.n-popconfirm').last();
    await expect(deleteConfirm).toBeVisible();
    await deleteConfirm.getByRole('button', { name: /^(确认|确定)$/ }).click();

    await expect(page.getByText('当前项目暂无测试用例')).toHaveCount(0);
    await expect(page.locator('tbody .n-data-table-tr')).toHaveCount(20);

    // 2. P2-13: 输入搜索词后点击重置，500ms 内只发出 1 次分页查询（零防抖双发）
    const kwInput = page.getByPlaceholder('搜索编号 / 模块 / 标题');
    await kwInput.fill('分页回归用例_01');
    await expect(page.locator('tbody .n-data-table-tr')).toHaveCount(1);

    let resetCaseRequests = 0;
    const reqListener = (req: import('@playwright/test').Request) => {
      if (
        req.method() === 'GET' &&
        req.url().includes(`/api/v1/projects/${projectId}/cases`) &&
        !req.url().includes('/modules')
      ) {
        resetCaseRequests += 1;
      }
    };
    page.on('request', reqListener);
    await page.getByRole('button', { name: /重置/ }).click();
    await expect(page.locator('tbody .n-data-table-tr')).toHaveCount(20);
    await page.waitForTimeout(500);
    page.off('request', reqListener);
    expect(resetCaseRequests).toBe(1);

    // 3. P1-21: CommandPalette Ctrl+K 唤起，IME 组合态回车不误执行，Escape 正常关闭
    await page.keyboard.press('Control+k');
    const paletteDialog = page.locator('.ap-palette-backdrop');
    await expect(paletteDialog).toBeVisible();

    const urlBeforeImeEnter = page.url();
    await page.locator('.ap-palette-input').evaluate((el) => {
      const evt = new KeyboardEvent('keydown', {
        key: 'Enter',
        bubbles: true,
        cancelable: true,
      });
      Object.defineProperty(evt, 'isComposing', { value: true });
      Object.defineProperty(evt, 'keyCode', { value: 229 });
      el.dispatchEvent(evt);
    });
    await expect(paletteDialog).toBeVisible();
    expect(page.url()).toBe(urlBeforeImeEnter);

    await page.keyboard.press('Escape');
    await expect(paletteDialog).toHaveCount(0);
  });
});
