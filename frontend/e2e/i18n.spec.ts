import { expect, test } from '@playwright/test';

const ADMIN_USER = 'admin';
const ADMIN_PASS = 'E2eAdminPass2026';

test.describe('前端中英双语实时切换 E2E 回归', () => {
  test('登录页与工作台顶栏 ZH/EN 切换生效、刷新持久化且零控制台报错', async ({ page }) => {
    const consoleErrors: string[] = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        consoleErrors.push(msg.text());
      }
    });
    page.on('pageerror', (err) => {
      consoleErrors.push(String(err));
    });

    // 1. 登录页默认 zh-CN -> 切至 en-US -> 再切回 zh-CN
    await page.goto('/login');
    await expect(page.getByRole('button', { name: '登录工作台' })).toBeVisible();

    const loginToggle = page.locator('[data-testid="login-locale-toggle"]');
    await expect(loginToggle).toBeVisible();
    await loginToggle.click();

    await expect(page.getByRole('button', { name: 'Sign In' })).toBeVisible();
    await expect(page.locator('html')).toHaveAttribute('lang', 'en-US');

    await loginToggle.click();
    await expect(page.getByRole('button', { name: '登录工作台' })).toBeVisible();
    await expect(page.locator('html')).toHaveAttribute('lang', 'zh-CN');

    // 2. 登录进入工作台，通过顶栏切换按钮切至英文并验证刷新持久化
    await page.getByPlaceholder(/用户名|admin/i).fill(ADMIN_USER);
    await page.locator('input[type="password"]').first().fill(ADMIN_PASS);
    await page.getByRole('button', { name: /登\s*录/ }).click();
    await expect(page).toHaveURL(/\/projects$/);

    const shellToggle = page.locator('[data-testid="locale-toggle"]');
    await expect(shellToggle).toBeVisible();
    await shellToggle.click();

    await expect(page.locator('html')).toHaveAttribute('lang', 'en-US');
    await expect(page.getByRole('button', { name: 'LLM Settings' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'New Project' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Import Bundle' })).toBeVisible();

    await page.reload();
    await expect(page.locator('html')).toHaveAttribute('lang', 'en-US');
    await expect(page.getByRole('button', { name: 'LLM Settings' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'New Project' })).toBeVisible();

    // 恢复默认中文，避免影响后续测试会话状态
    await page.locator('[data-testid="locale-toggle"]').click();
    await expect(page.locator('html')).toHaveAttribute('lang', 'zh-CN');
    expect(consoleErrors).toEqual([]);
  });
});
