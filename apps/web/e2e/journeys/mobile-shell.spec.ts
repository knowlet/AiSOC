/**
 * Responsive chrome and native keyboard behavior in the running console.
 * Only backend HTTP responses are fixtures; layout, routing, focus, and
 * dialog modality are supplied by the actual application and browser.
 */
import { expect, test, type Page } from '@playwright/test';

// Keep HTTP fixtures observable in production builds as well as dev mode.
test.use({ serviceWorkers: 'block' });

const USER = {
  id: 'mobile-shell-browser-test',
  email: 'analyst@example.invalid',
  role: 'admin',
  tenant_id: '88888888-8888-4888-8888-888888888888',
  preferences: {},
};

const CHILD_TENANT = {
  id: '88888888-8888-4888-8888-888888888889',
  name: 'Synthetic child tenant',
  mssp_role: 'child',
};

async function openConsole(page: Page, width: number, mssp = false) {
  await page.setViewportSize({ width, height: 800 });
  await page.addInitScript((user) => {
    localStorage.setItem('aisoc.responder.user', JSON.stringify(user));
    const payload = btoa(JSON.stringify({ sub: user.id, exp: Math.floor(Date.now() / 1000) + 3600 }));
    localStorage.setItem('aisoc.responder.accessToken', `eyJhbGciOiJub25lIn0.${payload}.synthetic-fixture`);
    localStorage.setItem('aisoc-theme', 'dark');
  }, USER);
  await page.route('**/api/v1/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === '/api/v1/auth/me' || path === '/api/v1/auth/me/preferences') {
      await route.fulfill({ json: USER });
    } else if (path === '/api/v1/tenants/me' || path === '/api/v1/tenants/me/identity') {
      await route.fulfill({ json: { id: USER.tenant_id, name: 'Synthetic test tenant', mssp_role: mssp ? 'parent' : null } });
    } else if (path === '/api/v1/mssp/children') {
      await route.fulfill({ json: [CHILD_TENANT] });
    } else {
      await route.fulfill({ status: 503, json: { detail: 'Auxiliary service unavailable in browser test' } });
    }
  });
  await page.goto('/settings?tab=about');
  await expect(page.getByRole('banner').getByRole('heading', { level: 1 })).toHaveText('Settings');
}

for (const width of [320, 375, 390, 768, 1536]) {
  test(`header and its visible controls fit a ${width}px viewport`, async ({ page }, testInfo) => {
    await openConsole(page, width);
    const header = page.getByRole('banner');
    const bounds = await header.boundingBox();
    expect(bounds).not.toBeNull();
    expect(bounds!.x).toBe(width < 768 ? 0 : 240);
    expect(bounds!.x + bounds!.width).toBe(width);
    for (const control of await header.locator('button:visible, a:visible').all()) {
      const box = await control.boundingBox();
      expect(box).not.toBeNull();
      expect(box!.x).toBeGreaterThanOrEqual(bounds!.x);
      expect(box!.x + box!.width).toBeLessThanOrEqual(width);
    }
    const path = testInfo.outputPath(`header-${width}.png`);
    await page.screenshot({ path, animations: 'disabled' });
    await testInfo.attach(`header-${width}`, { path, contentType: 'image/png' });
  });
}

test('closed mobile links cannot take focus and the drawer restores focus on Escape', async ({ page }, testInfo) => {
  await openConsole(page, 375);
  const trigger = page.getByRole('button', { name: 'Open navigation', exact: true, includeHidden: true });
  const nav = page.getByRole('navigation', { name: 'Main navigation', exact: true });
  await expect(nav).not.toBeVisible();
  await expect(trigger).toHaveAttribute('aria-expanded', 'false');
  await trigger.focus();
  await page.keyboard.press('Tab');
  await expect(page.getByRole('button', { name: 'Open command palette' })).toBeFocused();

  await trigger.focus();
  await page.keyboard.press('Enter');
  const dialog = page.getByRole('dialog', { name: 'Navigation', exact: true });
  await expect(dialog).toBeVisible();
  await expect(trigger).toHaveAttribute('aria-expanded', 'true');
  const close = dialog.getByRole('button', { name: 'Close navigation' });
  await expect(close).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(dialog.getByRole('link', { name: 'Dashboard', exact: true })).toBeFocused();
  await page.keyboard.press('Shift+Tab');
  await expect(close).toBeFocused();

  // Native modal inertness must reject even a programmatic focus attempt
  // into the background. A visual overlay alone does not provide this.
  await page.getByRole('button', { name: 'Open command palette', includeHidden: true })
    .evaluate((element) => element.focus());
  await expect(close).toBeFocused();
  const path = testInfo.outputPath('mobile-navigation-open.png');
  await page.screenshot({ path, animations: 'disabled' });
  await testInfo.attach('mobile-navigation-open', { path, contentType: 'image/png' });

  await page.keyboard.press('Escape');
  await expect(dialog).not.toBeVisible();
  await expect(trigger).toHaveAttribute('aria-expanded', 'false');
  await expect(trigger).toBeFocused();
});

for (const width of [320, 768]) {
  test(`time window and tenant remain keyboard reachable at ${width}px`, async ({ page }, testInfo) => {
    await openConsole(page, width, true);
    const mobile = width < 768;
    const openNavigation = async () => {
      if (mobile) await page.getByRole('button', { name: 'Open navigation', exact: true }).click();
    };
    await openNavigation();
    const panel = mobile
      ? page.getByRole('dialog', { name: 'Navigation', exact: true })
      : page.getByRole('complementary', { name: 'Application sidebar' });

    const timeWindow = panel.getByRole('button', { name: 'Time window: Last 24 hours' });
    await timeWindow.focus();
    await page.keyboard.press('Enter');
    const timeOptions = panel.getByRole('listbox', { name: 'Select time window' });
    await expect(timeOptions).toBeVisible();
    const timeBounds = await timeOptions.boundingBox();
    expect(timeBounds!.x).toBeGreaterThanOrEqual(0);
    expect(timeBounds!.y).toBeGreaterThanOrEqual(0);
    expect(timeBounds!.x + timeBounds!.width).toBeLessThanOrEqual(width);
    await page.keyboard.press('Tab');
    await expect(timeOptions.getByRole('option', { name: 'Last hour', exact: true })).toBeFocused();
    await page.keyboard.press('ArrowDown');
    await page.keyboard.press('Enter');
    await expect(panel.getByRole('button', { name: 'Time window: Last 7 days' })).toBeFocused();
    await expect.poll(() => page.evaluate(() => localStorage.getItem('aisoc.timeWindow'))).toBe('7d');

    const tenant = panel.getByRole('button', { name: 'Active tenant: Synthetic test tenant. Click to switch.' });
    await tenant.focus();
    await page.keyboard.press('Enter');
    const tenantOptions = panel.getByRole('dialog', { name: 'Switch tenant', exact: true });
    await expect(tenantOptions).toBeVisible();
    const tenantBounds = await tenantOptions.boundingBox();
    expect(tenantBounds!.x).toBeGreaterThanOrEqual(0);
    expect(tenantBounds!.y).toBeGreaterThanOrEqual(0);
    expect(tenantBounds!.x + tenantBounds!.width).toBeLessThanOrEqual(width);
    await page.keyboard.press('Tab');
    await expect(tenantOptions.getByRole('option', { name: /^Synthetic child tenant/ })).toBeFocused();
    const path = testInfo.outputPath(`context-controls-${width}.png`);
    await page.screenshot({ path, animations: 'disabled' });
    await testInfo.attach(`context-controls-${width}`, { path, contentType: 'image/png' });
    await Promise.all([
      page.waitForEvent('load'),
      page.keyboard.press('Enter'),
    ]);
    await expect.poll(() => page.evaluate(() => localStorage.getItem('aisoc.activeTenantId'))).toBe(CHILD_TENANT.id);
    await openNavigation();
    await expect(panel.getByRole('button', { name: 'Active tenant: Synthetic child tenant. Click to switch.' })).toBeVisible();
    await expect(panel.getByRole('button', { name: 'Time window: Last 7 days' })).toBeVisible();
  });
}

test('close button, backdrop and navigation links all dismiss the mobile drawer', async ({ page }) => {
  await openConsole(page, 390);
  const trigger = page.getByRole('button', { name: 'Open navigation', exact: true, includeHidden: true });
  const dialog = page.getByRole('dialog', { name: 'Navigation', exact: true });
  await trigger.click();
  await expect(dialog).toBeVisible();
  await dialog.getByRole('button', { name: 'Close navigation' }).click();
  await expect(dialog).not.toBeVisible();
  await expect(trigger).toBeFocused();

  await trigger.click();
  await page.mouse.click(380, 400);
  await expect(dialog).not.toBeVisible();
  await expect(trigger).toBeFocused();

  await trigger.click();
  await dialog.getByRole('link', { name: 'Alerts', exact: true }).click();
  await expect(page).toHaveURL(/\/alerts$/, { timeout: 30000 });
  await expect(dialog).not.toBeVisible();
  await expect(trigger).toHaveAttribute('aria-expanded', 'false');
});

test('resizing an open mobile drawer preserves the desktop sidebar and closes on return', async ({ page }) => {
  await openConsole(page, 375);
  await page.getByRole('button', { name: 'Open navigation', exact: true }).click();
  await expect(page.getByRole('dialog', { name: 'Navigation', exact: true })).toBeVisible();

  await page.setViewportSize({ width: 768, height: 800 });
  await expect(page.getByRole('navigation', { name: 'Main navigation', exact: true })).toBeVisible();
  await expect(page.getByRole('complementary', { name: 'Application sidebar' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Open navigation', exact: true })).not.toBeVisible();
  await expect(page.locator(':modal')).toHaveCount(0);

  await page.setViewportSize({ width: 375, height: 800 });
  await expect(page.getByRole('button', { name: 'Open navigation', exact: true })).toHaveAttribute('aria-expanded', 'false');
  await expect(page.getByRole('navigation', { name: 'Main navigation', exact: true })).not.toBeVisible();
});

for (const selector of ['time window', 'tenant'] as const) {
  test(`Escape closes the ${selector} selector before the mobile navigation`, async ({ page }) => {
    await openConsole(page, 375, true);
    const launcher = page.getByRole('button', { name: 'Open navigation', exact: true, includeHidden: true });
    const dialog = page.getByRole('dialog', { name: 'Navigation', exact: true });
    const triggerName = selector === 'time window'
      ? 'Time window: Last 24 hours'
      : 'Active tenant: Synthetic test tenant. Click to switch.';
    const trigger = dialog.getByRole('button', { name: triggerName });
    const popup = selector === 'time window'
      ? dialog.getByRole('listbox', { name: 'Select time window' })
      : dialog.getByRole('dialog', { name: 'Switch tenant', exact: true });
    await launcher.click();
    await trigger.focus();
    await page.keyboard.press('Enter');
    await expect(popup).toBeVisible();

    await page.keyboard.press('Escape');

    await expect(popup).not.toBeVisible();
    await expect(dialog).toBeVisible();
    await expect(trigger).toBeFocused();

    await page.keyboard.press('Escape');

    await expect(dialog).not.toBeVisible();
    await expect(launcher).toBeFocused();

    // A wide-header popup can stay mounted but become CSS-hidden on resize.
    // Its listener must not swallow an Escape intended for the mobile modal.
    await page.setViewportSize({ width: 1536, height: 800 });
    const header = page.getByRole('banner');
    await header.getByRole('button', { name: triggerName }).click();
    const widePopup = selector === 'time window'
      ? header.getByRole('listbox', { name: 'Select time window' })
      : header.getByRole('dialog', { name: 'Switch tenant', exact: true });
    await expect(widePopup).toBeVisible();
    await page.setViewportSize({ width: 375, height: 800 });
    await launcher.focus();
    await page.keyboard.press('Enter');
    await expect(dialog).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(dialog).not.toBeVisible();
    await expect(launcher).toBeFocused();
  });
}
