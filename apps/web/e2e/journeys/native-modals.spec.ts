/**
 * Real browser focus/top-layer behavior on reachable console routes.
 * Backend responses are synthetic transport fixtures; no database writes run.
 */
import { expect, test, type Locator, type Page } from '@playwright/test';

const ALERT_ID = '00000000-0000-4000-8000-000000000051';
const CONNECTOR_ID = '00000000-0000-4000-8000-000000000052';
const now = '2026-12-01T00:00:00Z';

async function mockBackend(page: Page) {
  await page.route('**/api/v1/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    const fixtures: Record<string, unknown> = {
      '/api/v1/auth/me': {
        id: 'modal-fixture-user', email: 'analyst@example.com', role: 'soc_analyst',
        tenant_id: 'modal-fixture-tenant', preferences: {},
      },
      [`/api/v1/alerts/${ALERT_ID}`]: {
        id: ALERT_ID, title: 'Synthetic modal fixture', severity: 'high', status: 'new',
        description: 'Keyboard test fixture', created_at: now, updated_at: now,
        tags: [], mitre_tactics: [], mitre_techniques: [],
        affected_ips: [], affected_hosts: [], affected_users: [],
      },
      '/api/v1/connectors': [{
        id: CONNECTOR_ID, name: 'Synthetic modal connector', connector_type: 'okta',
        is_enabled: true, health_status: 'healthy', connector_config: {},
        events_ingested: 0, created_at: now, updated_at: now,
      }],
      '/api/v1/connectors/catalog': { connectors: [{
        connector_id: 'okta', connector_name: 'Okta', category: 'iam',
        description: 'Synthetic modal schema', fields: [],
      }] },
      '/api/v1/cases': { items: [], total: 0, page: 1, page_size: 25 },
    };
    if (Object.hasOwn(fixtures, path)) {
      await route.fulfill({ json: fixtures[path] });
      return;
    }
    await route.fulfill({ status: 503, json: { detail: 'Auxiliary service unavailable in modal fixture' } });
  });
}

async function expectModalFocus(page: Page, dialog: Locator) {
  await expect(dialog).toBeVisible();
  expect(await dialog.evaluate((element) => element.matches(':modal'))).toBe(true);
  const background = page.locator('button[aria-label="Open command palette"]');
  // Programmatic focus cannot penetrate the native modal's inert background.
  await background.evaluate((element) => (element as HTMLElement).focus());
  await expect.poll(() => dialog.evaluate((element) => element.contains(document.activeElement))).toBe(true);
  for (let step = 0; step < 12; step++) {
    await page.keyboard.press(step < 6 ? 'Tab' : 'Shift+Tab');
    expect(await dialog.evaluate((element) =>
      element.contains(document.activeElement) || document.activeElement === document.body,
    )).toBe(true);
    await expect(background).not.toBeFocused();
  }
}

async function captureModal(page: Page, name: string) {
  const path = test.info().outputPath(`${name}.png`);
  await page.screenshot({ path });
  await test.info().attach(name, { path, contentType: 'image/png' });
}

test.beforeEach(async ({ page }) => { await mockBackend(page); });

test('case promotion enters the top layer, contains focus and restores its trigger', async ({ page }) => {
  await page.goto(`/alerts/${ALERT_ID}`);
  const trigger = page.getByRole('button', { name: 'Create Case', exact: true });
  await trigger.click();
  const dialog = page.getByRole('dialog', { name: 'Create or update case from alert' });
  await expect(dialog.getByLabel('Title', { exact: true })).toBeFocused();
  await expectModalFocus(page, dialog);
  await captureModal(page, 'case-promotion-dialog');
  await page.keyboard.press('Escape');
  await expect(dialog).not.toBeVisible();
  await expect(trigger).toBeFocused();

  await trigger.click();
  await dialog.getByRole('button', { name: 'Close', exact: true }).click();
  await expect(dialog).not.toBeVisible();
  await expect(trigger).toBeFocused();
});

test('connector editing contains keyboard focus and restores Configure on cancel', async ({ page }) => {
  await page.goto('/connectors');
  const trigger = page.getByRole('button', { name: 'Configure Synthetic modal connector' });
  await trigger.click();
  const dialog = page.getByRole('dialog', { name: 'Edit Synthetic modal connector' });
  await expect(dialog.getByLabel(/Instance name/)).toBeFocused();
  await expectModalFocus(page, dialog);
  await captureModal(page, 'connector-editor-dialog');
  await page.keyboard.press('Escape');
  await expect(dialog).not.toBeVisible();
  await expect(trigger).toBeFocused();
});

test('palette supports Escape, visible close and safe light dismiss', async ({ page }) => {
  await page.goto('/cases');
  // Both global tools mount through ClientOnly after the server shell hydrates.
  await expect(page.getByRole('button', { name: 'Open AI Copilot', exact: true })).toBeVisible();
  const trigger = page.getByRole('button', { name: 'Open command palette', exact: true });
  await trigger.click();
  const dialog = page.getByRole('dialog', { name: 'Command palette' });
  await expect(dialog.getByRole('combobox')).toBeFocused();
  await expectModalFocus(page, dialog);
  await captureModal(page, 'command-palette-dialog');
  await page.keyboard.press('Escape');
  await expect(dialog).not.toBeVisible();
  await expect(trigger).toBeFocused();

  await trigger.click();
  await dialog.getByRole('button', { name: 'Close command palette', exact: true }).click();
  await expect(dialog).not.toBeVisible();
  await expect(trigger).toBeFocused();

  await trigger.click();
  const box = await dialog.boundingBox();
  expect(box).not.toBeNull();
  await page.mouse.click(box!.x - 8, box!.y + 10);
  await expect(dialog).not.toBeVisible();
  await expect(trigger).toBeFocused();
});
