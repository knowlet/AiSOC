/** Real console and keyboard behavior; backend responses are synthetic fixtures. */
import { expect, test } from '@playwright/test';

// Keep synthetic API responses on the page transport instead of a service worker.
test.use({ serviceWorkers: 'block' });

const RULE = {
  id: 'review-only-rule',
  name: 'Synthetic test: review-only community rule',
  description: 'Rule content used only by this browser regression.',
  author: 'Test catalog',
  install_count: 0,
  rating: 0,
  rating_count: 0,
  status: 'approved',
  submitted_at: '2026-12-01T00:00:00Z',
};

test('catalog review cannot claim installation and remains keyboard operable', async ({ page }, testInfo) => {
  const installs: string[] = [];
  await page.route('**/api/v1/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith('/install')) installs.push(path);
    const fixtures: Record<string, unknown> = {
      '/api/v1/auth/me': {
        id: 'catalog-test-user', email: 'analyst@example.test', role: 'admin',
        tenant_id: 'catalog-test-tenant', preferences: {},
      },
      '/api/v1/community/detections': { items: [RULE], total: 1, page: 1, page_size: 24 },
      [`/api/v1/community/detections/${RULE.id}`]: { ...RULE, sigma_yaml: 'title: Synthetic catalog review' },
    };
    if (Object.hasOwn(fixtures, path)) {
      await route.fulfill({ json: fixtures[path] });
    } else {
      await route.fulfill({ status: 503, json: { detail: 'Auxiliary service unavailable in browser test' } });
    }
  });

  await page.goto('/detection/catalog');
  await expect(page.getByText(/Installation is not available/)).toBeVisible();
  await expect(page.getByRole('button', { name: 'Install unavailable' })).toBeDisabled();
  const disclosure = page.getByRole('button', { name: `View rule: ${RULE.name}` });
  await disclosure.focus();
  await page.keyboard.press('Enter');
  await expect(page.getByText('title: Synthetic catalog review')).toBeVisible();
  const hide = page.getByRole('button', { name: `Hide rule: ${RULE.name}` });
  await expect(hide).toBeFocused();
  await expect(hide).toHaveAttribute('aria-expanded', 'true');
  await testInfo.attach('catalog-review-synthetic-fixture', {
    body: await page.screenshot(), contentType: 'image/png',
  });
  await page.keyboard.press('Space');
  await expect(disclosure).toHaveAttribute('aria-expanded', 'false');
  await expect(page.getByText('title: Synthetic catalog review')).toHaveCount(0);
  await expect(page.getByText('✓ Installed')).toHaveCount(0);
  expect(installs).toEqual([]);
});
