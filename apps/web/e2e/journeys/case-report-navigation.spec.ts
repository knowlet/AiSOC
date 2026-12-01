/** The real Next router opens the existing report flow over synthetic API fixtures. */
import { expect, test, type Page } from '@playwright/test';

// Keep synthetic API responses on the page transport instead of a service worker.
test.use({ serviceWorkers: 'block' });

const CASE = {
  id: '33333333-3333-4333-8333-333333333333',
  case_number: 'INC-REPORT-001',
  title: 'Synthetic test: report navigation',
  description: 'A synthetic case without an investigation report.',
  status: 'investigating', severity: 'medium', alert_ids: [], tags: { labels: [] },
  mitre_techniques: [], created_at: '2026-12-01T00:00:00Z', updated_at: '2026-12-01T00:00:00Z',
};

const RUN_ID = '44444444-4444-4444-8444-444444444444';

async function serveCase(page: Page, completed = false) {
  await page.route('**/api/v1/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith(`/investigations/${RUN_ID}/report.md`)) {
      await route.fulfill({ contentType: 'text/markdown', body: '# Synthetic report fixture' });
      return;
    }
    if (path.endsWith(`/investigations/${RUN_ID}/report.pdf`)) {
      await route.fulfill({ status: 503, json: { detail: 'PDF renderer unavailable in browser test' } });
      return;
    }
    const fixtures: Record<string, unknown> = {
      '/api/v1/auth/me': {
        id: 'report-link-test-user', email: 'analyst@example.test', role: 'admin',
        tenant_id: 'report-link-test-tenant', preferences: {},
      },
      '/api/v1/cases': { cases: [CASE], total: 1 },
      [`/api/v1/cases/${CASE.case_number}`]: CASE,
      [`/api/v1/cases/${CASE.case_number}/timeline`]: { events: [] },
      [`/api/v1/cases/${CASE.case_number}/investigations`]: {
        runs: completed ? [{ run_id: RUN_ID, status: 'completed' }] : [],
      },
      [`/api/v1/cases/${CASE.case_number}/investigations/${RUN_ID}`]: {
        run_id: RUN_ID, case_id: CASE.id, status: 'completed',
      },
      '/api/v1/contextual/actions': { actions: [] },
    };
    if (Object.hasOwn(fixtures, path)) {
      await route.fulfill({ json: fixtures[path] });
    } else {
      await route.fulfill({ status: 503, json: { detail: 'Auxiliary service unavailable in browser test' } });
    }
  });
}

test('case-card report link opens the report tab without a fabricated download', async ({ page }, testInfo) => {
  await serveCase(page);

  await page.goto('/cases');
  const detail = page.getByRole('link', { name: CASE.title, exact: true });
  const report = page.getByRole('link', { name: `View Report for ${CASE.title}` });
  await expect(report).toBeVisible();
  await detail.focus();
  await page.keyboard.press('Tab');
  await expect(report).toBeFocused();
  await expect(report).toHaveCSS('opacity', '1');
  await testInfo.attach('case-card-report-synthetic-fixture', {
    body: await page.screenshot(), contentType: 'image/png',
  });

  await page.keyboard.press('Enter');

  await expect(page).toHaveURL(new RegExp(`/cases/${CASE.case_number}\\?tab=report$`));
  await expect(page.getByText('No report yet', { exact: true })).toBeVisible();
  await expect(page.getByText('Run an investigation to generate a report.', { exact: true })).toBeVisible();
  await expect(page.getByText(/Incident report generated/)).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Download PDF', exact: true })).toHaveCount(0);
});

test('the linked report keeps a failed PDF request visible and retryable', async ({ page }) => {
  await serveCase(page, true);
  const downloads: string[] = [];
  page.on('download', (download) => downloads.push(download.suggestedFilename()));

  await page.goto('/cases');
  await page.getByRole('link', { name: `View Report for ${CASE.title}` }).click();

  await expect(page.getByText('# Synthetic report fixture', { exact: true })).toBeVisible();
  const download = page.getByRole('button', { name: 'Download PDF', exact: true });
  for (let attempt = 0; attempt < 2; attempt++) {
    const response = page.waitForResponse((res) => res.url().endsWith(`/investigations/${RUN_ID}/report.pdf`));
    await download.click();
    expect((await response).status()).toBe(503);
    await expect(page.getByText('PDF error: PDF renderer unavailable in browser test')).toBeVisible();
    await expect(download).toBeEnabled();
  }

  expect(downloads).toEqual([]);
  await expect(page.getByText(/Incident report generated/)).toHaveCount(0);
});
