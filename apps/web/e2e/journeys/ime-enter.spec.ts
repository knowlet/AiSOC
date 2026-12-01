/**
 * Exercise real console inputs with browser-dispatched composition key events.
 * These are synthetic IME events and synthetic HTTP fixtures, not an OS IME test.
 */
import { expect, test, type Page } from '@playwright/test';

async function mockBackend(page: Page) {
  const messages: unknown[] = [];
  await page.route('**/api/v1/**', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === '/api/v1/copilot/chat' && request.method() === 'POST') {
      messages.push(request.postDataJSON());
      await route.fulfill({ json: {
        conversationId: 'ime-fixture',
        reply: { id: 'ime-reply', role: 'assistant', content: 'Synthetic test reply', createdAt: '2026-12-01T00:00:00Z' },
      } });
      return;
    }
    if (path === '/api/v1/copilot/conversations') {
      await route.fulfill({ json: { conversations: [] } });
      return;
    }
    if (path === '/api/v1/auth/me') {
      await route.fulfill({ json: {
        id: 'ime-fixture-user', email: 'analyst@example.com', role: 'soc_analyst',
        tenant_id: 'ime-fixture-tenant', preferences: {},
      } });
      return;
    }
    if (path === '/api/v1/cases') {
      await route.fulfill({ json: { items: [], total: 0, page: 1, page_size: 25 } });
      return;
    }
    await route.fulfill({ status: 503, json: { detail: 'Auxiliary service unavailable in IME fixture' } });
  });
  return messages;
}

for (const surface of ['page', 'dock'] as const) {
  for (const composition of [
    { name: 'active composition', isComposing: true, keyCode: 13 },
    { name: 'Safari keyCode 229 confirmation', isComposing: false, keyCode: 229 },
  ]) {
    test(`${surface}: ${composition.name} preserves the draft and ordinary Enter sends once`, async ({ page }) => {
      const messages = await mockBackend(page);
      await page.goto(surface === 'page' ? '/copilot' : '/cases');
      if (surface === 'dock') {
        await page.getByRole('button', { name: 'Open AI Copilot', exact: true }).click();
      }
      const input = page.getByPlaceholder(surface === 'page' ? /Ask anything/ : 'Ask Copilot…');
      await input.fill('調查異常登入');
      await input.dispatchEvent('keydown', {
        key: 'Enter', code: 'Enter', bubbles: true, cancelable: true,
        isComposing: composition.isComposing, keyCode: composition.keyCode,
      });
      await expect(input).toHaveValue('調查異常登入');
      expect(messages).toHaveLength(0);

      await input.press('Shift+Enter');
      await expect(input).toHaveValue('調查異常登入\n');
      expect(messages).toHaveLength(0);
      await input.press('Enter');
      await expect.poll(() => messages.length).toBe(1);
      expect(messages[0]).toMatchObject({ message: '調查異常登入' });
      await expect(input).toHaveValue('');
    });
  }
}
