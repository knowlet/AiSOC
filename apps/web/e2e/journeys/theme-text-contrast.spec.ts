/**
 * Check actual chrome text colors after the stylesheet and theme bootstrap
 * run in a browser. Backend HTTP responses are synthetic fixtures.
 */
import { expect, test } from '@playwright/test';

// Keep HTTP fixtures observable in production builds as well as dev mode.
test.use({ serviceWorkers: 'block' });

for (const theme of ['dark', 'light'] as const) {
  test(`${theme} chrome helper text meets 4.5:1`, async ({ page }, testInfo) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.addInitScript((preference) => {
      localStorage.setItem('aisoc-theme', preference);
    }, theme);
    await page.route('**/api/v1/**', async (route) => {
      await route.fulfill({ status: 503, json: { detail: 'Auxiliary service unavailable in contrast test' } });
    });
    await page.goto('/settings?tab=about');
    await expect(page.locator('html')).toHaveAttribute('data-theme', theme);

    const targets = [
      page.getByRole('banner').getByText('Platform configuration', { exact: true }),
      page.getByRole('navigation', { name: 'Main navigation', exact: true }).getByText('Threat Operations', { exact: true }),
      page.getByRole('link', { name: /AGPL-3.0 License/ }),
    ];
    for (const target of targets) {
      await expect(target).toBeVisible();
      const result = await target.evaluate((element) => {
        const canvas = document.createElement('canvas');
        canvas.width = canvas.height = 1;
        const context = canvas.getContext('2d', { willReadFrequently: true })!;
        function rgba(color: string) {
          context.clearRect(0, 0, 1, 1);
          context.fillStyle = color;
          context.fillRect(0, 0, 1, 1);
          return [...context.getImageData(0, 0, 1, 1).data];
        }
        const ancestors: Element[] = [];
        for (let node: Element | null = element; node; node = node.parentElement) ancestors.unshift(node);
        let background = [255, 255, 255];
        for (const ancestor of ancestors) {
          const style = getComputedStyle(ancestor);
          if (style.backgroundImage !== 'none' || style.opacity !== '1') {
            throw new Error('This contrast fixture expects flat backgrounds without element opacity');
          }
          const [r, g, b, alpha] = rgba(style.backgroundColor);
          background = [r, g, b].map((channel, index) => channel * alpha / 255 + background[index] * (1 - alpha / 255));
        }
        const color = rgba(getComputedStyle(element).color);
        const foreground = color.slice(0, 3).map((channel, index) => channel * color[3] / 255 + background[index] * (1 - color[3] / 255));
        function luminance(rgb: number[]) {
          const channels = rgb.map((value) => {
            const channel = value / 255;
            return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
          });
          return channels[0] * 0.2126 + channels[1] * 0.7152 + channels[2] * 0.0722;
        }
        const text = luminance(foreground);
        const surface = luminance(background);
        return {
          label: element.textContent,
          foreground,
          background,
          ratio: (Math.max(text, surface) + 0.05) / (Math.min(text, surface) + 0.05),
        };
      });
      expect(result.ratio, `${theme} ${result.label}: ${JSON.stringify(result)}`).toBeGreaterThanOrEqual(4.5);
      await testInfo.attach(`${theme}-${result.label}`, { body: JSON.stringify(result, null, 2), contentType: 'application/json' });
    }

    const path = testInfo.outputPath(`${theme}-chrome.png`);
    await page.screenshot({ path, animations: 'disabled' });
    await testInfo.attach(`${theme}-chrome`, { path, contentType: 'image/png' });
  });
}
