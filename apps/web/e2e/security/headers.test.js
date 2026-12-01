const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { after, before, test } = require('node:test');
const { chromium } = require('@playwright/test');

const web = path.resolve(__dirname, '../..');
const origin = 'http://127.0.0.1:3319';
let child;
let browser;
let logs = '';

function get(url) {
  return new Promise((resolve, reject) => {
    const req = http.get(url, (res) => {
      res.resume();
      resolve({ status: res.statusCode, headers: res.headers });
    });
    req.setTimeout(90_000, () => req.destroy(new Error('HTTP request timed out')));
    req.on('error', reject);
  });
}

before(async () => {
  const production = process.env.AISOC_HEADER_TEST_PRODUCTION === '1';
  child = spawn(process.execPath, [require.resolve('next/dist/bin/next'), production ? 'start' : 'dev',
    ...(!production ? ['--webpack'] : []), '--hostname', '127.0.0.1', '--port', '3319'], {
    cwd: web,
    env: { ...process.env, NEXT_TELEMETRY_DISABLED: '1' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', (chunk) => { logs += chunk; });
  child.stderr.on('data', (chunk) => { logs += chunk; });
  let ready = false;
  for (let attempt = 0; attempt < 120; attempt++) {
    if (child.exitCode !== null || child.signalCode !== null) throw new Error(`Next exited ${child.exitCode ?? child.signalCode}: ${logs}`);
    try { ready = (await get(`${origin}/api/runtime-config`)).status === 200; } catch { /* wait for startup */ }
    if (ready) break;
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  assert.ok(ready, logs);
  browser = await chromium.launch({ headless: true,
    ...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH } : {}),
  });
});

after(async () => {
  await browser?.close();
  if (child && child.exitCode === null && child.signalCode === null) {
    await new Promise((resolve) => {
      child.once('exit', resolve);
      child.kill('SIGTERM');
    });
  }
});

test('real Next responses carry the baseline browser protections', async () => {
  for (const route of ['/login', '/offline.html', '/api/runtime-config']) {
    const response = await get(origin + route);
    assert.equal(response.status, 200, route);
    assert.equal(response.headers['x-content-type-options'], 'nosniff', route);
    assert.equal(response.headers['referrer-policy'], 'strict-origin-when-cross-origin', route);
    assert.equal(response.headers['x-frame-options'], 'SAMEORIGIN', route);
    assert.match(response.headers['content-security-policy'] || '', /frame-ancestors 'self'/, route);
    assert.match(response.headers['content-security-policy'] || '', /object-src 'none'/, route);
    assert.match(response.headers['content-security-policy'] || '', /base-uri 'self'/, route);
    // Inline framework/bootstrap scripts are not subject to an unvalidated
    // script policy in this incremental header rollout.
    assert.doesNotMatch(response.headers['content-security-policy'], /(?:script-src|default-src|require-trusted-types)/);
  }
});

test('hashed fonts retain their immutable caching and correct MIME type', async () => {
  const font = fs.readdirSync(path.join(web, 'public/fonts')).find((name) => name.endsWith('.woff2'));
  assert.ok(font);
  const response = await get(`${origin}/fonts/${font}`);
  assert.equal(response.status, 200);
  assert.equal(response.headers['cache-control'], 'public, max-age=31536000, immutable');
  assert.equal(response.headers['x-content-type-options'], 'nosniff');
  assert.match(response.headers['content-type'], /font\/woff2/);
});

test('Chromium blocks cross-origin framing of the actual login page', async (t) => {
  const embedder = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(`<!doctype html><iframe src="${origin}/login"></iframe>`);
  });
  await new Promise((resolve) => embedder.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => embedder.close(resolve)));
  const page = await browser.newPage();
  t.after(() => page.close());
  const errors = [];
  page.on('console', (message) => { if (message.type() === 'error') errors.push(message.text()); });
  await page.goto(`http://127.0.0.1:${embedder.address().port}`);
  assert.ok(errors.some((message) => /frame-ancestors|X-Frame-Options/.test(message)), errors.join('\n'));
  assert.equal(await page.frameLocator('iframe').locator('input[type="email"]').count(), 0);
});

test('same-origin framing and the normal login form remain usable', async (t) => {
  const page = await browser.newPage();
  t.after(() => page.close());
  await page.goto(`${origin}/login`);
  const email = page.locator('input[type="email"]');
  await email.fill('fixture@example.invalid');
  assert.equal(await email.inputValue(), 'fixture@example.invalid');
  await page.goto(`${origin}/offline.html`);
  await page.setContent(`<iframe src="${origin}/login"></iframe>`);
  const framedEmail = page.frameLocator('iframe').locator('input[type="email"]');
  await framedEmail.fill('fixture@example.invalid');
  assert.equal(await framedEmail.inputValue(), 'fixture@example.invalid');
});
