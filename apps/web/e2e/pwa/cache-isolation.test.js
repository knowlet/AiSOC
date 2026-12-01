// Exercise the shipped worker over HTTP with a real browser and CacheStorage.
// API responses below are labelled fixtures, not a running API/auth/database stack.
const assert = require('node:assert/strict');
const { readFile } = require('node:fs/promises');
const http = require('node:http');
const path = require('node:path');
const { after, before, test } = require('node:test');
const { chromium } = require('@playwright/test');

const publicDir = path.resolve(__dirname, '../../public');
let browser;
let server;
let origin;

before(async () => {
  server = http.createServer(async (req, res) => {
    const pathname = new URL(req.url, 'http://localhost').pathname;
    res.setHeader('Cache-Control', 'no-store');
    if (pathname === '/' || pathname === '/responder') {
      res.setHeader('Content-Type', 'text/html');
      res.end('<!doctype html><title>PWA transport fixture</title><p>Private page fixture</p>');
    } else if (pathname.startsWith('/api/') || pathname === '/auth/session' || pathname === '/dashboard') {
      const code = Number(pathname.match(/status-(\d+)$/)?.[1] || 200);
      res.writeHead(code, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ fixture: true, user: req.headers.authorization || 'anonymous', tenant: req.headers['x-tenant-id'] || 'none' }));
    } else {
      try {
        // Restrict the fixture server to the public files the tests request.
        const files = new Set(['/sw.js', '/offline.html', '/manifest.json', '/favicon.svg',
          '/icons/icon-192.svg', '/icons/icon-512.svg', '/icons/icon-maskable.svg']);
        if (!files.has(pathname)) { res.writeHead(404).end(); return; }
        const type = pathname.endsWith('.js') ? 'application/javascript' : pathname.endsWith('.html') ? 'text/html' : pathname.endsWith('.json') ? 'application/json' : 'image/svg+xml';
        // Only the icon is cacheable; the offline page is precached at install.
        res.setHeader('Cache-Control', pathname.endsWith('.svg') ? 'public, max-age=3600' : 'no-store');
        res.setHeader('Content-Type', type);
        res.end(await readFile(path.join(publicDir, pathname)));
      } catch { res.writeHead(500).end(); }
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  origin = `http://127.0.0.1:${server.address().port}`;
  browser = await chromium.launch({
    headless: true,
    ...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH } : {}),
  });
});

after(async () => {
  await browser?.close();
  if (server) await new Promise((resolve) => server.close(resolve));
});

async function client(t, seedLegacy = false) {
  const context = await browser.newContext();
  t.after(() => context.close());
  const page = await context.newPage();
  await page.goto(origin);
  if (seedLegacy) {
    await page.evaluate(async () => {
      for (const name of ['aisoc-runtime-v1.0.0', 'aisoc-assets-v1.0.0', 'aisoc-shell-v1.0.0', 'unrelated-cache']) {
        await (await caches.open(name)).put('/api/private-fixture', new Response('private fixture'));
      }
    });
  }
  await page.evaluate(async () => {
    await navigator.serviceWorker.register('/sw.js', { scope: '/', updateViaCache: 'none' });
    await navigator.serviceWorker.ready;
  });
  await page.waitForFunction(() => Boolean(navigator.serviceWorker.controller));
  return { context, page };
}

async function request(page, url, user = '', tenant = '', cache = 'no-store') {
  return page.evaluate(async ({ url, user, tenant, cache }) => {
    try {
      const response = await fetch(url, { cache, headers: {
        ...(user ? { Authorization: user } : {}), ...(tenant ? { 'X-Tenant-Id': tenant } : {}),
      } });
      return { status: response.status, body: await response.text() };
    } catch { return { status: 0, body: 'network error' }; }
  }, { url, user, tenant, cache });
}

for (const [name, nextUser, nextTenant] of [
  ['different account and tenant', 'Bearer fixture-b', 'tenant-b'],
  ['same account with a different tenant', 'Bearer fixture-a', 'tenant-b'],
  ['signed-out browser', '', ''],
]) {
  test(`offline API never replays another session for a ${name}`, async (t) => {
    const { context, page } = await client(t);
    const first = await request(page, '/api/private-fixture', 'Bearer fixture-a', 'tenant-a');
    assert.equal(first.status, 200);
    assert.match(first.body, /fixture-a/);
    // The old worker does not extend the event lifetime for its cache.put.
    // Allow that write to finish so this is not an accidental race-based pass.
    await page.waitForTimeout(200);
    await context.setOffline(true);
    const offline = await request(page, '/api/private-fixture', nextUser, nextTenant);
    assert.equal(offline.status, 503);
    assert.equal(JSON.parse(offline.body).offline, true);
    assert.doesNotMatch(offline.body, /fixture-a|tenant-a/);
  });
}

test('online authentication and server errors preserve their HTTP status', async (t) => {
  const { page } = await client(t);
  for (const status of [401, 403, 500]) {
    const response = await request(page, `/api/status-${status}`, 'Bearer fixture-b');
    assert.equal(response.status, status);
  }
});

test('activation removes all previous AiSOC caches while preserving unrelated caches', async (t) => {
  const { page } = await client(t, true);
  const names = await page.evaluate(() => caches.keys());
  assert.ok(names.includes('unrelated-cache'));
  assert.ok(!names.some((name) => name.endsWith('-v1.0.0')));
  const cachedPrivate = await page.evaluate(async () => {
    for (const name of await caches.keys()) {
      if (!name.startsWith('aisoc-')) continue;
      for (const req of await (await caches.open(name)).keys()) {
        const pathname = new URL(req.url).pathname;
        if (pathname.startsWith('/api/') || pathname === '/responder') return true;
      }
    }
    return false;
  });
  assert.equal(cachedPrivate, false);
});

test('auth and React server-component requests cannot enter the static asset cache', async (t) => {
  const { context, page } = await client(t);
  for (const url of ['/auth/session', '/dashboard?_rsc=fixture']) {
    assert.equal((await request(page, url, 'Bearer fixture-a')).status, 200);
  }
  await page.waitForTimeout(200);
  await context.setOffline(true);
  for (const url of ['/auth/session', '/dashboard?_rsc=fixture']) {
    const response = await request(page, url, 'Bearer fixture-b');
    assert.equal(response.status, 0);
    assert.doesNotMatch(response.body, /fixture-a/);
  }
});

test('static icons remain available offline and navigation shows the public offline page', async (t) => {
  const { context, page } = await client(t);
  const icon = await request(page, '/icons/icon-192.svg', '', '', 'reload');
  assert.equal(icon.status, 200);
  await page.waitForFunction(async () => {
    for (const name of await caches.keys()) {
      if (name.startsWith('aisoc-assets-') && await (await caches.open(name)).match('/icons/icon-192.svg')) return true;
    }
    return false;
  });
  await context.setOffline(true);
  // Bypass the browser HTTP cache so only the worker's static cache can pass.
  assert.equal((await request(page, '/icons/icon-192.svg', '', '', 'reload')).body, icon.body);
  await page.goto(`${origin}/responder`);
  assert.ok((await page.locator('h1').allTextContents()).some((text) => /offline/i.test(text)));
  assert.doesNotMatch(await page.locator('body').innerText(), /Private page fixture|last cached triage|Open last cached/);
});

test('credentialed and no-store static requests bypass even an existing static cache entry', async (t) => {
  const { context, page } = await client(t);
  await request(page, '/icons/icon-192.svg', '', '', 'default');
  await context.setOffline(true);
  assert.equal((await request(page, '/icons/icon-192.svg')).status, 0);
  assert.equal((await request(page, '/icons/icon-192.svg', 'Bearer fixture-b', '', 'reload')).status, 0);
});
