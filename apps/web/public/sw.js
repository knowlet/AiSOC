/**
 * AiSOC Responder PWA service worker.
 *
 * Responsibilities:
 *  - Public offline page + static asset caching
 *  - Stale-while-revalidate for public icons, fonts, and Next.js static chunks
 *  - Network-only for API calls with an explicit offline error
 *  - Web Push notifications for "agent needs approval" / "P0 alert" / case updates
 *  - notificationclick handling that routes responders directly to the right view
 *
 * Versioning: bump CACHE_VERSION whenever the offline shell or routing strategy
 * changes — clients will discard old caches on activate.
 */

const CACHE_VERSION = 'v1.1.0';
const SHELL_CACHE = `aisoc-shell-${CACHE_VERSION}`;
const ASSET_CACHE = `aisoc-assets-${CACHE_VERSION}`;

// Only public, user-independent files belong in CacheStorage. HTML from an
// authenticated route and RSC/API responses must never survive a session.
const APP_SHELL = [
  '/offline.html',
  '/manifest.json',
  '/favicon.svg',
  '/icons/icon-192.svg',
  '/icons/icon-512.svg',
  '/icons/icon-maskable.svg',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(SHELL_CACHE)
      .then((cache) => cache.addAll(APP_SHELL))
      .catch((err) => console.warn('[sw] public offline files unavailable', err))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  const allowed = new Set([SHELL_CACHE, ASSET_CACHE]);
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(
        keys.filter((key) => key.startsWith('aisoc-') && !allowed.has(key))
          .map((key) => caches.delete(key)),
      ))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET') return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  // Preserve online 401/403/5xx responses and give callers an explicit offline
  // failure. Never look in any cache, even one left by an older worker.
  if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/sse') || url.pathname.startsWith('/ws')) {
    event.respondWith(networkOnly(request));
    return;
  }

  if (request.mode === 'navigate') {
    event.respondWith(navigationStrategy(request));
    return;
  }

  // This allowlist deliberately excludes auth, RSC, downloads and arbitrary
  // same-origin GETs. A future endpoint is network-only until proven public.
  const isPublicAsset = APP_SHELL.includes(url.pathname)
    || url.pathname.startsWith('/_next/static/')
    || url.pathname.startsWith('/icons/')
    || url.pathname.startsWith('/fonts/');
  if (isPublicAsset && !request.headers.has('Authorization') && request.cache !== 'no-store') {
    event.respondWith(staticAsset(request, event));
  }
});

async function networkOnly(request) {
  try {
    return await fetch(request);
  } catch {
    return new Response(JSON.stringify({
      offline: true,
      error: 'You are offline. Reconnect to load current data.',
    }), { status: 503, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
  }
}

async function staticAsset(request, event) {
  const cache = await caches.open(ASSET_CACHE);
  const cached = await cache.match(request);
  const update = fetch(request).then(async (response) => {
    if (response.ok && !response.redirected && !/\b(?:no-store|private)\b/i.test(response.headers.get('Cache-Control') || '')) {
      // A quota/storage failure must not discard a successful network response.
      try { await cache.put(request, response.clone()); } catch { /* best effort */ }
    }
    return response;
  }).catch(() => null);
  event.waitUntil(update.then(() => undefined));
  return cached || await update || new Response('', { status: 503 });
}

async function navigationStrategy(request) {
  try {
    return await fetch(request);
  } catch {
    // Never replay a previously cached authenticated page or RSC payload.
    const offline = await (await caches.open(SHELL_CACHE)).match('/offline.html');
    return offline || new Response('<h1>Offline</h1><p>Reconnect to load current data.</p>', {
      status: 503,
      headers: { 'Content-Type': 'text/html', 'Cache-Control': 'no-store' },
    });
  }
}

// ────────────────────────────────────────────────────────────────────────────
// Web Push
// ────────────────────────────────────────────────────────────────────────────

self.addEventListener('push', (event) => {
  let payload = {};
  try {
    payload = event.data ? event.data.json() : {};
  } catch (err) {
    payload = { title: 'AiSOC', body: event.data ? event.data.text() : 'New event' };
  }

  const {
    title = 'AiSOC',
    body = 'You have a new security event.',
    severity = 'info',
    icon = '/icons/icon-192.svg',
    badge = '/icons/icon-192.svg',
    tag,
    requireInteraction,
    data = {},
    actions = [],
  } = payload;

  // P0/P1 alerts and approval requests should require explicit dismissal so
  // the responder cannot accidentally swipe past a critical incident.
  const critical = severity === 'critical' || severity === 'high' || data.kind === 'approval_required';

  event.waitUntil(
    self.registration.showNotification(title, {
      body,
      icon,
      badge,
      tag: tag || data.tag || `aisoc-${Date.now()}`,
      requireInteraction: requireInteraction ?? critical,
      vibrate: critical ? [200, 100, 200, 100, 200] : [100, 50, 100],
      data,
      actions:
        actions.length > 0
          ? actions
          : data.kind === 'approval_required'
          ? [
              { action: 'approve', title: 'Approve' },
              { action: 'view', title: 'View case' },
            ]
          : [{ action: 'view', title: 'View' }],
    }),
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const data = event.notification.data || {};
  const action = event.action;

  // Build a deep-link URL from the payload so taps land on the exact view.
  let url = '/responder';
  if (data.case_id) url = `/responder/cases/${data.case_id}`;
  else if (data.alert_id) url = `/responder?alert=${data.alert_id}`;
  else if (data.run_id) url = `/responder/cases/${data.case_id || ''}?run=${data.run_id}`;

  if (action === 'approve' && data.approval_id) {
    url = `/responder/approve/${data.approval_id}`;
  }

  event.waitUntil(
    self.clients
      .matchAll({ type: 'window', includeUncontrolled: true })
      .then((clients) => {
        // Reuse an existing /responder window if open.
        for (const client of clients) {
          if (client.url.includes('/responder') && 'focus' in client) {
            client.navigate(url);
            return client.focus();
          }
        }
        if (self.clients.openWindow) return self.clients.openWindow(url);
      }),
  );
});

self.addEventListener('pushsubscriptionchange', (event) => {
  // Browser rotated subscription; re-register with the realtime service so
  // the responder keeps receiving pages without manual re-enrollment.
  event.waitUntil(
    (async () => {
      try {
        const sub = await self.registration.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: event.oldSubscription
            ? event.oldSubscription.options.applicationServerKey
            : undefined,
        });
        await fetch('/api/v1/push/subscribe', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ subscription: sub.toJSON() }),
        });
      } catch (err) {
        console.warn('[sw] failed to refresh push subscription', err);
      }
    })(),
  );
});

// ────────────────────────────────────────────────────────────────────────────
// Background sync (queued approvals when offline)
// ────────────────────────────────────────────────────────────────────────────

self.addEventListener('sync', (event) => {
  if (event.tag === 'aisoc-sync-approvals') {
    event.waitUntil(replayQueuedApprovals());
  }
});

async function replayQueuedApprovals() {
  // Approval mutations made while offline are stored in IndexedDB by the
  // /responder views; on reconnection we drain the queue here. The actual
  // queue impl lives in apps/web/src/lib/pwa.ts (queueApproval /
  // listQueuedApprovals over the 'pending-approvals' IndexedDB store).
  const clients = await self.clients.matchAll();
  clients.forEach((c) => c.postMessage({ type: 'sync-approvals' }));
}

// Allow the page to skipWaiting and activate a new SW immediately.
// Guard against messages from unexpected origins (missing-origin-check mitigation).
self.addEventListener('message', (event) => {
  // Only accept messages from the same origin as the service worker registration.
  if (
    event.origin &&
    event.origin !== self.location.origin
  ) {
    return;
  }
  if (event.data && event.data.type === 'SKIP_WAITING') {
    self.skipWaiting();
  }
});
