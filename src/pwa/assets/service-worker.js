const CACHE_VERSION = '__ASSET_STAMP__';
const APP_NAME = __APP_NAME__;
const CACHE_NAME = `${APP_NAME}-cache-${CACHE_VERSION}`;
const STRINGS_CACHE = `${APP_NAME}-offline-strings`;
const PRECACHE_ASSETS = __PRECACHE_ASSETS__;
const NAV_TIMEOUT_MS = 8000;
const FETCH_TIMEOUT_MS = 30000;
const MAX_CACHE_BYTES = 50 * 1024 * 1024;
const STATIC_TTL_MS = 7 * 24 * 60 * 60 * 1000;
let offlineDisabled = false;
const pendingFetches = new Set();
const VARIANT_KEY = new URL('/__offline/current-variant', self.location.origin).href;
const validVariant = value => /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value);
const offlineKey = (variant, url) => new Request(new URL(`/__offline/${variant}${url.pathname}${url.search}`, self.location.origin));

self.addEventListener('install', event => {
  event.waitUntil((async () => {
    await preCacheAssets();
    if (!self.registration.active) await self.skipWaiting();
  })());
});

self.addEventListener('activate', event => {
  event.waitUntil((async () => {
    const names = await caches.keys();
    await Promise.all(names
      .filter(name => name.startsWith(`${APP_NAME}-cache-`) && name !== CACHE_NAME)
      .map(name => caches.delete(name)));
    await pruneExpiredStaticAssets();
    await self.clients.claim();
  })());
});

self.addEventListener('message', event => {
  if (event.data?.type === 'SKIP_WAITING') self.skipWaiting();
  if (event.data?.type === 'DISABLE_OFFLINE') {
    event.waitUntil((async () => {
      offlineDisabled = true;
      await Promise.allSettled(Array.from(pendingFetches));
      const names = await caches.keys();
      await Promise.all(names.filter(name => name.startsWith(`${APP_NAME}-`)).map(name => caches.delete(name)));
      event.ports[0]?.postMessage({ type: 'OFFLINE_DISABLED' });
    })());
  }
  if (event.data?.type === 'OFFLINE_VARIANT' && validVariant(event.data.variant || '')) {
    event.waitUntil(caches.open(CACHE_NAME).then(cache => cache.put(VARIANT_KEY, new Response(event.data.variant))));
  }
});

self.addEventListener('push', event => {
  let data = {};
  try {
    data = event.data?.json() || {};
  } catch (_) {
    data = { body: event.data?.text() || '' };
  }
  const target = safeNotificationURL(data.url);
  event.waitUntil(self.registration.showNotification(data.title || __APP_NAME__, {
    body: data.body || '',
    icon: '/static/icons/icon-192.png?v=__ASSET_STAMP__',
    badge: '/static/icons/icon-72.png?v=__ASSET_STAMP__',
    data: { url: target },
    actions: Array.isArray(data.actions) ? data.actions : [],
  }));
});

self.addEventListener('notificationclick', event => {
  event.notification.close();
  const target = safeNotificationURL(event.notification.data?.url);
  event.waitUntil((async () => {
    const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const client of windows) {
      if (new URL(client.url).href === target && 'focus' in client) return client.focus();
    }
    return self.clients.openWindow(target);
  })());
});

self.addEventListener('fetch', event => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin) return;
  if (url.pathname === '/api' || url.pathname.startsWith('/api/')) return;

  if (request.mode === 'navigate') {
    trackFetch(event, navigate(request, event));
    return;
  }

  if (url.pathname.startsWith('/static/')) {
    trackFetch(event, staticAsset(request));
    return;
  }

});

async function preCacheAssets() {
  const estimate = await storageEstimate();
  if (estimate.quota && estimate.usage + 5 * 1024 * 1024 > estimate.quota * 0.9) {
    throw new Error('insufficient browser storage for the offline assets');
  }
  const cache = await caches.open(CACHE_NAME);
  for (const asset of PRECACHE_ASSETS) {
    const response = await withTimeout(fetch(asset, { cache: 'reload' }), FETCH_TIMEOUT_MS);
    if (!response.ok || response.redirected) throw new Error('offline asset could not be fetched');
    await storeResponse(cache, new Request(asset), response);
  }
}

function trackFetch(event, promise) {
  pendingFetches.add(promise);
  promise.then(
    () => pendingFetches.delete(promise),
    () => pendingFetches.delete(promise),
  );
  event.respondWith(promise);
}

function navigate(request, event) {
  if (offlineDisabled) return fetchNavigation(request);
  const network = fetchNavigation(request);
  event.waitUntil(network.then(response => updatePublicPage(request, response)).catch(() => {}));
  return network.catch(async () => {
      try {
        const cache = await caches.open(CACHE_NAME);
        const storedVariant = await cache.match(VARIANT_KEY);
        const variant = storedVariant ? await storedVariant.text() : '';
        const cached = validVariant(variant) ? await cache.match(offlineKey(variant, new URL(request.url))) : null;
        return cached || await offlineFallbackResponse();
      } catch (_) {
        return offlineFallbackResponse();
      }
    });
}

async function updatePublicPage(request, response) {
  if (offlineDisabled) return;
  const url = new URL(request.url);
  const variant = response.headers.get('X-Offline-Variant') || '';
  const cacheable = response.ok && !response.redirected && response.headers.get('X-Offline-Cache') === 'public' && validVariant(variant);
  const cache = await caches.open(CACHE_NAME);
  if (cacheable) {
    await storeResponse(cache, offlineKey(variant, url), response);
    return;
  }
  const wanted = url.pathname + url.search;
  for (const key of await cache.keys()) {
    const keyURL = new URL(key.url);
    const path = keyURL.pathname + keyURL.search;
    if (!path.startsWith('/__offline/')) continue;
    const remainder = path.slice('/__offline/'.length);
    const separator = remainder.indexOf('/');
    if (separator > 0 && remainder.slice(separator) === wanted) await cache.delete(key);
  }
}

async function staticAsset(request) {
  if (offlineDisabled) return fetch(request);
  try {
    const cache = await caches.open(CACHE_NAME);
    if (offlineDisabled) return fetch(request);
    const cached = await cache.match(request);
    if (cached && !expiredStatic(cached)) return cached;
    if (cached) await cache.delete(request);
    const response = await withTimeout(fetch(request), FETCH_TIMEOUT_MS);
    if (response.ok && !response.redirected) await storeResponse(cache, request, response);
    return response;
  } catch (_) {
    return new Response('', { status: 504, statusText: 'Gateway Timeout' });
  }
}

function withTimeout(promise, milliseconds) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      const error = new Error('request timed out');
      error.name = 'TimeoutError';
      reject(error);
    }, milliseconds);
    promise.then(
      value => { clearTimeout(timer); resolve(value); },
      error => { clearTimeout(timer); reject(error); },
    );
  });
}

async function fetchNavigation(request) {
  const deadline = Date.now() + NAV_TIMEOUT_MS;
  try {
    return await withTimeout(fetch(request), NAV_TIMEOUT_MS);
  } catch (error) {
    if (error?.name === 'TimeoutError') throw error;
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw error;
    return withTimeout(fetch(request), remaining);
  }
}

async function storageEstimate() {
  if (!self.navigator.storage?.estimate) return { usage: 0, quota: 0 };
  try {
    const estimate = await self.navigator.storage.estimate();
    return { usage: estimate.usage || 0, quota: estimate.quota || 0 };
  } catch (_) {
    return { usage: 0, quota: 0 };
  }
}

async function storeResponse(cache, request, response) {
  if (offlineDisabled) return;
  try {
    const body = response.clone();
    const size = Number(body.headers.get('Content-Length')) || (await body.clone().arrayBuffer()).byteLength;
    if (size > MAX_CACHE_BYTES) return;
    const estimate = await storageEstimate();
    if (offlineDisabled) return;
    if (estimate.quota && estimate.usage + size > estimate.quota * 0.9) return;
    const headers = new Headers(response.headers);
    headers.set('X-PWA-Cached-At', String(Date.now()));
    headers.set('X-PWA-Cached-Bytes', String(size));
    await cache.put(request, new Response(response.clone().body, {
      status: response.status,
      statusText: response.statusText,
      headers,
    }));
    await trimCache(cache);
  } catch (_) {
    // Cache quota, unsupported responses, and storage errors never break the page.
  }
}

async function trimCache(cache) {
  const keys = await cache.keys();
  const entries = [];
  let total = 0;
  for (const request of keys) {
    const response = await cache.match(request);
    if (!response) continue;
    const size = Number(response.headers.get('X-PWA-Cached-Bytes')) || Number(response.headers.get('Content-Length')) || 0;
    const timestamp = Number(response.headers.get('X-PWA-Cached-At')) || 0;
    total += size;
    entries.push({ request, size, timestamp });
  }
  entries.sort((left, right) => left.timestamp - right.timestamp);
  while (total > MAX_CACHE_BYTES && entries.length > 1) {
    const oldest = entries.shift();
    await cache.delete(oldest.request);
    total -= oldest.size;
  }
}

function expiredStatic(response) {
  const timestamp = Number(response.headers.get('X-PWA-Cached-At'));
  return timestamp > 0 && Date.now() - timestamp > STATIC_TTL_MS;
}

async function pruneExpiredStaticAssets() {
  const cache = await caches.open(CACHE_NAME);
  for (const request of await cache.keys()) {
    if (!new URL(request.url).pathname.startsWith('/static/')) continue;
    const response = await cache.match(request);
    if (response && expiredStatic(response)) await cache.delete(request);
  }
}

const DEFAULT_STRINGS = {
  lang: 'en', dir: 'ltr', title: 'Offline', heading: 'You are offline',
  message: 'This page could not be loaded and no cached copy is available. Check your connection and try again.',
};

async function offlineFallbackResponse() {
  let strings = DEFAULT_STRINGS;
  try {
    const cache = await caches.open(STRINGS_CACHE);
    const response = await cache.match('/offline-strings.json');
    if (response) strings = { ...DEFAULT_STRINGS, ...await response.json() };
  } catch (_) {
    strings = DEFAULT_STRINGS;
  }
  const esc = value => String(value).replace(/[&<>\"]/g, character => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;',
  }[character]));
  const html = '<!doctype html><html lang="' + esc(strings.lang) + '" dir="' + esc(strings.dir) + '"><head>'
    + '<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
    + '<meta name="theme-color" content="#282a36"><title>' + esc(strings.title) + '</title></head><body><main>'
    + '<h1>' + esc(strings.heading) + '</h1><p>' + esc(strings.message) + '</p></main></body></html>';
  return new Response(html, {
    status: 503,
    statusText: 'Service Unavailable',
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

function safeNotificationURL(value) {
  try {
    const url = new URL(value || '/', self.location.origin);
    return url.origin === self.location.origin ? url.href : self.location.origin + '/';
  } catch (_) {
    return self.location.origin + '/';
  }
}
