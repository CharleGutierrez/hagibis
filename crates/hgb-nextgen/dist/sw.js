// 🪽 Hagibis Sovereign PWA Studio Service Worker (Hardened v22)
const CACHE_NAME = 'hgb-pwa-v22';
const CDN_CACHE_NAME = 'hgb-pwa-cdn-v22';
const MAX_CACHE_ENTRIES = 120;
const MAX_SHELL_CACHE_ENTRIES = 60;

const ALLOWED_CDN_HOSTS = new Set([
    'cdnjs.cloudflare.com',
    'cdn.jsdelivr.net'
]);

const LOCAL_SHELL_ASSETS = [
    '/',
    '/cockpit',
    '/manifest.json',
    '/icon.svg',
    '/icon-192.png',
    '/icon-512.png',
    '/hgb_kernel.wasm'
];

const OPTIONAL_CDN_ASSETS = [
    'https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css',
    'https://cdn.jsdelivr.net/npm/xterm@5.3.0/css/xterm.min.css',
    'https://cdn.jsdelivr.net/npm/xterm@5.3.0/lib/xterm.min.js',
    'https://cdn.jsdelivr.net/npm/xterm-addon-fit@0.8.0/lib/xterm-addon-fit.min.js',
    'https://cdnjs.cloudflare.com/ajax/libs/monaco-editor/0.45.0/min/vs/loader.min.js',
    'https://cdnjs.cloudflare.com/ajax/libs/monaco-editor/0.45.0/min/vs/editor/editor.main.js',
    'https://cdnjs.cloudflare.com/ajax/libs/monaco-editor/0.45.0/min/vs/editor/editor.main.css',
    'https://cdnjs.cloudflare.com/ajax/libs/monaco-editor/0.45.0/min/vs/editor/editor.main.nls.js'
];

async function trimCache(cacheName, maxEntries) {
    try {
        const cache = await caches.open(cacheName);
        const keys = await cache.keys();
        const excess = keys.length - maxEntries;
        if (excess > 0) {
            await Promise.all(keys.slice(0, excess).map((k) => cache.delete(k)));
        }
    } catch (_) {}
}

function isCacheableResponse(resp) {
    if (!resp || !resp.ok) return false;
    const cc = (resp.headers.get('cache-control') || '').toLowerCase();
    if (cc.includes('no-store') || cc.includes('private')) return false;
    return true;
}

function buildOfflineCdnFallback(pathname) {
    if (pathname.endsWith('.css')) {
        return new Response('/* Hagibis offline CSS fallback */', {
            status: 503,
            headers: { 'Content-Type': 'text/css; charset=utf-8' }
        });
    }
    if (pathname.endsWith('.js')) {
        return new Response('/* Hagibis offline JS unavailable */', {
            status: 503,
            headers: { 'Content-Type': 'application/javascript; charset=utf-8' }
        });
    }
    return new Response(JSON.stringify({ offline: true, fallback: true }), {
        status: 503,
        headers: { 'Content-Type': 'application/json' }
    });
}

self.addEventListener('install', (event) => {
    event.waitUntil((async () => {
        const shellCache = await caches.open(CACHE_NAME);
        await Promise.allSettled(
            LOCAL_SHELL_ASSETS.map(async (url) => {
                try {
                    const resp = await fetch(url, { cache: 'reload' });
                    if (isCacheableResponse(resp)) {
                        await shellCache.put(url, resp);
                    }
                } catch (err) {
                    console.warn('Shell precache notice:', url, err);
                }
            })
        );

        const cdnCache = await caches.open(CDN_CACHE_NAME);
        await Promise.allSettled(
            OPTIONAL_CDN_ASSETS.map(async (url) => {
                try {
                    const resp = await fetch(url, { mode: 'cors' });
                    if (resp && resp.ok && resp.type === 'cors') {
                        await cdnCache.put(url, resp);
                    }
                } catch (err) {
                    console.warn('Optional CDN precache skipped offline:', url, err);
                }
            })
        );

        await self.skipWaiting();
    })());
});

self.addEventListener('activate', (event) => {
    event.waitUntil(
        caches.keys().then((keys) => {
            return Promise.all(
                keys.map((key) => {
                    if (key !== CACHE_NAME && key !== CDN_CACHE_NAME) {
                        return caches.delete(key);
                    }
                })
            );
        }).then(() => self.clients.claim())
    );
});

self.addEventListener('fetch', (event) => {
    let url;
    try {
        url = new URL(event.request.url);
    } catch (_) {
        return;
    }

    const reqHeaders = event.request.headers;
    // Bypass caching for dynamic Axum API routes, WebSockets, auth/token requests, or mutations
    if (
        !url.protocol.startsWith('http') ||
        url.searchParams.has('token') ||
        reqHeaders.has('authorization') ||
        reqHeaders.has('x-hgb-token') ||
        (reqHeaders.get('upgrade') || '').toLowerCase() === 'websocket' ||
        url.pathname.startsWith('/api/') ||
        url.pathname.startsWith('/v1/') ||
        url.pathname.startsWith('/ws/') ||
        url.pathname.startsWith('/cockpit/ws') ||
        url.pathname.startsWith('/cockpit/snapshot') ||
        url.pathname.startsWith('/cockpit/render') ||
        event.request.method !== 'GET'
    ) {
        return;
    }

    const isCdnAsset = ALLOWED_CDN_HOSTS.has(url.hostname.toLowerCase());
    const isWasmKernel = url.pathname === '/hgb_kernel.wasm' || url.pathname.startsWith('/hgb_kernel/');

    // Strategy A: Resilient Stale-While-Revalidate for allowlisted CORS CDN assets (skip Pyodide cache bloat)
    if (isCdnAsset) {
        const skipStore = url.pathname.includes('/pyodide/');
        event.respondWith((async () => {
            const cdnCache = await caches.open(CDN_CACHE_NAME);
            const cached = await cdnCache.match(event.request);
            if (cached) {
                event.waitUntil(
                    fetch(event.request).then(async (networkResp) => {
                        if (!skipStore && networkResp && networkResp.ok && networkResp.type === 'cors') {
                            await cdnCache.put(event.request, networkResp.clone());
                            await trimCache(CDN_CACHE_NAME, MAX_CACHE_ENTRIES);
                        }
                    }).catch(() => {})
                );
                return cached;
            }
            try {
                const networkResp = await fetch(event.request);
                if (!skipStore && networkResp && networkResp.ok && networkResp.type === 'cors') {
                    await cdnCache.put(event.request, networkResp.clone());
                    event.waitUntil(trimCache(CDN_CACHE_NAME, MAX_CACHE_ENTRIES));
                }
                return networkResp;
            } catch (_) {
                return buildOfflineCdnFallback(url.pathname);
            }
        })());
        return;
    }

    // Strategy B: Stale-while-revalidate for unhashed /hgb_kernel.wasm, Cache-First for hashed URLs
    if (isWasmKernel) {
        const isHashed = url.pathname.startsWith('/hgb_kernel/');
        event.respondWith((async () => {
            const shellCache = await caches.open(CACHE_NAME);
            const cached = await shellCache.match(event.request);
            if (cached) {
                if (!isHashed) {
                    event.waitUntil(
                        fetch(event.request).then(async (resp) => {
                            if (resp && resp.ok) {
                                await shellCache.put(event.request, resp.clone());
                            }
                        }).catch(() => {})
                    );
                }
                return cached;
            }
            try {
                const networkResp = await fetch(event.request);
                if (networkResp && networkResp.ok) {
                    await shellCache.put(event.request, networkResp.clone());
                }
                return networkResp;
            } catch (_) {
                return new Response(new Uint8Array(0), {
                    status: 503,
                    headers: { 'Content-Type': 'application/wasm' }
                });
            }
        })());
        return;
    }

    // Strategy C: Network-first with cache fallback for HTML shell & same-origin local routes
    if (url.origin !== self.location.origin) {
        return;
    }
    event.respondWith((async () => {
        const shellCache = await caches.open(CACHE_NAME);
        try {
            const networkResp = await fetch(event.request);
            if (isCacheableResponse(networkResp)) {
                await shellCache.put(event.request, networkResp.clone());
                event.waitUntil(trimCache(CACHE_NAME, MAX_SHELL_CACHE_ENTRIES));
            }
            return networkResp;
        } catch (_) {
            const cached = await shellCache.match(event.request, { ignoreSearch: true });
            if (cached) return cached;
            if (event.request.headers.get('accept')?.includes('text/html')) {
                const rootCached = await shellCache.match('/');
                if (rootCached) return rootCached;
                return new Response(
                    '<!doctype html><html><body style="background:#09090b;color:#f4f4f5;font-family:monospace;padding:24px;"><h2>Hagibis Studio Offline</h2><p>Local server unreachable. Start <code>hgb ide</code> to reconnect backend APIs.</p></body></html>',
                    { status: 503, headers: { 'Content-Type': 'text/html; charset=utf-8' } }
                );
            }
            return new Response(JSON.stringify({ offline: true, error: 'Local server unreachable' }), {
                status: 503,
                headers: { 'Content-Type': 'application/json' }
            });
        }
    })());
});
