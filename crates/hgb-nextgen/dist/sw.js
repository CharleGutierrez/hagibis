// 🪽 Hagibis Sovereign PWA Studio Service Worker (Resilient Per-Asset Precache & Offline Fallbacks)
const CACHE_NAME = 'hgb-pwa-v21';
const CDN_CACHE_NAME = 'hgb-pwa-cdn-v21';
const MAX_CACHE_ENTRIES = 160;
const MAX_SHELL_CACHE_ENTRIES = 120;

const LOCAL_SHELL_ASSETS = [
    '/',
    '/cockpit',
    '/manifest.json',
    '/manifest.webmanifest',
    '/icon.svg',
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

function buildOfflineCdnFallback(pathname) {
    if (pathname.endsWith('.css')) {
        return new Response('/* Hagibis offline CSS fallback */', {
            status: 200,
            headers: { 'Content-Type': 'text/css; charset=utf-8' }
        });
    }
    if (pathname.endsWith('.js')) {
        return new Response('/* Hagibis offline JS fallback */', {
            status: 200,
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
                    if (resp && resp.ok) {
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
                    if (resp && (resp.ok || resp.type === 'opaque')) {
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
    const url = new URL(event.request.url);

    // Bypass caching for dynamic Axum API routes, WebSockets, token-bearing URLs, or mutations
    if (
        !url.protocol.startsWith('http') ||
        url.searchParams.has('token') ||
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

    const isCdnAsset =
        url.hostname.includes('cdnjs.cloudflare.com') ||
        url.hostname.includes('cdn.jsdelivr.net') ||
        url.hostname.includes('cdn.jsdelivr');
    const isWasmKernel = url.pathname === '/hgb_kernel.wasm' || url.pathname.startsWith('/hgb_kernel/');

    // Strategy A: Resilient Cache-First for optional CDN assets (offline fallback if unreachable)
    if (isCdnAsset) {
        event.respondWith((async () => {
            const cdnCache = await caches.open(CDN_CACHE_NAME);
            const cached = await cdnCache.match(event.request);
            if (cached) {
                fetch(event.request).then((networkResp) => {
                    if (networkResp && (networkResp.ok || networkResp.type === 'opaque')) {
                        cdnCache.put(event.request, networkResp.clone());
                    }
                }).catch(() => {});
                return cached;
            }
            try {
                const networkResp = await fetch(event.request);
                if (networkResp && (networkResp.ok || networkResp.type === 'opaque')) {
                    await cdnCache.put(event.request, networkResp.clone());
                    trimCache(CDN_CACHE_NAME, MAX_CACHE_ENTRIES);
                }
                return networkResp;
            } catch (_) {
                return buildOfflineCdnFallback(url.pathname);
            }
        })());
        return;
    }

    // Strategy B: Cache-First for local Wasm microkernel
    if (isWasmKernel) {
        event.respondWith((async () => {
            const shellCache = await caches.open(CACHE_NAME);
            const cached = await shellCache.match(event.request);
            if (cached) return cached;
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
            if (networkResp && networkResp.ok) {
                await shellCache.put(event.request, networkResp.clone());
                trimCache(CACHE_NAME, MAX_SHELL_CACHE_ENTRIES);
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
