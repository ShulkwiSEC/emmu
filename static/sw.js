const CACHE_NAME = 'emmu-v2';
const ASSETS = [
  '/',
  '/static/css/style.css',
  '/static/images/logo.png',
  '/static/images/PWAIMAGES/android/launchericon-192x192.png'
];

self.addEventListener('install', event => {
  self.skipWaiting();
  event.waitUntil(
    caches.open(CACHE_NAME).then(cache => {
      return cache.addAll(ASSETS);
    })
  );
});

self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys().then(keys => {
      return Promise.all(
        keys.filter(key => key !== CACHE_NAME).map(key => caches.delete(key))
      );
    })
  );
});

self.addEventListener('fetch', event => {
  // Simple network-first strategy for dynamic content, cache-first for static
  if (event.request.url.includes('/api/') || event.request.url.includes('/event')) {
    return; // Don't cache API calls
  }

  event.respondWith(
    caches.match(event.request).then(cachedResponse => {
      if (cachedResponse) return cachedResponse;
      return fetch(event.request);
    })
  );
});
