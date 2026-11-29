// Collar Service Worker — handles Web Push notifications without ever seeing plaintext

self.addEventListener('install', () => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('push', (event) => {
  let data = {};
  try {
    data = event.data ? event.data.json() : {};
  } catch {
    data = {};
  }

  const roomId = data.roomId || '';
  const iconUrl = new URL('icon.svg', self.registration.scope).href;
  event.waitUntil(
    self.registration.showNotification('Collar', {
      body: 'New encrypted message from your agent',
      icon: iconUrl,
      badge: iconUrl,
      tag: roomId ? `collar-${roomId}` : 'collar',
      renotify: true,
      data: { roomId },
    })
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const roomId = event.notification.data?.roomId;
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        if (roomId && client.url.includes(`/r/${roomId}`)) {
          return client.focus();
        }
      }
      if (clients.length > 0) return clients[0].focus();
      return self.clients.openWindow(self.registration.scope);
    })
  );
});
