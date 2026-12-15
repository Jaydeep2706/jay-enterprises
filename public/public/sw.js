
self.addEventListener('push', function(event) {
  let data = {};

  if (event.data) {
    data = event.data.json();
  }

  const title = data.title || 'जय इंटरप्राइजेस';

  const options = {
    body: data.body || 'आपके यहाँ नया ऑर्डर आया है।',
    icon: '/icon-192.png',
    badge: '/icon-192.png',
    data: {
      url: '/admin.html'
    }
  };

  event.waitUntil(
    self.registration.showNotification(title, options)
  );
});

self.addEventListener('notificationclick', function(event) {
  event.notification.close();

  event.waitUntil(
    clients.openWindow('/admin.html')
  );
});
