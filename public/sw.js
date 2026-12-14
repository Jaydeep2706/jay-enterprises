self.addEventListener('push', function(event) {
  let data = {};

  try {
    data = event.data ? event.data.json() : {};
  } catch (e) {
    data = { body: 'जय इंटरप्राइजेस में नया ऑर्डर आया है।' };
  }

  const title = data.title || 'जय इंटरप्राइजेस';

  const options = {
    body: data.body || 'नया ऑर्डर आया है।',
    icon: '/icon.png',
    badge: '/icon.png',
    data: {
      url: '/admin.html'
    },
    vibrate: [200, 100, 200],
    tag: 'jay-enterprises-new-order'
  };

  event.waitUntil(
    self.registration.showNotification(title, options)
  );
});

self.addEventListener('notificationclick', function(event) {
  event.notification.close();

  event.waitUntil(
    clients.matchAll({
      type: 'window',
      includeUncontrolled: true
    }).then(function(clientList) {
      for (const client of clientList) {
        if ('focus' in client) {
          client.navigate('/admin.html');
          return client.focus();
        }
      }

      return clients.openWindow('/admin.html');
    })
  );
});
