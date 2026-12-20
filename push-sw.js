const MESSAGES = {
  order: '새 주문이 접수됐습니다.',
  inquiry: '새 1대1 문의가 등록됐습니다.',
  test: '휴대폰 알림 테스트입니다.'
};

self.addEventListener('push', (event) => {
  let data;
  try { data = event.data?.json(); } catch { return; }
  if (!Object.hasOwn(MESSAGES, data?.kind) || typeof data.tag !== 'string' ||
      !/^[A-Za-z0-9_-]{24}$/.test(data.tag)) return;
  event.waitUntil(self.registration.showNotification('조앙원단 관리자', {
    body: MESSAGES[data.kind],
    icon: '/push-icon-192.png',
    tag: 'joang-' + data.tag,
    renotify: false
  }));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const destination = new URL('/#staff', self.location.origin).href;
  event.waitUntil((async () => {
    const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    const existing = windows.find((client) => client.url === destination);
    if (existing) return existing.focus();
    return self.clients.openWindow(destination);
  })());
});
