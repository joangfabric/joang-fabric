const MESSAGES = {
  order: '새 주문이 접수됐습니다.',
  inquiry: '새 1대1 문의가 등록됐습니다.',
  test: '휴대폰 알림 테스트입니다.'
};

/* 알림 종류별로 열 화면: 문의는 B방 미답변 문의, 주문은 B방 미확인 새 주문, 테스트는 B방. */
const DESTINATIONS = {
  inquiry: '/#staff?focus=pendingInquiries',
  order: '/#staff?focus=newOrders',
  test: '/#staff'
};

function destinationFor(kind) {
  return new URL(Object.hasOwn(DESTINATIONS, kind) ? DESTINATIONS[kind] : '/#staff', self.location.origin).href;
}

self.addEventListener('push', (event) => {
  let data;
  try { data = event.data?.json(); } catch { return; }
  if (!Object.hasOwn(MESSAGES, data?.kind) || typeof data.tag !== 'string' ||
      !/^[A-Za-z0-9_-]{24}$/.test(data.tag)) return;
  event.waitUntil(self.registration.showNotification('조앙원단 관리자', {
    body: MESSAGES[data.kind],
    icon: '/push-icon-192.png',
    tag: 'joang-' + data.tag,
    renotify: false,
    data: { kind: data.kind }
  }));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const kind = event.notification.data?.kind;
  const destination = destinationFor(kind);
  event.waitUntil((async () => {
    const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    const existing = windows.find((client) => {
      try { return new URL(client.url).origin === self.location.origin; } catch { return false; }
    });
    if (existing) {
      try {
        if (existing.url === destination) {
          existing.postMessage({ type: 'staff-focus', kind: kind || '' });
        } else {
          const navigated = await existing.navigate(destination);
          if (!navigated) existing.postMessage({ type: 'staff-open', kind: kind || '' });
        }
      } catch {
        try { existing.postMessage({ type: 'staff-open', kind: kind || '' }); } catch {}
      }
      return existing.focus();
    }
    return self.clients.openWindow(destination);
  })());
});
