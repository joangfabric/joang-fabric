const MESSAGES = {
  order: '새 주문이 접수됐습니다.',
  inquiry: '새 1대1 문의가 등록됐습니다.',
  shipment: '주문하신 상품을 발송했습니다.',
  test: '휴대폰 알림 테스트입니다.'
};

/* 관리자 알림은 B방을, 손님 배송 알림은 마이페이지를 엽니다. */
const DESTINATIONS = {
  inquiry: '/#staff?focus=pendingInquiries',
  order: '/#staff?focus=newOrders',
  shipment: '/#my-orders',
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
  event.waitUntil(self.registration.showNotification(data.kind === 'shipment' ? '조앙원단' : '조앙원단 관리자', {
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
          existing.postMessage({ type: kind === 'shipment' ? 'shipment-open' : 'staff-focus', kind: kind || '' });
          return existing.focus();
        }
        if (await existing.navigate(destination)) return existing.focus();
      } catch {}
      try {
        existing.postMessage({ type: kind === 'shipment' ? 'shipment-open' : 'staff-open', kind: kind || '' });
      } catch {}
      return existing.focus();
    }
    return self.clients.openWindow(destination);
  })());
});
