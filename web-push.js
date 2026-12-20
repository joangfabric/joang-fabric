// RFC 8291 aes128gcm and RFC 8292 VAPID using standard Web Crypto only.
const encoder = new TextEncoder();
const bytes = (value) => encoder.encode(value);
const PUSH_HOSTS = new Set(['fcm.googleapis.com', 'updates.push.services.mozilla.com', 'web.push.apple.com']);

export function encodeBase64Url(buffer) {
  return btoa(String.fromCharCode(...new Uint8Array(buffer))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function decodeBase64Url(value, size) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value) || value.length !== Math.ceil(size * 4 / 3)) {
    throw new Error('invalid_key');
  }
  const raw = Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), (char) => char.charCodeAt(0));
  if (raw.length !== size || encodeBase64Url(raw) !== value) throw new Error('invalid_key');
  return raw;
}

function concat(...parts) {
  const result = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

export function pushEndpoint(value) {
  if (typeof value !== 'string' || value.length > 2048) return null;
  try {
    const url = new URL(value);
    const allowed = PUSH_HOSTS.has(url.hostname) || url.hostname.endsWith('.push.apple.com') ||
      url.hostname.endsWith('.notify.windows.com');
    if (url.protocol !== 'https:' || !allowed || url.username || url.password || url.port ||
        url.hash || url.pathname === '/' || url.href !== value) return null;
    return url;
  } catch {
    return null;
  }
}

export async function validatePushSubscription(subscription) {
  if (!pushEndpoint(subscription?.endpoint)) return false;
  try {
    decodeBase64Url(subscription.keys?.auth, 16);
    await crypto.subtle.importKey('raw', decodeBase64Url(subscription.keys?.p256dh, 65),
      { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    return true;
  } catch {
    return false;
  }
}

export function pushConfig(env) {
  try {
    const publicKey = env.VAPID_PUBLIC_KEY;
    const publicBytes = decodeBase64Url(publicKey, 65);
    decodeBase64Url(env.VAPID_PRIVATE_KEY, 32);
    const subject = env.VAPID_SUBJECT;
    const subjectUrl = new URL(subject);
    if (publicBytes[0] !== 4 || subject.length > 254 ||
        !['mailto:', 'https:'].includes(subjectUrl.protocol) || !subjectUrl.pathname && !subjectUrl.hostname) return null;
    return { publicKey, publicBytes, privateKey: env.VAPID_PRIVATE_KEY, subject };
  } catch {
    return null;
  }
}

async function vapidAuthorization(config, audience) {
  const point = config.publicBytes;
  const signer = await crypto.subtle.importKey('jwk', {
    kty: 'EC', crv: 'P-256',
    x: encodeBase64Url(point.slice(1, 33)), y: encodeBase64Url(point.slice(33, 65)), d: config.privateKey
  }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const header = encodeBase64Url(bytes(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const claims = encodeBase64Url(bytes(JSON.stringify({
    aud: audience, exp: Math.floor(Date.now() / 1000) + 3600, sub: config.subject
  })));
  const token = header + '.' + claims;
  const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signer, bytes(token));
  return 'vapid t=' + token + '.' + encodeBase64Url(signature) + ', k=' + config.publicKey;
}

async function hkdf(material, salt, info, length) {
  const key = await crypto.subtle.importKey('raw', material, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, length * 8));
}

async function encryptPush(subscription, payload) {
  const receiver = decodeBase64Url(subscription.p256dh, 65);
  const auth = decodeBase64Url(subscription.auth, 16);
  const curve = { name: 'ECDH', namedCurve: 'P-256' };
  const [peer, pair] = await Promise.all([
    crypto.subtle.importKey('raw', receiver, curve, false, []),
    crypto.subtle.generateKey(curve, false, ['deriveBits'])
  ]);
  const [secret, publicKey] = await Promise.all([
    crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, pair.privateKey, 256),
    crypto.subtle.exportKey('raw', pair.publicKey)
  ]);
  const sender = new Uint8Array(publicKey);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const ikm = await hkdf(secret, auth, concat(bytes('WebPush: info\0'), receiver, sender), 32);
  const [contentKey, nonce] = await Promise.all([
    hkdf(ikm, salt, bytes('Content-Encoding: aes128gcm\0'), 16),
    hkdf(ikm, salt, bytes('Content-Encoding: nonce\0'), 12)
  ]);
  const key = await crypto.subtle.importKey('raw', contentKey, 'AES-GCM', false, ['encrypt']);
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, concat(bytes(payload), Uint8Array.of(2)));
  // Single final record, record size 4096, uncompressed P-256 key ID.
  return concat(salt, Uint8Array.of(0, 0, 16, 0, sender.length), sender, new Uint8Array(ciphertext));
}

export async function sendWebPush(config, subscription, kind, source, ttl = 3600) {
  const endpoint = pushEndpoint(subscription.endpoint);
  if (!endpoint) return 410;
  const digest = await crypto.subtle.digest('SHA-256', bytes(kind + ':' + source));
  const tag = encodeBase64Url(new Uint8Array(digest).slice(0, 18));
  const [authorization, body] = await Promise.all([
    vapidAuthorization(config, endpoint.origin),
    encryptPush(subscription, JSON.stringify({ kind, tag }))
  ]);
  const response = await fetch(endpoint, {
    method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(6500),
    headers: { Authorization: authorization, 'Content-Encoding': 'aes128gcm',
      'Content-Type': 'application/octet-stream', TTL: String(ttl), Topic: tag },
    body
  });
  if (response.body) await response.body.cancel().catch(() => {});
  return response.status;
}

export async function drainWebPush(env, shipment = false) {
  const config = pushConfig(env);
  const db = env.ORDERS_DB;
  if (!config || !db) return;
  const now = Math.floor(Date.now() / 1000);
  const lease = crypto.randomUUID();
  const jobs = shipment ? 'shipment_push_deliveries' : 'push_deliveries';
  const subscriptions = shipment ? 'shipment_push_subscriptions' : 'push_subscriptions';
  const claimed = await db.prepare(
    'UPDATE ' + jobs + ' SET lease = ?, available_at = ?, attempts = attempts + 1 WHERE rowid IN (' +
    'SELECT rowid FROM ' + jobs + ' WHERE done_at IS NULL AND available_at <= ? ' +
    'ORDER BY available_at, created_at LIMIT 3)'
  ).bind(lease, now + 90, now).run();
  if (!claimed.meta.changes) return;
  const { results } = await db.prepare(
    'SELECT d.kind, d.source_id, d.endpoint, d.subscription_id, d.created_at, d.attempts, s.p256dh, s.auth ' +
    'FROM ' + jobs + ' d LEFT JOIN ' + subscriptions + ' s ON s.subscription_id = d.subscription_id ' +
    'WHERE d.lease = ? AND d.done_at IS NULL'
  ).bind(lease).all();
  const outcomes = await Promise.all(results.map(async (delivery) => {
    if (!delivery.p256dh || Date.parse(delivery.created_at) < (now - 86400) * 1000) return { delivery, status: 0 };
    try {
      return { delivery, status: await sendWebPush(config, delivery, delivery.kind, delivery.source_id) };
    } catch {
      return { delivery, status: 503 };
    }
  }));
  const time = new Date().toISOString();
  const changes = [];
  const completed = new Map();
  for (const { delivery, status } of outcomes) {
    const { kind, source_id: source, endpoint, subscription_id: subscriptionId, attempts } = delivery;
    const retry = attempts < 6 && (status === 401 || status === 403 || status === 429 || status >= 500);
    if (retry) {
      changes.push(db.prepare(
        'UPDATE ' + jobs + ' SET available_at = ?, lease = NULL WHERE kind = ? AND source_id = ? AND endpoint = ? AND lease = ?'
      ).bind(now + Math.min(1800, 60 * 2 ** (attempts - 1)), kind, source, endpoint, lease));
    } else {
      changes.push(db.prepare(
        'UPDATE ' + jobs + ' SET done_at = ?, lease = NULL WHERE kind = ? AND source_id = ? AND endpoint = ? AND lease = ?'
      ).bind(time, kind, source, endpoint, lease));
      if (status === 404 || status === 410) {
        changes.push(db.prepare('DELETE FROM ' + subscriptions + ' WHERE subscription_id = ?').bind(subscriptionId));
      }
      if (!shipment) completed.set(kind + ':' + source, { kind, source });
    }
  }
  for (const { kind, source } of completed.values()) {
    const table = kind === 'order' ? 'orders' : 'inquiries';
    changes.push(db.prepare(
      'UPDATE ' + table + ' SET notified_at = ? WHERE id = ? AND notified_at IS NULL AND NOT EXISTS (' +
      'SELECT 1 FROM push_deliveries WHERE kind = ? AND source_id = ? AND done_at IS NULL)'
    ).bind(time, source, kind, source));
  }
  if (changes.length) await db.batch(changes);
}
