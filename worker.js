import { drainWebPush, pushConfig, pushEndpoint, sendWebPush, validatePushSubscription } from './web-push.js';

/**
 * 조앙원단 자사몰 Worker (https://joang-fabric.soo105562.workers.dev/)
 *
 * - 정적 파일(index.html, images/…)은 Cloudflare Static Assets가 먼저 내보냅니다.
 * - /api/* 요청만 이 스크립트가 처리합니다.
 * - 입금 계좌와 운영방 비밀번호는 소스·index.html에 두지 않고,
 *   Worker Secrets(env.BANK_ACCOUNTS_JSON, env.ADMIN_PASSWORD)에만 둡니다.
 *
 * 필요한 Secret
 *   BANK_ACCOUNTS_JSON = {"holder":"조수영","accounts":[{"bank":"우리은행","num":"..."}, …]}
 *   ADMIN_PASSWORD     = 운영방 비밀번호
 */

const JSON_HEADERS = {
  'content-type': 'application/json; charset=utf-8',
  'cache-control': 'no-store'
};

function json(data, status) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: JSON_HEADERS
  });
}

/* 다른 사이트에서 대신 호출하는 것(스크래핑·CSRF)을 막습니다. */
function sameOrigin(request) {
  const origin = request.headers.get('Origin');
  return !origin || origin === new URL(request.url).origin;
}

/* 두 값을 SHA-256으로 바꾼 뒤 같은 시간이 걸리는 비교를 합니다. */
async function secretMatches(input, secret) {
  if (!secret) return false;
  const enc = new TextEncoder();
  const [a, b] = await Promise.all([
    crypto.subtle.digest('SHA-256', enc.encode(String(input))),
    crypto.subtle.digest('SHA-256', enc.encode(String(secret)))
  ]);
  const av = new Uint8Array(a);
  const bv = new Uint8Array(b);
  let diff = 0;
  for (let i = 0; i < av.length; i++) diff |= av[i] ^ bv[i];
  return diff === 0;
}

/* 계좌 안내: BANK_ACCOUNTS_JSON 하나로 관리하고, 없으면 개별 Secret도 읽습니다. */
function readAccounts(env) {
  const raw = env.BANK_ACCOUNTS_JSON;
  if (raw) {
    try {
      const data = JSON.parse(raw);
      const list = Array.isArray(data) ? data : (data && data.accounts);
      const holder = (data && data.holder) || env.ACCOUNT_HOLDER || '';
      if (Array.isArray(list)) {
        const accounts = list
          .filter((x) => x && x.bank && x.num)
          .map((x) => ({ bank: String(x.bank), num: String(x.num) }));
        if (accounts.length) return { holder: String(holder), accounts };
      }
    } catch (e) {
      /* 형식이 잘못되면 아래 개별 Secret으로 넘어갑니다. */
    }
  }
  const accounts = [];
  const single = [
    ['BANK_ACCOUNT_1', 'BANK_NAME_1'],
    ['BANK_ACCOUNT_2', 'BANK_NAME_2'],
    ['BANK_ACCOUNT_3', 'BANK_NAME_3']
  ];
  for (const [numKey, bankKey] of single) {
    if (env[numKey]) accounts.push({ bank: env[bankKey] || '', num: String(env[numKey]) });
  }
  if (!accounts.length) return null;
  return { holder: env.ACCOUNT_HOLDER || '', accounts };
}

const ORDER_STATUSES = ['입금 대기', '입금 확인', '발송완료', '취소'];
const SESSION_SECONDS = 7 * 24 * 60 * 60; /* 7일 */
const SESSION_COOKIE = '__Host-joang-admin';
const ORDER_ID = /^J[0-9]{8}-[a-f0-9]{16}$/;

/* ---------- 회원(손님) 계정 ---------- */
const USER_COOKIE = 'joang_user_session';
const USER_SESSION_SECONDS = 30 * 24 * 60 * 60;   /* 30일 */
const PBKDF2_ITERATIONS = 10000;
const PHONE_PATTERN = /^0[0-9]{9,10}$/;

function normalizePhone(value) {
  return String(value == null ? '' : value).replace(/[^0-9]/g, '');
}

function bytesToBase64(bytes) {
  const arr = new Uint8Array(bytes);
  let binary = '';
  for (let i = 0; i < arr.length; i++) binary += String.fromCharCode(arr[i]);
  return btoa(binary);
}

function base64ToBytes(value) {
  const binary = atob(String(value));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

/* PBKDF2-SHA256. iterations는 해시 문자열에 함께 저장해, 나중에 값을 바꿔도 기존 회원이 계속 로그인됩니다. */
async function pbkdf2(password, salt, iterations) {
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(String(password)), 'PBKDF2', false, ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, key, 256
  );
  return new Uint8Array(bits);
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const bits = await pbkdf2(password, salt, PBKDF2_ITERATIONS);
  return 'pbkdf2$' + PBKDF2_ITERATIONS + '$' + bytesToBase64(salt) + '$' + bytesToBase64(bits);
}

async function verifyPassword(password, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2') return false;
  const iterations = Number(parts[1]);
  if (!Number.isInteger(iterations) || iterations < 1000 || iterations > 1000000) return false;
  let salt, expected;
  try {
    salt = base64ToBytes(parts[2]);
    expected = base64ToBytes(parts[3]);
  } catch {
    return false;
  }
  let bits;
  try {
    bits = await pbkdf2(password, salt, iterations);
  } catch {
    return false;
  }
  if (bits.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < bits.length; i++) diff |= bits[i] ^ expected[i];
  return diff === 0;
}

function userCookie(request) {
  const raw = (request.headers.get('Cookie') || '').split(/; */);
  const part = raw.find((item) => item.startsWith(USER_COOKIE + '='));
  return part ? part.slice(USER_COOKIE.length + 1) : '';
}

/* updated_at을 서명에 넣어, 비밀번호를 바꾸면 그 전에 발급한 로그인이 모두 풀립니다. */
function sessionStamp(user) {
  const ms = Date.parse(String(user.updated_at || ''));
  const stamp = (Number.isFinite(ms) ? ms : 0).toString(36);
  return user.session_revision ? stamp + '-' + user.session_revision.toString(36) : stamp;
}

async function userSessionToken(user, secret) {
  const expiry = Math.floor(Date.now() / 1000) + USER_SESSION_SECONDS;
  const payload = expiry + '.' + user.id + '.' + sessionStamp(user);
  const signature = await sessionSignature('user:' + payload, secret);
  return payload + '.' + signature;
}

function withUserSession(jsonData, token, maxAge) {
  const response = json(jsonData);
  response.headers.set('Set-Cookie', USER_COOKIE + '=' + token +
    '; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=' + maxAge);
  return response;
}

/* 쿠키 → 회원 행. 서명·만료·updated_at이 모두 맞아야 인정합니다. */
async function currentUser(request, env) {
  if (!env.ADMIN_SESSION_SECRET || !env.ORDERS_DB) return null;
  const token = /^(\d{10})\.([a-f0-9-]{36})\.([a-z0-9]{1,16}(?:-[a-z0-9]{1,16})?)\.([a-f0-9]{64})$/.exec(userCookie(request));
  if (!token || Number(token[1]) <= Date.now() / 1000) return null;
  const expected = await sessionSignature('user:' + token[1] + '.' + token[2] + '.' + token[3], env.ADMIN_SESSION_SECRET);
  if (!await secretMatches(token[4], expected)) return null;
  try {
    const row = await env.ORDERS_DB.prepare(
      'SELECT id, name, phone, updated_at, session_revision FROM users WHERE id = ? AND blocked_at IS NULL'
    ).bind(token[2]).first();
    if (!row || sessionStamp(row) !== token[3]) return null;
    return row;
  } catch {
    return null;
  }
}

function blockCheckPhone(value) {
  const digits = normalizePhone(value);
  return /^82[1-9][0-9]{8,9}$/.test(digits) ? '0' + digits.slice(2) : digits;
}

async function phoneIsBlocked(db, phone) {
  return !!await db.prepare('SELECT 1 AS blocked FROM users WHERE phone = ? AND blocked_at IS NOT NULL')
    .bind(phone).first();
}

const ACTIVE_USER_CHECK = 'EXISTS (SELECT 1 FROM users WHERE id = ? AND session_revision = ? AND updated_at = ? AND blocked_at IS NULL)';

function publicUser(user) {
  return user ? { id: user.id, name: user.name, phone: user.phone } : null;
}

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

async function sessionSignature(value, secret) {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const bytes = new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(value)));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

async function isAdmin(request, env) {
  if (!env.ADMIN_SESSION_SECRET) return false;
  const value = (request.headers.get('Cookie') || '').split(/; */)
    .find((part) => part.startsWith(SESSION_COOKIE + '='))?.slice(SESSION_COOKIE.length + 1) || '';
  const token = /^(\d{10}\.[a-f0-9-]{36})\.([a-f0-9]{64})$/.exec(value);
  if (!token || Number(token[1].split('.')[0]) <= Date.now() / 1000) return false;
  return secretMatches(token[2], await sessionSignature(token[1], env.ADMIN_SESSION_SECRET));
}

function validOrder(order, manual) {
  const money = (value) => Number.isSafeInteger(value) && value >= 0;
  const fields = { name: 100, phone: 40, depositor: 100, postcode: 10, address: 300, addressDetail: 200, request: 1000, feeLabel: 100 };
  return !!order && ORDER_ID.test(order.id) &&
    Object.entries(fields).every(([key, max]) => typeof order[key] === 'string' && order[key].length <= max) &&
    !!order.name.trim() && (manual ? !order.phone || order.phone.replace(/[^0-9]/g, '').length >= 9 :
      !!order.address.trim() && order.phone.replace(/[^0-9]/g, '').length >= 9) &&
    Array.isArray(order.items) && order.items.length > 0 && order.items.length <= 100 &&
    order.items.every((item) => item && ['code', 'name', 'unit'].every((key) =>
      typeof item[key] === 'string' && item[key].length <= 300) &&
      ((!manual && item.productId === undefined) || (typeof item.productId === 'string' && PRODUCT_ID.test(item.productId))) &&
      (item.option === undefined || (typeof item.option === 'string' && item.option.trim() !== '' && item.option.length <= 100)) &&
      Number.isFinite(item.qty) && item.qty > 0 && money(item.price) && money(item.line) &&
      item.line === Math.round(item.qty * item.price)) &&
    ['subtotal', 'fee', 'total', 'depositAmount'].every((key) => money(order[key])) &&
    order.subtotal === order.items.reduce((sum, item) => sum + item.line, 0) &&
    order.total === order.subtotal + order.fee;
}

async function saveOrder(request, env, user) {
  const body = await request.json().catch(() => null);
  const manual = body?.mode === 'staff_manual';
  if (!manual && body?.cuttingTermsAgreed !== true) return json({ ok: false, error: 'cutting_terms_required' }, 400);
  const source = body?.order;
  const order = manual && source && typeof source === 'object' ? {
    ...source, name: typeof (source.name ?? '') === 'string' ? source.name?.trim() || '방문 손님' : source.name,
    phone: source.phone ?? '', postcode: source.postcode ?? '', address: source.address ?? '',
    addressDetail: source.addressDetail ?? '', depositor: source.depositor ?? '', request: source.request ?? '',
    feeLabel: '', depositAmount: source.total
  } : source;
  if (!env.ORDERS_DB) return json({ ok: false, error: 'orders_unavailable' }, 503);
  if (manual) {
    const role = await env.ORDERS_DB.prepare('SELECT role FROM staff_roles WHERE user_id = ?').bind(user.id).first().catch(() => null);
    if (!role) return json({ ok: false, error: 'staff_required' }, 403);
  }
  if (!validOrder(order, manual) || (manual && !['pickup', 'shipping', 'island'].includes(body.fulfillment))) {
    return json({ ok: false, error: 'bad_request' }, 400);
  }
  const info = manual ? null : readAccounts(env);
  if (!manual && !info) return json({ ok: false, error: 'orders_unavailable' }, 503);
  const { id, items, name, phone, depositor, postcode, address, addressDetail, request: note,
    subtotal, fee, feeLabel, total, depositAmount, island } = order;
  const orderItems = items.map(({ code, name, unit, qty, price, line, productId, option }) =>
    ({ code, name, unit, qty, price, line, ...(productId ? { productId } : {}), ...(option ? { option } : {}) }));
  const createdAt = new Date().toISOString();
  try {
    const contact = blockCheckPhone(phone);
    if (await phoneIsBlocked(env.ORDERS_DB, contact)) return json({ ok: false, error: 'blocked_phone' }, 403);
    const record = { items: orderItems, name, phone, depositor, postcode, address, addressDetail, request: note,
      subtotal, fee, feeLabel, total, depositAmount, island: island === true };
    if (manual) {
      const validFee = body.fulfillment === 'pickup' ? fee === 0 :
        body.fulfillment === 'island' ? fee === 6500 : fee === 3500 || fee === 4000;
      if (!validFee) return json({ ok: false, error: 'catalog_changed' }, 409);
      const label = body.fulfillment === 'island' ? '제주·도서산간' :
        body.fulfillment === 'pickup' ? '방문 수령' : fee === 4000 ? '부피 큰 원단 포함' : '기본 배송비';
      Object.assign(record, { mode: 'staff_manual', enteredBy: user.id, fulfillment: body.fulfillment,
        feeLabel: label, depositAmount: total, island: body.fulfillment === 'island', depositor: depositor.trim() || name });
    } else {
      Object.assign(record, { memberId: user.id, memberName: user.name });
    }
    const serialized = JSON.stringify(record);
    await env.ORDERS_DB.prepare(
      `INSERT INTO orders (id, created_at, body, user_id, cutting_terms_agreed_at)
       SELECT ?, ?, ?, ?, ?
       WHERE ${ACTIVE_USER_CHECK}
       AND NOT EXISTS (SELECT 1 FROM users WHERE phone = ? AND blocked_at IS NOT NULL)
       AND (? IS NULL OR EXISTS (SELECT 1 FROM staff_roles WHERE user_id = ?)) AND NOT EXISTS (
         SELECT 1 FROM json_each(?) AS i
         LEFT JOIN products p ON p.product_key = COALESCE(
           json_extract(i.value, '$.productId'), 'p_legacy_' || lower(hex(lower(json_extract(i.value, '$.code'))))
         )
         LEFT JOIN storefront_sale_prices s ON s.product_key = p.product_key
           AND date('now', '+9 hours') BETWEEN s.starts_on AND s.ends_on
         WHERE p.body IS NULL OR lower(p.code) <> lower(json_extract(i.value, '$.code'))
           OR json_extract(p.body, '$.soldOut') = 1
           OR json_extract(i.value, '$.price') <> COALESCE(
             (SELECT CASE WHEN o.type = 'object' AND json_extract(o.value, '$.price') IS NOT NULL
                          THEN json_extract(o.value, '$.price') ELSE json_extract(p.body, '$.price') END
              FROM json_each(p.body, '$.options') o
              WHERE json_type(p.body, '$.options') = 'array'
                AND json_extract(i.value, '$.option') IS NOT NULL AND json_extract(i.value, '$.option') <> ''
                AND (CASE WHEN o.type = 'object' THEN json_extract(o.value, '$.label') ELSE o.value END) = json_extract(i.value, '$.option')
              LIMIT 1),
             json_extract(p.body, '$.price')) - COALESCE(s.discount, 0)
           OR (CASE WHEN json_type(p.body, '$.options') = 'array' AND json_array_length(p.body, '$.options') > 0 THEN
                 (json_extract(i.value, '$.option') IS NULL OR json_extract(i.value, '$.option') = ''
                  OR NOT EXISTS (
                    SELECT 1 FROM json_each(p.body, '$.options') o
                    WHERE (CASE WHEN o.type = 'object' THEN json_extract(o.value, '$.label') ELSE o.value END) = json_extract(i.value, '$.option')))
               ELSE
                 (json_extract(i.value, '$.option') IS NOT NULL AND json_extract(i.value, '$.option') <> '')
               END)
           OR json_extract(i.value, '$.unit') <> json_extract(p.body, '$.unit')
           OR json_extract(i.value, '$.qty') <> CAST(json_extract(i.value, '$.qty') AS INTEGER)
           OR json_extract(i.value, '$.qty') < CASE WHEN json_extract(p.body, '$.unit') = '마'
              THEN MAX(1, COALESCE(json_extract(p.body, '$.minOrder'), 1)) ELSE 1 END
           OR json_extract(i.value, '$.qty') > CASE WHEN json_extract(p.body, '$.unit') = '세트' THEN 1 ELSE 100 END
       ) AND (? <> 'shipping' OR ? = CASE WHEN EXISTS (
         SELECT 1 FROM json_each(?) i JOIN products p ON p.product_key = json_extract(i.value, '$.productId')
         WHERE json_extract(p.body, '$.bulky') = 1
       ) THEN 4000 ELSE 3500 END)
       ON CONFLICT(id) DO NOTHING`
    ).bind(id, createdAt, serialized, manual ? null : user.id, manual ? null : createdAt,
      user.id, user.session_revision, user.updated_at, contact, manual ? user.id : null, user.id,
      JSON.stringify(orderItems), manual ? body.fulfillment : '', fee, JSON.stringify(orderItems)).run();
    const active = await env.ORDERS_DB.prepare('SELECT ' + ACTIVE_USER_CHECK + ' AS active')
      .bind(user.id, user.session_revision, user.updated_at).first();
    if (!active.active) return json({ ok: false, error: 'login_required' }, 401);
    if (await phoneIsBlocked(env.ORDERS_DB, contact)) return json({ ok: false, error: 'blocked_phone' }, 403);
    const saved = await env.ORDERS_DB.prepare('SELECT body, created_at FROM orders WHERE id = ?').bind(id).first();
    if (!saved) return json({ ok: false, error: 'catalog_changed' }, 409);
    if (saved.body !== serialized) return json({ ok: false, error: 'order_conflict' }, 409);
    return json({ ok: true, id, createdAt: saved.created_at, ...(manual ? { feeLabel: record.feeLabel } : info) });
  } catch {
    return json({ ok: false, error: 'orders_unavailable' }, 503);
  }
}

/* ---------- 1대1 문의 ---------- */
const INQUIRY_PAGE_SIZE = 25;
const INQUIRY_BODY_LIMIT = 24000;
const INQUIRY_REQUEST_ID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;

async function readInquiryInput(request) {
  if (!request.body || Number(request.headers.get('Content-Length')) > INQUIRY_BODY_LIMIT ||
      request.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase() !== 'application/json') return null;
  const reader = request.body.getReader();
  const decoder = new TextDecoder();
  let size = 0;
  let text = '';
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > INQUIRY_BODY_LIMIT) {
        reader.cancel().catch(() => {});
        return null;
      }
      text += decoder.decode(value, { stream: true });
    }
    return JSON.parse(text + decoder.decode());
  } catch {
    return null;
  } finally {
    reader.releaseLock();
  }
}

function inquiryText(value, limit) {
  if (typeof value !== 'string') return null;
  const text = value.trim();
  return text.length <= limit ? text : null;
}

async function feedbackProduct(db, id) {
  if (typeof id !== 'string' || !PRODUCT_ID.test(id)) return null;
  return db.prepare("SELECT json_extract(body, '$.name') AS name FROM products WHERE product_key = ? AND body IS NOT NULL")
    .bind(id).first();
}

async function shippedProduct(db, userId, productId) {
  return db.prepare(
    "SELECT 1 AS purchased FROM orders o, json_each(o.body, '$.items') i " +
    "WHERE o.user_id = ? AND o.status = '발송완료' AND COALESCE(json_extract(i.value, '$.productId'), " +
    "'p_legacy_' || lower(hex(lower(json_extract(i.value, '$.code'))))) = ? LIMIT 1"
  ).bind(userId, productId).first();
}

async function productReviews(request, env, url, staff) {
  const write = request.method === 'POST';
  if (!write && request.method !== 'GET') return json({ ok: false }, 405);
  if (!sameOrigin(request)) return json({ ok: false }, 403);
  const db = env.ORDERS_DB;
  if (!db) return json({ ok: false }, 503);
  const limit = 10;
  try {
    const user = await currentUser(request, env);
    if (staff && !await isAdmin(request, env)) {
      if (!user) return json({ ok: false }, 401);
      if (!await db.prepare('SELECT 1 AS allowed FROM staff_roles WHERE user_id = ?').bind(user.id).first()) {
        return json({ ok: false }, 403);
      }
    }
    if (write) {
      if (!staff && !user) return json({ ok: false }, 401);
      const data = await readInquiryInput(request);
      if (staff) {
        if (!Number.isSafeInteger(data?.id) || data.id <= 0 || typeof data.hidden !== 'boolean') {
          return json({ ok: false }, 400);
        }
        const update = await db.prepare('UPDATE product_reviews SET hidden = ? WHERE id = ?')
          .bind(Number(data.hidden), data.id).run();
        return update.meta.changes ? json({ ok: true }) : json({ ok: false }, 404);
      }
      const message = inquiryText(data?.message, 1000);
      if (!message) return json({ ok: false }, 400);
      if (!await feedbackProduct(db, data.productId)) return json({ ok: false }, 404);
      if (!await shippedProduct(db, user.id, data.productId)) return json({ ok: false, error: 'purchase_required' }, 403);
      const saved = await db.prepare(
        'INSERT INTO product_reviews (product_id, user_id, message, created_at) SELECT ?, ?, ?, ? WHERE ' +
        ACTIVE_USER_CHECK + ' ON CONFLICT(product_id, user_id) DO UPDATE SET message = excluded.message'
      ).bind(data.productId, user.id, message, new Date().toISOString(), user.id, user.session_revision, user.updated_at).run();
      return saved.meta.changes ? json({ ok: true }) : json({ ok: false, error: 'login_required' }, 401);
    }

    const cursor = url.searchParams.get('before');
    if (cursor !== null && (!/^[1-9][0-9]*$/.test(cursor) || !Number.isSafeInteger(Number(cursor)))) {
      return json({ ok: false }, 400);
    }
    const pageFilter = cursor === null ? '' : ' AND r.id < ?';
    const pageArgs = cursor === null ? [] : [Number(cursor)];
    const pagination = ' ORDER BY r.id DESC LIMIT ?';
    const productId = url.searchParams.get('product');
    if (!staff && !await feedbackProduct(db, productId)) return json({ ok: false }, 404);
    const list = staff ? db.prepare(
      "SELECT r.id, r.product_id, r.message, r.created_at, r.hidden, json_extract(p.body, '$.name') AS product_name " +
      'FROM product_reviews r JOIN products p ON p.product_key = r.product_id WHERE 1=1' + pageFilter + pagination
    ).bind(...pageArgs, limit + 1) : db.prepare(
      'SELECT r.id, r.message, r.created_at FROM product_reviews r WHERE r.product_id = ? AND r.hidden = 0' + pageFilter + pagination
    ).bind(productId, ...pageArgs, limit + 1);
    const { results } = await list.all();
    const reviews = results.slice(0, limit);
    const next = results.length > limit ? reviews.at(-1).id : null;
    if (staff || !user || cursor !== null) return json({ ok: true, reviews, next });
    const canReview = !!await shippedProduct(db, user.id, productId);
    const own = canReview ? await db.prepare('SELECT message, hidden FROM product_reviews WHERE product_id = ? AND user_id = ?')
      .bind(productId, user.id).first() : null;
    return json({ ok: true, reviews, next, canReview, own, owner: user.id });
  } catch {
    return json({ ok: false }, 503);
  }
}

async function submitInquiry(request, db, user) {
  const data = await readInquiryInput(request);
  const productInquiry = data?.productId !== undefined;
  if (productInquiry && !user) return json({ ok: false, error: 'login_required' }, 401);
  const product = productInquiry ? await feedbackProduct(db, data.productId) : null;
  if (productInquiry && !product) return json({ ok: false, error: 'product_not_found' }, 404);
  const productId = productInquiry ? data.productId : null;
  const productName = product?.name ?? null;
  const name = inquiryText(productInquiry ? user.name : data?.name, 40);
  const message = inquiryText(data?.message, 2000);
  const phone = normalizePhone(inquiryText(productInquiry ? user.phone : data?.phone, 20));
  if (!name || !message || !PHONE_PATTERN.test(phone) ||
      typeof data.requestId !== 'string' || !INQUIRY_REQUEST_ID.test(data.requestId)) {
    return json({ ok: false, error: 'invalid_inquiry' }, 400);
  }
  if (data.member === true && !user) return json({ ok: false, error: 'login_required' }, 401);
  if (await phoneIsBlocked(db, phone)) return json({ ok: false, error: 'blocked_phone' }, 403);

  const now = Date.now();
  const windowStart = new Date(now - 10 * 60 * 1000).toISOString();
  const result = await db.prepare(
    'INSERT INTO inquiries (request_id, user_id, name, phone, message, created_at, product_id, product_name) ' +
    'SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM inquiries WHERE phone = ? AND created_at >= ?) < 5 ' +
    'AND NOT EXISTS (SELECT 1 FROM users WHERE phone = ? AND blocked_at IS NOT NULL) ' +
    'AND (? IS NULL OR ' + ACTIVE_USER_CHECK + ') ON CONFLICT(request_id) DO NOTHING'
  ).bind(data.requestId, user?.id ?? null, name, phone, message, new Date(now).toISOString(), productId, productName,
    phone, windowStart, phone, user?.id ?? null, user?.id ?? null, user?.session_revision ?? null, user?.updated_at ?? null).run();
  if (result.meta.changes) return json({ ok: true, member: !!user }, 201);
  if (await phoneIsBlocked(db, phone)) return json({ ok: false, error: 'blocked_phone' }, 403);
  if (user && !(await db.prepare('SELECT ' + ACTIVE_USER_CHECK + ' AS active')
    .bind(user.id, user.session_revision, user.updated_at).first()).active) {
    return json({ ok: false, error: 'login_required' }, 401);
  }
  const prior = await db.prepare(
    'SELECT 1 AS received FROM inquiries WHERE request_id = ? AND user_id IS ? AND name = ? AND phone = ? AND message = ? AND product_id IS ?'
  ).bind(data.requestId, user?.id ?? null, name, phone, message, productId).first();
  return prior ? json({ ok: true, member: !!user }) : json({ ok: false, error: 'try_later' }, 429);
}

async function listInquiries(db, url, user, admin) {
  const cursor = url.searchParams.get('before');
  const before = Number(cursor);
  if (cursor !== null && (!/^[1-9][0-9]*$/.test(cursor) || !Number.isSafeInteger(before))) {
    return json({ ok: false, error: 'bad_cursor' }, 400);
  }
  let fields = "id, product_name, message, status, created_at, answered_at, CASE WHEN status = 'answered' THEN reply ELSE '' END AS reply";
  const where = [];
  const args = [];
  if (admin) fields = 'id, name, phone, user_id, product_name, message, status, reply, created_at, answered_at, revision';
  else {
    where.push('user_id = ?');
    args.push(user.id);
  }
  if (cursor !== null) {
    where.push('id < ?');
    args.push(before);
  }
  const filter = where.length ? ' WHERE ' + where.join(' AND ') : '';
  const { results } = await db.prepare('SELECT ' + fields + ' FROM inquiries' + filter + ' ORDER BY id DESC LIMIT ?')
    .bind(...args, INQUIRY_PAGE_SIZE + 1).all();
  const inquiries = results.slice(0, INQUIRY_PAGE_SIZE);
  return json({
    ok: true, inquiries, owner: user?.id ?? null,
    next: results.length > inquiries.length ? inquiries.at(-1).id : null
  });
}

async function replyToInquiry(request, db) {
  const data = await readInquiryInput(request);
  const reply = inquiryText(data?.reply, 2000);
  if (!Number.isSafeInteger(data?.id) || data.id < 1 ||
      !Number.isSafeInteger(data.revision) || data.revision < 1 ||
      !['pending', 'answered'].includes(data.status) || reply === null ||
      (data.status === 'answered' && !reply)) return json({ ok: false, error: 'invalid_reply' }, 400);
  const answeredAt = data.status === 'answered' ? new Date().toISOString() : null;
  const result = await db.prepare(
    'UPDATE inquiries SET reply = ?, status = ?, answered_at = ?, revision = revision + 1 WHERE id = ? AND revision = ?'
  ).bind(reply, data.status, answeredAt, data.id, data.revision).run();
  if (!result.meta.changes) return json({ ok: false, error: 'inquiry_changed' }, 409);
  return json({ ok: true, revision: data.revision + 1, answeredAt });
}

async function inquiriesApi(request, env, url, path) {
  const admin = path === '/api/admin-inquiries';
  const submitting = path === '/api/inquiries';
  const write = request.method === 'POST';
  const remove = admin && request.method === 'DELETE';
  if (!(admin ? write || remove || request.method === 'GET' : submitting ? write : request.method === 'GET')) {
    return json({ ok: false, error: 'method_not_allowed' }, 405);
  }
  if (!sameOrigin(request)) return json({ ok: false, error: 'forbidden' }, 403);
  const db = env.ORDERS_DB;
  if (!db) return json({ ok: false, error: 'inquiries_unavailable' }, 503);
  try {
    if (remove) {
      if (!await isAdmin(request, env)) return json({ ok: false, error: 'unauthorized' }, 401);
      const data = await readInquiryInput(request);
      if (!Number.isSafeInteger(data?.id) || data.id < 1) return json({ ok: false, error: 'bad_request' }, 400);
      await db.prepare('DELETE FROM inquiries WHERE id = ?').bind(data.id).run();
      return json({ ok: true });
    }
    const user = await currentUser(request, env);
    /* A방(운영자 비밀번호 세션)과 B방(직원 권한 회원 로그인) 모두 문의 원문 조회·답변 저장을 할 수 있습니다. */
    if (admin && !await isAdmin(request, env)) {
      if (!user) return json({ ok: false, error: 'unauthorized' }, 401);
      const allowed = await db.prepare('SELECT 1 AS allowed FROM staff_roles WHERE user_id = ?').bind(user.id).first();
      if (!allowed) return json({ ok: false, error: 'staff_required' }, 403);
    }
    if (submitting) return await submitInquiry(request, db, user);
    if (!admin && !user) return json({ ok: false, error: 'login_required' }, 401);
    if (write) return await replyToInquiry(request, db);
    if (admin && url.searchParams.has('count')) {
      const row = await db.prepare("SELECT COUNT(*) AS pending FROM inquiries WHERE status = 'pending'").first();
      return json({ ok: true, pending: row.pending });
    }
    return await listInquiries(db, url, user, admin);
  } catch {
    return json({ ok: false, error: 'inquiries_unavailable' }, 503);
  }
}

/* ---------- 관리자 요약과 첫 화면 알림 ---------- */
async function staffDashboard(request, env) {
  if (request.method !== 'GET') return json({ ok: false }, 405);
  if (!sameOrigin(request)) return json({ ok: false }, 403);
  const user = await currentUser(request, env);
  if (!user) return json({ ok: false }, 401);
  try {
    const row = await env.ORDERS_DB.prepare(
      "SELECT role, (SELECT COUNT(*) FROM orders o WHERE o.status = '입금 대기' " +
      'AND NOT EXISTS (SELECT 1 FROM staff_seen_orders s WHERE s.order_id = o.id)) AS newOrders, ' +
      "(SELECT COUNT(*) FROM orders WHERE status = '입금 대기') AS awaitingPayment, " +
      "(SELECT COUNT(*) FROM orders WHERE status = '입금 확인') AS paid, " +
      "(SELECT COUNT(*) FROM inquiries WHERE status = 'pending') AS pendingInquiries " +
      'FROM staff_roles WHERE user_id = ?'
    ).bind(user.id).first();
    return row ? json({ ok: true, ...row }) : json({ ok: false }, 403);
  } catch {
    return json({ ok: false }, 503);
  }
}

const STAFF_ACTIVITY_FILTERS = {
  newOrders: "o.status = '입금 대기' AND NOT EXISTS (SELECT 1 FROM staff_seen_orders s WHERE s.order_id = o.id)",
  awaitingPayment: "o.status = '입금 대기'",
  paid: "o.status = '입금 확인'",
  pendingInquiries: "i.status = 'pending'"
};
const STAFF_ACTIVITY_LIMIT = 20;

function maskStaffName(value) {
  const name = String(value || '').trim();
  if (!name || !/^[\p{L}\p{M} .·-]+$/u.test(name)) return '고객';
  if (name === '방문 손님') return name;
  const chars = [...name.replace(/\s/g, '')];
  if (chars.length === 1) return '*';
  return chars[0] + '*' + (chars.length > 2 ? chars.at(-1) : '');
}

async function staffActivity(request, env, url) {
  if (request.method !== 'GET') return json({ ok: false }, 405);
  if (!sameOrigin(request)) return json({ ok: false }, 403);
  const user = await currentUser(request, env);
  if (!user) return json({ ok: false }, 401);
  const kind = url.searchParams.get('kind') || '';
  if (!Object.hasOwn(STAFF_ACTIVITY_FILTERS, kind)) return json({ ok: false }, 400);
  const inquiries = kind === 'pendingInquiries';
  const token = url.searchParams.get('before');
  let cursor;
  if (token !== null) {
    try {
      if (!/^[A-Za-z0-9+/=]{1,100}$/.test(token)) return json({ ok: false }, 400);
      cursor = atob(token).split('|');
      if (cursor.length !== 2 || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(cursor[0]) ||
          !(inquiries ? /^[1-9]\d{0,14}$/.test(cursor[1]) : /^[a-z0-9_-]{1,48}$/i.test(cursor[1]))) {
        return json({ ok: false }, 400);
      }
      if (inquiries) cursor[1] = Number(cursor[1]);
    } catch { return json({ ok: false }, 400); }
  }
  const db = env.ORDERS_DB;
  try {
    const role = await db.prepare('SELECT role FROM staff_roles WHERE user_id = ?').bind(user.id).first();
    if (!role) return json({ ok: false }, 403);
    const alias = inquiries ? 'i' : 'o';
    /* B방 직원에게는 미답변 문의 원문·연락처·답변 입력에 필요한 값을 그대로 내려줍니다(A방 전용 정보는 주문 목록만 마스킹 유지). */
    const select = inquiries ? 'SELECT i.id, i.user_id, i.name, i.phone, i.status, i.reply, i.product_name, i.message, i.created_at, i.answered_at, i.revision FROM inquiries i' :
      "SELECT o.id, o.status, o.created_at, json_extract(o.body, '$.name') AS name, " +
      "json_extract(o.body, '$.total') AS total, json_array_length(o.body, '$.items') AS items, " +
      "json_extract(p.body, '$.name') AS product FROM orders o LEFT JOIN products p ON p.product_key = COALESCE(" +
      "json_extract(o.body, '$.items[0].productId'), 'p_legacy_' || lower(hex(lower(json_extract(o.body, '$.items[0].code')))))";
    const paging = cursor ? ' AND (' + alias + '.created_at, ' + alias + '.id) < (?, ?)' : '';
    const { results } = await db.prepare(select + ' WHERE ' + STAFF_ACTIVITY_FILTERS[kind] + paging +
      ' ORDER BY ' + alias + '.created_at DESC, ' + alias + '.id DESC LIMIT ?')
      .bind(...(cursor || []), STAFF_ACTIVITY_LIMIT + 1).all();
    const page = results.slice(0, STAFF_ACTIVITY_LIMIT);
    const rows = page.map((row) => (inquiries ? {
      id: row.id, name: row.name, member: !!row.user_id, phone: row.phone, product_name: row.product_name, message: row.message,
      status: row.status, reply: row.reply || '', createdAt: row.created_at, answeredAt: row.answered_at,
      revision: row.revision
    } : {
      name: maskStaffName(row.name), status: row.status, createdAt: row.created_at,
      product: row.product || '상품',
      extraItems: Math.max(0, Number(row.items) - 1),
      total: row.total
    }));
    const last = page.at(-1);
    return json({ ok: true, rows, next: results.length > page.length ? btoa(last.created_at + '|' + last.id) : null });
  } catch {
    return json({ ok: false }, 503);
  }
}

async function operationsSettings(request, env, path) {
  const method = request.method;
  if (method !== 'GET' && method !== 'POST') return json({ ok: false }, 405);
  const isSeen = path === '/api/admin-order-seen';
  if (isSeen && method !== 'POST') return json({ ok: false }, 405);
  if (!sameOrigin(request)) return json({ ok: false }, 403);
  if (!await isAdmin(request, env)) return json({ ok: false }, 401);
  const db = env.ORDERS_DB;
  if (!db) return json({ ok: false }, 503);
  try {
    if (method === 'GET') {
      const { results } = await db.prepare(
        'SELECT u.name, u.phone, s.role FROM staff_roles s JOIN users u ON u.id = s.user_id ORDER BY u.name, u.phone'
      ).all();
      return json({ ok: true, staff: results });
    }
    const data = await readInquiryInput(request);
    if (isSeen) {
      if (typeof data?.id !== 'string' || !ORDER_ID.test(data.id)) return json({ ok: false }, 400);
      await db.prepare(
        'INSERT INTO staff_seen_orders (order_id, seen_at) SELECT id, ? FROM orders WHERE id = ? ' +
        'ON CONFLICT(order_id) DO NOTHING'
      ).bind(new Date().toISOString(), data.id).run();
      return json({ ok: true });
    }
    const phone = normalizePhone(data?.phone);
    const role = data?.role;
    if (!PHONE_PATTERN.test(phone) || !['member', 'manager', 'operator'].includes(role)) return json({ ok: false }, 400);
    const user = await db.prepare('SELECT id FROM users WHERE phone = ?').bind(phone).first();
    if (!user) return json({ ok: false, error: 'member_not_found' }, 404);
    if (role === 'member') await db.prepare('DELETE FROM staff_roles WHERE user_id = ?').bind(user.id).run();
    else await db.prepare(
      'INSERT INTO staff_roles (user_id, role) VALUES (?, ?) ON CONFLICT(user_id) DO UPDATE SET role = excluded.role'
    ).bind(user.id, role).run();
    return json({ ok: true });
  } catch {
    return json({ ok: false }, 503);
  }
}

function homeNoticeId(value = 1) {
  const id = Number(value);
  return Number.isInteger(id) && id >= 1 && id <= 4 ? id : 0;
}

async function staffHomeNotice(request, env, photoOnly) {
  const method = request.method;
  if (!(photoOnly ? method === 'GET' : ['GET', 'POST', 'DELETE'].includes(method))) return json({ ok: false }, 405);
  if (!sameOrigin(request)) return json({ ok: false }, 403);
  const user = await currentUser(request, env);
  if (!user) return json({ ok: false }, 401);
  const db = env.ORDERS_DB;
  try {
    const access = await db.prepare('SELECT role FROM staff_roles WHERE user_id = ?').bind(user.id).first();
    if (!access) return json({ ok: false }, 403);
    if (photoOnly) return await homeNoticePhoto(request, db, true);
    if (method === 'POST') return await saveHomeNotice(request, db);
    if (method === 'DELETE') {
      const data = await readInquiryInput(request);
      const id = homeNoticeId(data?.id);
      if (!id || !Number.isSafeInteger(data?.revision) || data.revision < 1) return json({ ok: false }, 400);
      const result = await db.prepare(
        "UPDATE home_notice_pages SET title = '', message = '', starts_on = '', ends_on = '', enabled = 0, link = '', " +
        'photo = NULL, revision = revision + 1 WHERE id = ? AND revision = ?'
      ).bind(id, data.revision).run();
      return result.meta.changes ? json({ ok: true, revision: data.revision + 1 }) : json({ ok: false }, 409);
    }
    const { results } = await db.prepare(
      'SELECT id, title, message, starts_on, ends_on, enabled, revision, link, photo IS NOT NULL AS hasPhoto FROM home_notice_pages ORDER BY id'
    ).all();
    return json({ ok: true, notice: results.find((row) => row.id === 1) ?? null, notices: results });
  } catch {
    return json({ ok: false }, 503);
  }
}

async function saveHomeNotice(request, db) {
  if (Number(request.headers.get('Content-Length')) > MAX_UPLOAD_BYTES + 12000 ||
      !request.headers.get('Content-Type')?.startsWith('multipart/form-data;')) return json({ ok: false }, 400);
  let data, photo = null;
  try {
    const form = await request.formData();
    const fields = form.get('notice');
    if (typeof fields !== 'string' || fields.length > 5000) return json({ ok: false }, 400);
    data = JSON.parse(fields);
    const file = form.get('photo');
    if (file !== null) {
      if (file.type !== 'image/jpeg' || file.size < 4 || file.size > MAX_UPLOAD_BYTES) return json({ ok: false }, 400);
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (bytes[0] !== 255 || bytes[1] !== 216 || bytes.at(-2) !== 255 || bytes.at(-1) !== 217) return json({ ok: false }, 400);
      photo = bytes.buffer;
    }
  } catch {
    return json({ ok: false }, 400);
  }
  const id = homeNoticeId(data?.id);
  const link = data?.link ?? '';
  const title = inquiryText(data?.title, 80);
  const message = inquiryText(data?.message, 500);
  if (!id || !['', 'order', 'support'].includes(link) || !title || !message || !validProductDate(data.start) || !validProductDate(data.end) ||
      data.end < data.start || typeof data.enabled !== 'boolean' || typeof data.removePhoto !== 'boolean' ||
      !Number.isSafeInteger(data.revision) || data.revision < 0) return json({ ok: false }, 400);
  const values = [title, message, data.start, data.end, Number(data.enabled), link];
  const replacePhoto = Number(photo !== null || data.removePhoto);
  const result = data.revision === 0
    ? await db.prepare(
      'INSERT INTO home_notice_pages (id,title,message,starts_on,ends_on,enabled,link,revision,photo) ' +
      'VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?) ON CONFLICT(id) DO NOTHING'
    ).bind(id, ...values, photo).run()
    : await db.prepare(
      'UPDATE home_notice_pages SET title = ?, message = ?, starts_on = ?, ends_on = ?, enabled = ?, link = ?, ' +
      'revision = revision + 1, photo = CASE WHEN ? THEN ? ELSE photo END WHERE id = ? AND revision = ?'
    ).bind(...values, replacePhoto, photo, id, data.revision).run();
  return result.meta.changes ? json({ ok: true, revision: data.revision + 1 }) : json({ ok: false }, 409);
}

async function homeNoticePhoto(request, db, admin) {
  if (request.method !== 'GET') return json({ ok: false }, 405);
  const params = new URL(request.url).searchParams;
  const id = homeNoticeId(params.get('id') ?? 1);
  const revision = Number(params.get('v'));
  if (!id || !Number.isSafeInteger(revision) || revision < 1) return json({ ok: false }, 404);
  const day = shopDate(Date.now());
  try {
    const query = 'SELECT photo FROM home_notice_pages WHERE id = ? AND revision = ? AND photo IS NOT NULL';
    const row = admin ? await db.prepare(query).bind(id, revision).first() :
      await db.prepare(query + ' AND enabled = 1 AND starts_on <= ? AND ends_on >= ?').bind(id, revision, day, day).first();
    return row ? new Response(new Uint8Array(row.photo), {
      headers: { 'Content-Type': 'image/jpeg', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }
    }) : json({ ok: false }, 404);
  } catch {
    return json({ ok: false }, 503);
  }
}

async function publicHomeNotice(request, env) {
  if (request.method !== 'GET') return json({ ok: false }, 405);
  const day = shopDate(Date.now());
  try {
    const { results } = await env.ORDERS_DB.prepare(
      'SELECT id, title, message, revision, link, photo IS NOT NULL AS hasPhoto FROM home_notice_pages ' +
      'WHERE enabled = 1 AND starts_on <= ? AND ends_on >= ? ORDER BY id'
    ).bind(day, day).all();
    return json({ ok: true, day, notice: results[0] ?? null, notices: results });
  } catch {
    return json({ ok: false }, 503);
  }
}

const TRACKING_NUMBER = /^[0-9]{11}$/;
const MEMBER_ORDER_PAGE_SIZE = 25;

async function memberFavorites(request, env) {
  const method = request.method;
  if (!['GET', 'PUT', 'DELETE'].includes(method)) return json({ ok: false }, 405);
  if (!sameOrigin(request)) return json({ ok: false }, 403);
  const user = await currentUser(request, env);
  if (!user) return json({ ok: false, error: 'login_required' }, 401);

  const db = env.ORDERS_DB;
  try {
    if (method === 'GET') {
      const { results } = await db.prepare(
        'SELECT f.product_id FROM member_favorites f JOIN products p ON p.product_key = f.product_id ' +
        'WHERE f.user_id = ? AND p.body IS NOT NULL ORDER BY f.created_at DESC, f.product_id'
      ).bind(user.id).all();
      return json({ ok: true, userId: user.id, productIds: results.map((row) => row.product_id) });
    }

    const data = await readJson(request);
    if (typeof data?.productId !== 'string' || !PRODUCT_ID.test(data.productId)) return json({ ok: false }, 400);
    if (data.userId !== user.id) return json({ ok: false, error: 'session_changed' }, 401);
    const id = data.productId;
    const activeUser = [user.id, user.session_revision, user.updated_at];

    if (method === 'DELETE') {
      await db.prepare('DELETE FROM member_favorites WHERE user_id = ? AND product_id = ? AND ' + ACTIVE_USER_CHECK)
        .bind(user.id, id, ...activeUser).run();
      return json({ ok: true, saved: false });
    }
    const [, product] = await db.batch([
      db.prepare(
        'INSERT INTO member_favorites (user_id, product_id) ' +
        'SELECT ?, product_key FROM products WHERE product_key = ? AND body IS NOT NULL AND ' + ACTIVE_USER_CHECK +
        ' ON CONFLICT (user_id, product_id) DO NOTHING'
      ).bind(user.id, id, ...activeUser),
      db.prepare(
        'SELECT EXISTS (SELECT 1 FROM products WHERE product_key = ? AND body IS NOT NULL) AS available, ' +
        ACTIVE_USER_CHECK + ' AS active'
      ).bind(id, ...activeUser)
    ]);
    if (!product.results[0].active) return json({ ok: false, error: 'login_required' }, 401);
    if (!product.results[0].available) return json({ ok: false, error: 'product_unavailable' }, 404);
    return json({ ok: true, saved: true });
  } catch {
    return json({ ok: false, error: 'favorites_unavailable' }, 503);
  }
}

async function memberRecentPurchases(request, env) {
  if (request.method !== 'GET') return json({ ok: false }, 405);
  if (!sameOrigin(request)) return json({ ok: false }, 403);
  const user = await currentUser(request, env);
  if (!user) return json({ ok: false, error: 'login_required' }, 401);

  try {
    const { results } = await env.ORDERS_DB.prepare(
      "SELECT created_at, json_extract(body, '$.items') AS items FROM orders " +
      "WHERE user_id = ? AND status IN ('입금 확인', '발송완료') " +
      'ORDER BY created_at DESC, id DESC LIMIT ?'
    ).bind(user.id, MEMBER_ORDER_PAGE_SIZE).all();

    const purchases = new Map();
    for (const row of results) {
      const items = JSON.parse(row.items);
      if (!Array.isArray(items)) continue;
      for (const item of items) {
        if (typeof item?.name !== 'string') continue;
        const code = typeof item.code === 'string' ? item.code : '';
        const productId = typeof item.productId === 'string' && PRODUCT_ID.test(item.productId)
          ? item.productId
          : !item.productId && /^[a-z0-9][a-z0-9._-]{0,39}$/i.test(code)
            ? 'p_legacy_' + Array.from(code.toLowerCase(), (char) => char.charCodeAt(0).toString(16)).join('')
            : null;
        const option = typeof item.option === 'string' ? item.option : '';
        const key = JSON.stringify([productId || code.toLowerCase() || item.name, option]);
        if (purchases.has(key)) continue;
        purchases.set(key, { productId, option, name: item.name, qty: item.qty, unit: item.unit, createdAt: row.created_at });
        if (purchases.size === 20) break;
      }
      if (purchases.size === 20) break;
    }
    return json({ ok: true, userId: user.id, purchases: [...purchases.values()] });
  } catch {
    return json({ ok: false, error: 'purchases_unavailable' }, 503);
  }
}

async function memberOrders(request, env, url) {
  if (request.method !== 'GET') return json({ ok: false, error: 'method_not_allowed' }, 405);
  if (!sameOrigin(request)) return json({ ok: false, error: 'forbidden' }, 403);
  const user = await currentUser(request, env);
  if (!user) return json({ ok: false, error: 'login_required' }, 401);

  const before = url.searchParams.get('before');
  const beforeId = url.searchParams.get('beforeId');
  if ((before !== null || beforeId !== null) && (
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(before) || !ORDER_ID.test(beforeId)
  )) return json({ ok: false, error: 'bad_cursor' }, 400);

  try {
    const query = 'SELECT id, created_at, body, status, tracking_number FROM orders WHERE user_id = ?';
    const paging = ' ORDER BY created_at DESC, id DESC LIMIT ?';
    const limit = MEMBER_ORDER_PAGE_SIZE + 1;
    const { results } = before
      ? await env.ORDERS_DB.prepare(query + ' AND (created_at, id) < (?, ?)' + paging)
        .bind(user.id, before, beforeId, limit).all()
      : await env.ORDERS_DB.prepare(query + paging).bind(user.id, limit).all();
    const rows = results.slice(0, MEMBER_ORDER_PAGE_SIZE);
    const orders = rows.map((row) => {
      const { items, depositor, postcode, address, addressDetail, fee, total, depositAmount } = JSON.parse(row.body);
      return {
        id: row.id, createdAt: row.created_at, status: row.status,
        items, depositor, postcode, address, addressDetail, fee, total, depositAmount,
        trackingNumber: row.status === '발송완료' ? row.tracking_number : null
      };
    });
    const last = rows.at(-1);
    return json({
      ok: true, user: { id: user.id, name: user.name }, orders,
      payment: orders.some((order) => order.status === '입금 대기') ? readAccounts(env) : null,
      next: results.length > rows.length ? { before: last.created_at, beforeId: last.id } : null
    });
  } catch {
    return json({ ok: false, error: 'orders_unavailable' }, 503);
  }
}

async function saveShipment(request, env) {
  if (request.method !== 'POST') return json({ ok: false, error: 'method_not_allowed' }, 405);
  if (!sameOrigin(request) || !await isAdmin(request, env)) {
    return json({ ok: false, error: 'unauthorized' }, 401);
  }
  if (!env.ORDERS_DB) return json({ ok: false, error: 'orders_unavailable' }, 503);

  const data = await readJson(request);
  const tracking = typeof data?.trackingNumber === 'string' && data.trackingNumber.length <= 24
    ? data.trackingNumber.replace(/[ -]/g, '') : '';
  if (!data || typeof data.id !== 'string' || !ORDER_ID.test(data.id) ||
      !TRACKING_NUMBER.test(tracking) ||
      !['입금 확인', '발송완료'].includes(data.previousStatus) ||
      !(data.previousTracking === null || (typeof data.previousTracking === 'string' &&
        TRACKING_NUMBER.test(data.previousTracking)))) {
    return json({ ok: false, error: 'bad_request' }, 400);
  }

  try {
    /* previousTracking이 null인 경우(운송장 없이 '발송완료'로 바꾼 주문)도 저장될 수 있게 IS ?로 비교합니다. */
    const result = await env.ORDERS_DB.prepare(
      "UPDATE orders SET tracking_number = ?, status = '발송완료' WHERE id = ? AND status = ? AND tracking_number IS ?"
    ).bind(tracking, data.id, data.previousStatus, data.previousTracking).run();
    return result.meta.changes ? json({ ok: true, trackingNumber: tracking })
      : json({ ok: false, error: 'status_changed' }, 409);
  } catch {
    return json({ ok: false, error: 'orders_unavailable' }, 503);
  }
}

async function manageOrders(request, env) {
  if (!sameOrigin(request) || !await isAdmin(request, env)) {
    return json({ ok: false, error: 'unauthorized' }, 401);
  }
  if (!env.ORDERS_DB) return json({ ok: false, error: 'orders_unavailable' }, 503);
  try {
    if (request.method === 'GET') {
      const { results } = await env.ORDERS_DB.prepare(
        'SELECT id, created_at, body, status, tracking_number FROM orders ORDER BY created_at DESC'
      ).all();
      return json({ ok: true, orders: results.map((row) => ({
        ...JSON.parse(row.body), id: row.id, createdAt: row.created_at, status: row.status,
        trackingNumber: row.tracking_number
      })) });
    }
    if (request.method === 'DELETE') {
      const data = await readInquiryInput(request);
      if (typeof data?.id !== 'string' || !ORDER_ID.test(data.id)) return json({ ok: false, error: 'bad_request' }, 400);
      await env.ORDERS_DB.prepare('DELETE FROM orders WHERE id = ?').bind(data.id).run();
      return json({ ok: true });
    }
    if (request.method === 'PATCH') {
      const data = await request.json().catch(() => null);
      if (!data || !ORDER_ID.test(data.id) || !ORDER_STATUSES.includes(data.status) ||
          !ORDER_STATUSES.includes(data.previousStatus)) {
        return json({ ok: false, error: 'bad_request' }, 400);
      }
      const result = await env.ORDERS_DB.prepare(
        'UPDATE orders SET status = ? WHERE id = ? AND (status = ? OR status = ?)'
      ).bind(data.status, data.id, data.previousStatus, data.status).run();
      return result.meta.changes ? json({ ok: true }) : json({ ok: false, error: 'status_changed' }, 409);
    }
    return json({ ok: false, error: 'method_not_allowed' }, 405);
  } catch {
    return json({ ok: false, error: 'orders_unavailable' }, 503);
  }
}

const MENU_KEY = /^[a-z][a-z0-9_-]{0,47}$/;

function validateMenus(items) {
  if (!Array.isArray(items) || items.length < 1 || items.length > 50) return null;
  const keys = new Set();
  const menus = [];
  for (const item of items) {
    if (!item || typeof item.key !== 'string' || !MENU_KEY.test(item.key) || keys.has(item.key) ||
        typeof item.label !== 'string' || !item.label.trim() || item.label.length > 44 ||
        typeof item.note !== 'string' || item.note.length > 180 ||
        typeof item.hidden !== 'boolean' || !Array.isArray(item.codes) || item.codes.length > 500 ||
        !item.codes.every((code) => typeof code === 'string' && /^[a-z0-9._-]{1,40}$/i.test(code))) {
      return null;
    }
    keys.add(item.key);
    menus.push({ key: item.key, label: item.label.trim(), note: item.note.trim(), hidden: item.hidden,
      codes: [...new Set(item.codes.map((code) => code.toLowerCase()))] });
  }
  return menus.some((menu) => menu.key === 'all' && !menu.hidden) ? menus : null;
}

async function catalogMenu(request, env) {
  const db = env.CATALOG_DB || env.ORDERS_DB;
  if (!['GET', 'PUT'].includes(request.method)) return json({ ok: false }, 405);
  if (request.method === 'PUT') {
    if (!sameOrigin(request)) return json({ ok: false }, 403);
    if (!await isAdmin(request, env)) return json({ ok: false }, 401);
  }
  if (!db) return json({ ok: false, error: 'storage_unavailable' }, 503);
  try {
    if (request.method === 'GET') {
      const row = await db.prepare('SELECT revision, body FROM catalog_menu WHERE id = 1').first();
      return json({ ok: true, revision: row?.revision || 0, menus: row ? JSON.parse(row.body) : null });
    }
    const raw = await request.text();
    if (raw.length > 300000) return json({ ok: false, error: 'invalid_menu' }, 400);
    let data;
    try { data = JSON.parse(raw); } catch { return json({ ok: false, error: 'invalid_menu' }, 400); }
    const menus = validateMenus(data?.menus);
    if (!menus || !Number.isSafeInteger(data.revision) || data.revision < 0) {
      return json({ ok: false, error: 'invalid_menu' }, 400);
    }
    const body = JSON.stringify(menus);
    const result = data.revision === 0
      ? await db.prepare('INSERT INTO catalog_menu VALUES (1, 1, ?) ON CONFLICT(id) DO NOTHING').bind(body).run()
      : await db.prepare('UPDATE catalog_menu SET body = ?, revision = revision + 1 WHERE id = 1 AND revision = ?')
        .bind(body, data.revision).run();
    if (!result.meta.changes) return json({ ok: false, error: 'menu_changed' }, 409);
    return json({ ok: true, revision: data.revision + 1, menus });
  } catch {
    return json({ ok: false, error: 'storage_unavailable' }, 503);
  }
}

/* ---------- 회원 가입 / 로그인 / 로그아웃 / 내 정보 ---------- */
async function registerUser(request, env) {
  if (!sameOrigin(request)) return json({ ok: false, error: 'forbidden' }, 403);
  const body = await readJson(request);
  const name = body && typeof body.name === 'string' ? body.name.trim() : '';
  const phone = normalizePhone(body && body.phone);
  const password = body && typeof body.password === 'string' ? body.password : '';
  if (!name || name.length > 40) return json({ ok: false, error: 'invalid_name' }, 400);
  if (!PHONE_PATTERN.test(phone)) return json({ ok: false, error: 'invalid_phone' }, 400);
  if (password.length < 6 || password.length > 100) return json({ ok: false, error: 'weak_password' }, 400);
  if (!env.ORDERS_DB || !env.ADMIN_SESSION_SECRET) return json({ ok: false, error: 'auth_unavailable' }, 503);
  try {
    const existing = await env.ORDERS_DB.prepare('SELECT blocked_at FROM users WHERE phone = ?').bind(phone).first();
    if (existing?.blocked_at) return json({ ok: false, error: 'account_blocked' }, 403);
    if (existing) return json({ ok: false, error: 'phone_exists' }, 409);
    const now = new Date().toISOString();
    const user = { id: crypto.randomUUID(), name, phone, updated_at: now };
    const hash = await hashPassword(password);
    try {
      await env.ORDERS_DB.prepare(
        'INSERT INTO users (id, phone, name, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)'
      ).bind(user.id, phone, name, hash, now, now).run();
    } catch {
      /* 같은 번호가 동시에 들어오면 UNIQUE 제약에 걸립니다. */
      const raced = await env.ORDERS_DB.prepare('SELECT id FROM users WHERE phone = ?').bind(phone).first().catch(() => null);
      return json({ ok: false, error: raced ? 'phone_exists' : 'auth_unavailable' }, raced ? 409 : 503);
    }
    const token = await userSessionToken(user, env.ADMIN_SESSION_SECRET);
    return withUserSession({ ok: true, user: publicUser(user) }, token, USER_SESSION_SECONDS);
  } catch {
    return json({ ok: false, error: 'auth_unavailable' }, 503);
  }
}

async function loginUser(request, env) {
  if (!sameOrigin(request)) return json({ ok: false, error: 'forbidden' }, 403);
  const body = await readJson(request);
  const phone = normalizePhone(body && body.phone);
  const password = body && typeof body.password === 'string' ? body.password : '';
  if (!PHONE_PATTERN.test(phone) || !password) return json({ ok: false, error: 'invalid_credentials' }, 401);
  if (!env.ORDERS_DB || !env.ADMIN_SESSION_SECRET) return json({ ok: false, error: 'auth_unavailable' }, 503);
  try {
    const row = await env.ORDERS_DB.prepare(
      'SELECT id, name, phone, password_hash, updated_at, session_revision, blocked_at FROM users WHERE phone = ?'
    ).bind(phone).first();
    if (!row || !await verifyPassword(password, row.password_hash)) {
      return json({ ok: false, error: 'invalid_credentials' }, 401);
    }
    if (row.blocked_at) return json({ ok: false, error: 'account_blocked' }, 403);
    const token = await userSessionToken(row, env.ADMIN_SESSION_SECRET);
    return withUserSession({ ok: true, user: publicUser(row) }, token, USER_SESSION_SECONDS);
  } catch {
    return json({ ok: false, error: 'auth_unavailable' }, 503);
  }
}

function logoutUser() {
  return withUserSession({ ok: true, user: null }, '', 0);
}

async function meUser(request, env) {
  const user = await currentUser(request, env);
  if (!user && userCookie(request)) return logoutUser();
  return json({ ok: true, user: publicUser(user) });
}

async function manageMembers(request, env, url) {
  if (!sameOrigin(request) || !await isAdmin(request, env)) {
    return json({ ok: false, error: 'unauthorized' }, 401);
  }
  const db = env.ORDERS_DB;
  if (!db) return json({ ok: false, error: 'storage_unavailable' }, 503);
  try {
    if (request.method === 'GET') {
      const cursor = url.searchParams.get('before');
      const before = cursor === null ? null : Number(cursor);
      if (cursor !== null && (!/^[1-9][0-9]*$/.test(cursor) || !Number.isSafeInteger(before))) {
        return json({ ok: false, error: 'bad_cursor' }, 400);
      }
      const { results } = await db.prepare(
        "SELECT rowid AS position, id, name, substr(phone, 1, 3) || '-****-' || substr(phone, -4) AS maskedPhone, " +
        'created_at, blocked_at FROM users ' + (before === null ? '' : 'WHERE rowid < ? ') + 'ORDER BY rowid DESC LIMIT 51'
      ).bind(...(before === null ? [] : [before])).all();
      const members = results.slice(0, 50);
      const next = results.length > 50 ? members.at(-1).position : null;
      return json({ ok: true, members, next });
    }
    if (request.method !== 'PATCH') return json({ ok: false, error: 'method_not_allowed' }, 405);
    const data = await readInquiryInput(request);
    if (typeof data?.id !== 'string' || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(data.id) ||
        typeof data.blocked !== 'boolean') return json({ ok: false, error: 'bad_request' }, 400);
    const row = await db.prepare(
      'UPDATE users SET session_revision = session_revision + CASE WHEN (blocked_at IS NOT NULL) <> ? THEN 1 ELSE 0 END, ' +
      'blocked_at = CASE WHEN ? THEN COALESCE(blocked_at, ?) ELSE NULL END WHERE id = ? RETURNING blocked_at'
    ).bind(Number(data.blocked), Number(data.blocked), new Date().toISOString(), data.id).first();
    return row ? json({ ok: true, blockedAt: row.blocked_at }) : json({ ok: false, error: 'user_not_found' }, 404);
  } catch {
    return json({ ok: false, error: 'storage_unavailable' }, 503);
  }
}

/* ---------- 운영방: 회원 비밀번호 초기화 ---------- */
function randomPassword() {
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += String(bytes[i] % 10);
  return out;
}

async function adminResetUserPassword(request, env) {
  if (request.method !== 'POST') return json({ ok: false, error: 'method_not_allowed' }, 405);
  if (!sameOrigin(request) || !await isAdmin(request, env)) {
    return json({ ok: false, error: 'unauthorized' }, 401);
  }
  if (!env.ORDERS_DB) return json({ ok: false, error: 'storage_unavailable' }, 503);
  const body = await readJson(request);
  const phone = normalizePhone(body && body.phone);
  if (!PHONE_PATTERN.test(phone)) return json({ ok: false, error: 'invalid_phone' }, 400);
  const custom = body && typeof body.password === 'string' ? body.password.trim() : '';
  if (custom && (custom.length < 6 || custom.length > 100)) {
    return json({ ok: false, error: 'weak_password' }, 400);
  }
  try {
    const row = await env.ORDERS_DB.prepare(
      'SELECT id, name, phone FROM users WHERE phone = ?'
    ).bind(phone).first();
    if (!row) return json({ ok: false, error: 'user_not_found' }, 404);
    const temporaryPassword = custom || randomPassword();
    const hash = await hashPassword(temporaryPassword);
    const updated = new Date().toISOString();
    await env.ORDERS_DB.prepare(
      'UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?'
    ).bind(hash, updated, row.id).run();
    return json({ ok: true, user: publicUser(row), temporaryPassword });
  } catch {
    return json({ ok: false, error: 'storage_unavailable' }, 503);
  }
}

const SHOP_VISITOR_COOKIE = '__Host-joang-visit';
const SHOP_DAY = 86400000;
const SEOUL_OFFSET = 9 * 60 * 60 * 1000;
const VISIT_GAP = 30 * 60;

function shopDate(time) {
  return new Date(time + SEOUL_OFFSET).toISOString().slice(0, 10);
}

async function recordShopVisit(request, env) {
  if (request.method !== 'POST') return json({ ok: false }, 405);
  if (request.headers.get('Origin') !== new URL(request.url).origin) return json({ ok: false }, 403);
  if (!env.ORDERS_DB) return json({ ok: false }, 503);
  if (await isAdmin(request, env)) return new Response(null, { status: 204 });

  const cookie = (request.headers.get('Cookie') || '').split(/; */)
    .find((part) => part.startsWith(SHOP_VISITOR_COOKIE + '='))?.slice(SHOP_VISITOR_COOKIE.length + 1);
  const existing = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(cookie || '');
  const browserId = existing ? cookie : crypto.randomUUID();
  const now = Date.now();
  const seconds = Math.floor(now / 1000);

  try {
    await env.ORDERS_DB.prepare(
      'INSERT INTO shop_daily_visitors (day, browser_id, last_visit) VALUES (?, ?, ?) ' +
      'ON CONFLICT(day, browser_id) DO UPDATE SET visits = visits + 1, last_visit = excluded.last_visit ' +
      'WHERE excluded.last_visit >= shop_daily_visitors.last_visit + ?'
    ).bind(shopDate(now), browserId, seconds, VISIT_GAP).run();
    const response = new Response(null, { status: 204, headers: { 'Cache-Control': 'no-store' } });
    if (!existing) response.headers.set('Set-Cookie', SHOP_VISITOR_COOKIE + '=' + browserId +
      '; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=2592000');
    return response;
  } catch {
    return json({ ok: false }, 503);
  }
}

/* ---------- 유입 경로·인기 원단·체류 시간 (운영방 방문·가입 통계 확장) ---------- */
const SHOP_TRACK_SCHEMA = [
  'CREATE TABLE IF NOT EXISTS shop_daily_referrers (' +
    'day TEXT NOT NULL, source TEXT NOT NULL, visits INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, source))',
  'CREATE TABLE IF NOT EXISTS shop_daily_product_views (' +
    'day TEXT NOT NULL, product_id TEXT NOT NULL, views INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, product_id))',
  'CREATE TABLE IF NOT EXISTS shop_daily_dwell (' +
    'day TEXT NOT NULL PRIMARY KEY, sessions INTEGER NOT NULL DEFAULT 0, total_seconds INTEGER NOT NULL DEFAULT 0)'
];
let shopTrackSchemaReady = false;

/* 새 통계 테이블 3개는 처음 쓰일 때 한 번만 만듭니다(shop-track-schema.sql과 같은 모양). */
async function ensureShopTrackTables(db) {
  if (shopTrackSchemaReady) return;
  for (const sql of SHOP_TRACK_SCHEMA) await db.prepare(sql).run();
  shopTrackSchemaReady = true;
}

const SHOP_SOURCE_HOSTS = [
  ['네이버', /(^|\.)naver\.com$|^naver\.me$/],
  ['구글', /(^|\.)google\.[a-z.]+$/],
  ['다음', /(^|\.)daum\.net$|(^|\.)daum\.com$/],
  ['유튜브', /(^|\.)youtube\.com$|^youtu\.be$/],
  ['인스타그램', /(^|\.)instagram\.com$/],
  ['밴드', /(^|\.)band\.us$|(^|\.)bandapp\.com$/]
];

/* referrer 호스트(도메인만, 경로·쿼리는 받지 않음)와 utm_source로 유입 경로를 단순 분류합니다. */
function classifyShopReferrer(ref, utm, selfHost) {
  let host = '';
  let badHost = false;
  if (typeof ref === 'string') {
    host = ref.trim().toLowerCase().replace(/^www\./, '').slice(0, 253);
    if (host && !/^[a-z0-9.-]+$/.test(host)) { host = ''; badHost = true; }
  }
  const token = typeof utm === 'string' ? utm.trim().toLowerCase().slice(0, 60) : '';
  const fromToken = () => {
    if (/naver/.test(token)) return '네이버';
    if (/google/.test(token)) return '구글';
    if (/daum/.test(token)) return '다음';
    if (/youtube/.test(token)) return '유튜브';
    if (/instagram|insta/.test(token)) return '인스타그램';
    if (/band/.test(token)) return '밴드';
    return '기타';
  };
  if (host) {
    if (host === selfHost) return token ? fromToken() : null;
    const found = SHOP_SOURCE_HOSTS.find(([, pattern]) => pattern.test(host));
    return found ? found[0] : '기타';
  }
  if (badHost && !token) return null;
  return token ? fromToken() : '직접';
}

/* 손님 화면에서 보내는 최소 수집 신호(유입 경로 1회, 상품 상세 1회, 체류 시간 초)를 기록합니다.
   IP·이름·전체 URL은 받지 않고, 실패해도 손님 화면에는 아무 영향이 없습니다. */
async function recordShopTrack(request, env) {
  if (request.method !== 'POST') return json({ ok: false }, 405);
  if (request.headers.get('Origin') !== new URL(request.url).origin) return json({ ok: false }, 403);
  const db = env.ORDERS_DB;
  if (!db) return json({ ok: false }, 503);
  if (await isAdmin(request, env)) return new Response(null, { status: 204 });

  let data;
  try {
    const text = await request.text();
    if (!text || text.length > 500) return json({ ok: false }, 400);
    data = JSON.parse(text);
  } catch {
    return json({ ok: false }, 400);
  }
  if (!data || typeof data !== 'object') return json({ ok: false }, 400);

  const day = shopDate(Date.now());
  try {
    await ensureShopTrackTables(db);
    if (data.t === 'ref') {
      const selfHost = new URL(request.url).hostname.toLowerCase().replace(/^www\./, '');
      const source = classifyShopReferrer(data.ref, data.utm, selfHost);
      if (source) {
        await db.prepare(
          'INSERT INTO shop_daily_referrers (day, source, visits) VALUES (?, ?, 1) ' +
          'ON CONFLICT(day, source) DO UPDATE SET visits = visits + 1'
        ).bind(day, source).run();
      }
    } else if (data.t === 'view') {
      if (typeof data.id !== 'string' || !PRODUCT_ID.test(data.id)) return json({ ok: false }, 400);
      await db.prepare(
        'INSERT INTO shop_daily_product_views (day, product_id, views) ' +
        'SELECT ?, ?, 1 WHERE EXISTS (SELECT 1 FROM products WHERE product_key = ? AND body IS NOT NULL) ' +
        'ON CONFLICT(day, product_id) DO UPDATE SET views = views + 1'
      ).bind(day, data.id, data.id).run();
    } else if (data.t === 'dwell') {
      const sec = data.sec;
      if (!Number.isInteger(sec) || sec < 1 || sec > 1800) return json({ ok: false }, 400);
      const first = data.first === true ? 1 : 0;
      await db.prepare(
        'INSERT INTO shop_daily_dwell (day, sessions, total_seconds) VALUES (?, ?, ?) ' +
        'ON CONFLICT(day) DO UPDATE SET sessions = sessions + excluded.sessions, ' +
        'total_seconds = total_seconds + excluded.total_seconds'
      ).bind(day, first, sec).run();
    } else {
      return json({ ok: false }, 400);
    }
    return new Response(null, { status: 204, headers: { 'Cache-Control': 'no-store' } });
  } catch {
    return json({ ok: false }, 503);
  }
}

/* 방문·유입·인기 원단·체류 시간 통계(개인정보 없음). 운영방(A)과 관리자방(B)이 함께 씁니다. */
async function shopStatsPayload(env) {
  const db = env.ORDERS_DB;
  if (!db) return json({ ok: false }, 503);

  const now = Date.now();
  const dates = Array.from({ length: 14 }, (_, i) => shopDate(now - (13 - i) * SHOP_DAY));
  const [start, recentStart, today] = [dates[0], dates[7], dates[13]];
  const from = new Date(start + 'T00:00:00+09:00').toISOString();
  const until = new Date(new Date(today + 'T00:00:00+09:00').getTime() + SHOP_DAY).toISOString();
  try {
    /* 새 테이블이 아직 없어도 기존 방문·가입 통계는 그대로 보여 줍니다. */
    const trackReady = await ensureShopTrackTables(db).then(() => true).catch(() => false);
    const statements = [
      db.prepare(
        'SELECT day, SUM(visits) AS visits, COUNT(*) AS visitors FROM shop_daily_visitors ' +
        'WHERE day BETWEEN ? AND ? GROUP BY day'
      ).bind(start, today),
      db.prepare(
        "SELECT CASE WHEN day >= ? THEN 'recent' ELSE 'previous' END AS period, " +
        'SUM(visits) AS visits, COUNT(DISTINCT browser_id) AS visitors FROM shop_daily_visitors ' +
        'WHERE day BETWEEN ? AND ? GROUP BY period'
      ).bind(recentStart, start, today),
      db.prepare(
        "SELECT date(created_at, '+9 hours') AS day, COUNT(*) AS signups FROM users " +
        'WHERE created_at >= ? AND created_at < ? GROUP BY day'
      ).bind(from, until),
      db.prepare('SELECT COUNT(*) AS total FROM users')
    ];
    if (trackReady) {
      statements.push(
        db.prepare(
          'SELECT source, SUM(visits) AS visits FROM shop_daily_referrers ' +
          'WHERE day BETWEEN ? AND ? GROUP BY source ORDER BY visits DESC, source'
        ).bind(recentStart, today),
        db.prepare(
          'SELECT v.product_id AS productId, p.code AS code, json_extract(p.body, \'$.name\') AS name, ' +
          'SUM(v.views) AS views FROM shop_daily_product_views v ' +
          'LEFT JOIN products p ON p.product_key = v.product_id AND p.body IS NOT NULL ' +
          'WHERE v.day BETWEEN ? AND ? GROUP BY v.product_id ORDER BY views DESC, v.product_id LIMIT 10'
        ).bind(recentStart, today),
        db.prepare(
          'SELECT day, sessions, total_seconds FROM shop_daily_dwell WHERE day BETWEEN ? AND ?'
        ).bind(recentStart, today)
      );
    }
    const [daily, weekly, memberDaily, members, referrerRows, topRows, dwellRows] = await db.batch(statements);
    const rows = dates.map((day) => ({
      day,
      visits: daily.results.find((row) => row.day === day)?.visits ?? 0,
      visitors: daily.results.find((row) => row.day === day)?.visitors ?? 0,
      signups: memberDaily.results.find((row) => row.day === day)?.signups ?? 0
    }));
    function week(period, days) {
      const summary = weekly.results.find((row) => row.period === period);
      return {
        start: days[0].day, end: days.at(-1).day,
        visits: summary?.visits ?? 0, visitors: summary?.visitors ?? 0,
        signups: days.reduce((sum, day) => sum + day.signups, 0)
      };
    }
    const referrers = (referrerRows?.results ?? []).map((row) => ({ source: row.source, visits: row.visits }));
    const topProducts = (topRows?.results ?? []).map((row) => ({
      productId: row.productId, code: row.code || '',
      name: row.name || '(삭제된 상품)', views: row.views
    }));
    const dwellList = dwellRows?.results ?? [];
    const todayDwell = dwellList.find((row) => row.day === today);
    const recentSessions = dwellList.reduce((sum, row) => sum + (row.sessions || 0), 0);
    const recentSeconds = dwellList.reduce((sum, row) => sum + (row.total_seconds || 0), 0);
    const average = (seconds, sessions) => sessions > 0 ? Math.round(seconds / sessions) : 0;
    return json({
      ok: true, totalMembers: members.results[0].total, today: rows.at(-1),
      recent: week('recent', rows.slice(7)), previous: week('previous', rows.slice(0, 7)),
      daily: rows.slice(7).reverse(),
      referrers, topProducts,
      dwell: {
        todaySessions: todayDwell?.sessions ?? 0,
        todayAvgSeconds: average(todayDwell?.total_seconds ?? 0, todayDwell?.sessions ?? 0),
        recentSessions, recentAvgSeconds: average(recentSeconds, recentSessions)
      }
    });
  } catch {
    return json({ ok: false }, 503);
  }
}

/* 운영방(A) 비밀번호 쿠키 전용 */
async function adminShopStats(request, env) {
  if (request.method !== 'GET') return json({ ok: false }, 405);
  if (!sameOrigin(request) || !await isAdmin(request, env)) return json({ ok: false }, 401);
  return shopStatsPayload(env);
}

/* 관리자방(B) 회원 로그인(운영진·실무 관리자) 또는 운영방(A) 쿠키 보유자만 허용합니다.
   비로그인은 401, 직원 권한이 없는 일반 회원은 403 으로 막습니다. */
async function staffShopStats(request, env) {
  if (request.method !== 'GET') return json({ ok: false }, 405);
  if (!sameOrigin(request)) return json({ ok: false }, 403);
  if (await isAdmin(request, env)) return shopStatsPayload(env);
  const user = await currentUser(request, env);
  if (!user) return json({ ok: false }, 401);
  const db = env.ORDERS_DB;
  if (!db) return json({ ok: false }, 503);
  try {
    const allowed = await db.prepare('SELECT 1 AS allowed FROM staff_roles WHERE user_id = ?').bind(user.id).first();
    if (!allowed) return json({ ok: false, error: 'staff_required' }, 403);
  } catch {
    return json({ ok: false }, 503);
  }
  return shopStatsPayload(env);
}

const PRODUCT_ID = /^p_(?:[a-f0-9]{32}|legacy_[a-f0-9]{2,80})$/;
const NEW_PRODUCT_ID = /^p_[a-f0-9]{32}$/;
const PRODUCT_CODE = /^[a-z0-9][a-z0-9._-]{0,39}$/i;
const PRODUCT_IMAGE_PATH = /^\/api\/product-images\/([a-f0-9]{32})$/;
const MAX_PRODUCT_PHOTOS = 24;
const MAX_UPLOAD_BYTES = 400000;

function allowedProductPhoto(url, oldPhotos) {
  if (typeof url !== 'string' || url.length > 1600) return false;
  if (PRODUCT_IMAGE_PATH.test(url)) return oldPhotos.includes(url);
  if (/^images\/[a-z0-9_.-]+(?:\/[a-z0-9_.-]+)*\.(?:gif|jpe?g|png|webp|avif)$/i.test(url) &&
      !url.split('/').some((part) => part === '..' || part === '.')) return true;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' && !parsed.username && !parsed.password;
  } catch {
    return false;
  }
}

function validProductDate(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const date = new Date(value + 'T00:00:00Z');
  return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

/* 상품 옵션: ["금장(a)", "은장(b)"] 또는 [{ label, price }] 배열. 같은 이름은 한 번만. */
function normalizeProductOptions(value) {
  if (!Array.isArray(value) || value.length > 50) return null;
  const labels = new Set();
  const options = [];
  for (const entry of value) {
    let label, price;
    if (typeof entry === 'string') {
      label = entry;
    } else if (entry && typeof entry === 'object' && typeof entry.label === 'string') {
      label = entry.label;
      if (entry.price !== undefined && entry.price !== null) {
        if (!Number.isSafeInteger(entry.price) || entry.price < 1 || entry.price > 100000000) return null;
        price = entry.price;
      }
    } else return null;
    label = label.trim();
    if (!label || label.length > 80 || labels.has(label)) return null;
    labels.add(label);
    options.push(price === undefined ? label : { label, price });
  }
  return options;
}

function validRelatedIds(ids, ownId) {
  return Array.isArray(ids) && ids.length <= 6 &&
    ids.every((id) => typeof id === 'string' && PRODUCT_ID.test(id) && id !== ownId);
}

function updatedProduct(data, previous, code) {
  if (!data || typeof data.name !== 'string' || !data.name.trim() || data.name.length > 250 ||
      typeof data.summary !== 'string' || data.summary.length > 500 ||
      typeof data.detail !== 'string' || data.detail.length > 16000 ||
      typeof data.stock_note !== 'string' || data.stock_note.length > 400 ||
      typeof data.shipping_note !== 'string' || data.shipping_note.length > 400 ||
      typeof data.price_note !== 'string' || data.price_note.length > 400 ||
      (data.price_unit !== undefined && (typeof data.price_unit !== 'string' || data.price_unit.length > 40)) ||
      !Array.isArray(data.colors) || data.colors.length > 50 ||
      !data.colors.every((color) => typeof color === 'string' && color.trim() && color.length <= 80) ||
      !(validProductDate(data.posted_date) || (previous && !validProductDate(previous.posted_date) && data.posted_date === '')) ||
      !Number.isSafeInteger(data.price) || data.price < 1 || data.price > 100000000 ||
      !['마', '개', '세트'].includes(data.unit) ||
      (data.width_cm !== null && (!Number.isFinite(data.width_cm) || data.width_cm < 1 || data.width_cm > 1000)) ||
      !Array.isArray(data.cats) || data.cats.length > 50 ||
      !data.cats.every((cat) => typeof cat === 'string' && MENU_KEY.test(cat)) ||
      typeof data.bulky !== 'boolean' || typeof data.soldOut !== 'boolean') return null;
  if (data.unit === '마' && (!Number.isInteger(data.minOrder) || data.minOrder < 1 || data.minOrder > 100)) return null;
  if (data.unit === '세트' && (!Number.isFinite(data.setLength) || data.setLength < 0.1 ||
      data.setLength > 1000 || Math.round(data.setLength * 10) / 10 !== data.setLength)) return null;

  const normalizedOptions = data.options === undefined ? undefined : normalizeProductOptions(data.options);
  if (normalizedOptions === null) return null;
  if (data.related_ids !== undefined && !validRelatedIds(data.related_ids, data.id)) return null;
  const minOrder = data.unit === '마' ? data.minOrder : 0;
  const setLength = data.unit === '세트' ? data.setLength : 0;
  const defaultPriceUnit = setLength ? setLength + '마 1세트' : '1' + data.unit;
  const previousDefaultUnit = previous ? (Number(previous.setLength) > 0 ? previous.setLength + '마 1세트' : '1' + previous.unit) : '';
  const keepsPriceUnit = previous && typeof previous.price_unit === 'string' && previous.price_unit &&
    previous.price_unit !== previousDefaultUnit && previous.unit === data.unit && (Number(previous.setLength) || 0) === setLength;
  const requestedPriceUnit = typeof data.price_unit === 'string' ? data.price_unit.trim() : null;
  const priceUnit = requestedPriceUnit === null
    ? (keepsPriceUnit ? previous.price_unit : defaultPriceUnit)
    : (requestedPriceUnit || defaultPriceUnit);
  const product = {
    ...previous, code, name: data.name.trim(),
    name_short: previous?.name === data.name.trim() ? previous.name_short || previous.name : data.name.trim(),
    summary: data.summary.trim(), detail: data.detail.trim(), stock_note: data.stock_note.trim(),
    price: data.price, price_unit: priceUnit,
    unit: data.unit, minOrder, setLength, width_cm: data.width_cm,
    bulky: data.bulky, soldOut: data.soldOut, cats: [...new Set(data.cats)],
    step: 1, sort: previous?.sort ?? -Date.now(), posted_date: data.posted_date,
    colors: [...new Set(data.colors.map((color) => color.trim()))],
    price_note: data.price_note.trim(), shipping_note: data.shipping_note.trim()
  };
  if (normalizedOptions !== undefined) {
    if (normalizedOptions.length) product.options = normalizedOptions;
    else delete product.options;
  }
  if (data.related_ids !== undefined) product.related_ids = [...new Set(data.related_ids)];
  return product;
}

async function adminStorefrontPromotions(request, env) {
  if (request.method !== 'GET' && request.method !== 'PUT') return json({ ok: false }, 405);
  if (!sameOrigin(request) || !await isAdmin(request, env)) return json({ ok: false }, 401);
  const db = env.ORDERS_DB;
  if (!db) return json({ ok: false }, 503);

  try {
    if (request.method === 'GET') {
      const settings = await db.prepare(
        'SELECT revision, best_ids, sale_items, starts_on, ends_on FROM storefront_promotions WHERE id = 1'
      ).first();
      return json({ ok: true, revision: settings.revision, bestIds: JSON.parse(settings.best_ids),
        saleItems: JSON.parse(settings.sale_items), startsOn: settings.starts_on, endsOn: settings.ends_on });
    }

    const data = await readJson(request);
    const validId = (id) => typeof id === 'string' && PRODUCT_ID.test(id);
    const unique = (ids) => new Set(ids).size === ids.length;
    const invalid = () => json({ ok: false, error: 'invalid_selection' }, 400);
    if (!Number.isSafeInteger(data?.revision) || data.revision < 0 ||
        !Array.isArray(data.bestIds) || data.bestIds.length > 10 || !data.bestIds.every(validId) ||
        !unique(data.bestIds) || !Array.isArray(data.saleItems) || ![0, 4, 5].includes(data.saleItems.length) ||
        !data.saleItems.every((item) => validId(item?.id) && Number.isSafeInteger(item.price) && item.price > 0)) {
      return invalid();
    }
    const saleItems = data.saleItems.map(({ id, price }) => ({ id, price }));
    if (!unique(saleItems.map((item) => item.id))) return invalid();
    const startsOn = saleItems.length ? data.startsOn : null;
    const endsOn = saleItems.length ? data.endsOn : null;
    if (saleItems.length && (!validProductDate(startsOn) || !validProductDate(endsOn) || endsOn < startsOn)) return invalid();

    const ids = [...new Set(data.bestIds.concat(saleItems.map((item) => item.id)))];
    const { results } = await db.prepare(
      'SELECT product_key, body, revision FROM products WHERE body IS NOT NULL AND product_key IN (SELECT value FROM json_each(?))'
    ).bind(JSON.stringify(ids)).all();
    if (results.length !== ids.length) return json({ ok: false, error: 'product_changed' }, 409);
    const selected = new Map(results.map((row) => [row.product_key, JSON.parse(row.body)]));
    if ([...selected.values()].some((product) => product.soldOut)) return json({ ok: false, error: 'product_changed' }, 409);
    for (const item of saleItems) {
      const p = selected.get(item.id);
      const discount = p.price - item.price;
      const options = Array.isArray(p.options) ? p.options : [];
      if (!(discount > 0) || options.some((option) => option?.price != null && option.price <= discount)) {
        return json({ ok: false, error: 'invalid_sale_price', productId: item.id }, 400);
      }
    }

    const versions = results.map(({ product_key, revision }) => ({ id: product_key, revision }));
    const result = await db.prepare(
      'UPDATE storefront_promotions SET best_ids = ?, sale_items = ?, starts_on = ?, ends_on = ?, revision = revision + 1 ' +
      'WHERE id = 1 AND revision = ? AND NOT EXISTS (' +
      "SELECT 1 FROM json_each(?) v LEFT JOIN products p ON p.product_key = json_extract(v.value, '$.id') " +
      "WHERE p.body IS NULL OR p.revision <> json_extract(v.value, '$.revision'))"
    ).bind(JSON.stringify(data.bestIds), JSON.stringify(saleItems), startsOn, endsOn, data.revision, JSON.stringify(versions)).run();
    if (!result.meta.changes) return json({ ok: false, error: 'settings_changed' }, 409);
    return json({ ok: true, revision: data.revision + 1 });
  } catch {
    return json({ ok: false, error: 'promotions_unavailable' }, 503);
  }
}

async function listProducts(request, db) {
  const today = shopDate(Date.now());
  const metadata = db.prepare(
    'SELECT revision, best_ids, starts_on, ends_on, (SELECT COALESCE(SUM(revision), 0) FROM products) AS version ' +
    'FROM storefront_promotions WHERE id = 1'
  );
  const etagFor = (settings) => '"storefront-' + settings.version + '-' + settings.revision +
    (settings.starts_on <= today && today <= settings.ends_on ? '-sale' : '') + '"';
  const current = await metadata.first();
  const etag = etagFor(current);
  if (request.headers.get('If-None-Match') === etag) {
    return new Response(null, { status: 304, headers: { ETag: etag, 'Cache-Control': 'no-store' } });
  }

  const [snapshot, catalogue] = await db.batch([
    metadata,
    db.prepare(
      'SELECT p.product_key, p.body, p.revision, s.sale_price, s.position, s.starts_on, s.ends_on ' +
      'FROM products p LEFT JOIN storefront_sale_prices s ON s.product_key = p.product_key AND ? BETWEEN s.starts_on AND s.ends_on ' +
      "WHERE p.body IS NOT NULL ORDER BY json_extract(p.body, '$.posted_date') DESC, json_extract(p.body, '$.sort'), p.product_key"
    ).bind(today)
  ]);
  const settings = snapshot.results[0];
  const response = json({
    ok: true, bestIds: JSON.parse(settings.best_ids),
    products: catalogue.results.map((row) => {
      const product = { ...JSON.parse(row.body), id: row.product_key, revision: row.revision };
      delete product.storefrontSale;
      if (row.sale_price != null) {
        product.storefrontSale = { price: row.sale_price, position: row.position, startsOn: row.starts_on, endsOn: row.ends_on };
      }
      return product;
    })
  });
  response.headers.set('ETag', etagFor(settings));
  return response;
}

function youtubeShortIdFromUrl(value) {
  if (typeof value !== 'string' || value.length > 500) return null;
  const text = value.trim();
  if (!text) return '';
  try {
    const url = new URL(text);
    if (url.protocol !== 'https:' || url.username || url.password || url.port) return null;
    const { hostname, pathname } = url;
    let id;
    if (hostname === 'youtu.be') {
      id = /^\/([A-Za-z0-9_-]{11})\/?$/.exec(pathname)?.[1];
    } else if (['youtube.com', 'www.youtube.com', 'm.youtube.com'].includes(hostname)) {
      id = pathname === '/watch' ? url.searchParams.get('v') :
        /^\/shorts\/([A-Za-z0-9_-]{11})\/?$/.exec(pathname)?.[1];
    }
    return /^[A-Za-z0-9_-]{11}$/.test(id || '') ? id : null;
  } catch {
    return null;
  }
}

async function readProductWrite(request) {
  const length = Number(request.headers.get('Content-Length'));
  if (length > 8 * MAX_UPLOAD_BYTES + 100000) return null;
  if (request.method !== 'PUT') return { data: await readJson(request), files: [] };
  const form = await request.formData().catch(() => null);
  const raw = form?.get('product');
  if (typeof raw !== 'string' || raw.length > 64000) return null;
  let data;
  try { data = JSON.parse(raw); } catch { return null; }
  const files = form.getAll('photos');
  if (files.length > 8 || files.some((file) =>
    typeof file === 'string' || file.type !== 'image/jpeg' || file.size < 4 || file.size > MAX_UPLOAD_BYTES)) return null;
  return { data, files };
}

async function catalogProducts(request, env) {
  const method = request.method;
  if (!['GET', 'PUT', 'PATCH', 'DELETE'].includes(method)) return json({ ok: false }, 405);
  if (method !== 'GET' && (!sameOrigin(request) || !await isAdmin(request, env))) {
    return json({ ok: false, error: 'unauthorized' }, 401);
  }
  const db = env.ORDERS_DB;
  if (!db) return json({ ok: false, error: 'storage_unavailable' }, 503);
  try {
    if (method === 'GET') return await listProducts(request, db);

    const input = await readProductWrite(request);
    const data = input?.data;
    const invalid = () => json({ ok: false, error: 'invalid_product' }, 400);
    const conflict = () => json({ ok: false, error: 'product_changed' }, 409);
    if (!data || typeof data.id !== 'string' || !PRODUCT_ID.test(data.id) ||
        !Number.isSafeInteger(data.revision) || data.revision < 0) return invalid();
    if (method === 'PUT' && (typeof data.code !== 'string' || !PRODUCT_CODE.test(data.code))) return invalid();
    const key = data.id;
    const row = await db.prepare('SELECT code, revision, body FROM products WHERE product_key = ?').bind(key).first();
    if ((row && (row.body === null || row.revision !== data.revision ||
          (method === 'PUT' && row.code !== data.code))) ||
        (!row && (method !== 'PUT' || data.revision !== 0 || !NEW_PRODUCT_ID.test(key)))) return conflict();

    const previous = row ? JSON.parse(row.body) : null;
    const uploads = [];
    let product = null;
    if (method === 'PATCH') {
      const fields = ['soldOut', 'photo_order', 'related_ids'].filter((field) => Object.hasOwn(data, field));
      if (fields.length !== 1) return invalid();
      product = { ...previous };
      if (fields[0] === 'photo_order') {
        // Only accept a permutation of the stored positions, so no photo or blob can be added or removed.
        const photos = previous.images?.length ? previous.images : [previous.image, previous.image_alt].filter(Boolean);
        const order = data.photo_order;
        if (!photos.length || !Array.isArray(order) || order.length !== photos.length ||
            new Set(order).size !== photos.length ||
            !order.every((i) => Number.isInteger(i) && i >= 0 && i < photos.length)) return invalid();
        product.images = order.map((i) => photos[i]);
        product.image = product.images[0];
      } else if (fields[0] === 'related_ids') {
        if (!validRelatedIds(data.related_ids, key)) return invalid();
        product.related_ids = [...new Set(data.related_ids)];
      } else {
        if (typeof data.soldOut !== 'boolean') return invalid();
        product.soldOut = data.soldOut;
      }
    } else if (method === 'PUT') {
      product = updatedProduct(data, previous, data.code);
      const videoId = data.youtube_shorts_url === undefined ? undefined : youtubeShortIdFromUrl(data.youtube_shorts_url);
      if (videoId === null) return json({ ok: false, error: 'invalid_youtube_short' }, 400);
      const photos = data.images;
      const oldPhotos = previous?.images || [];
      if (!product || !Array.isArray(photos) || photos.length + input.files.length > MAX_PRODUCT_PHOTOS ||
          photos.length + input.files.length === 0 || !photos.every((url) => allowedProductPhoto(url, oldPhotos))) {
        return invalid();
      }
      for (const file of input.files) {
        const bytes = await file.arrayBuffer();
        const view = new Uint8Array(bytes);
        if (view[0] !== 255 || view[1] !== 216 || view.at(-2) !== 255 || view.at(-1) !== 217) return invalid();
        const id = crypto.randomUUID().replace(/-/g, '');
        uploads.push({ id, bytes });
      }
      if (videoId) product.youtube_short_id = videoId;
      else if (videoId === '') delete product.youtube_short_id;
      product.images = [...new Set(photos)].concat(uploads.map(({ id }) => '/api/product-images/' + id));
      product.image = product.images[0];
      delete product.image_alt;
    }

    const body = product ? JSON.stringify(product) : null;
    const revision = data.revision + 1;
    const write = row
      ? db.prepare('UPDATE products SET body = ?, revision = ? WHERE product_key = ? AND revision = ?').bind(body, revision, key, data.revision)
      : db.prepare('INSERT INTO products (product_key, code, body) VALUES (?, ?, ?) ON CONFLICT(product_key) DO NOTHING').bind(key, data.code, body);
    const writes = [write];
    for (const { id, bytes } of uploads) {
      writes.push(db.prepare(
        'INSERT INTO product_images (id, product_key, data) SELECT ?, product_key, ? FROM products ' +
        'WHERE product_key = ? AND revision = ? AND body = ?'
      ).bind(id, bytes, key, revision, body));
    }
    if (method !== 'PATCH' && row) {
      writes.push(db.prepare(
        'DELETE FROM product_images WHERE product_key = ? ' +
        'AND EXISTS (SELECT 1 FROM products WHERE product_key = ? AND revision = ? AND body IS ?) ' +
        "AND ('/api/product-images/' || id) NOT IN (SELECT value FROM json_each(?))"
      ).bind(key, key, revision, body, JSON.stringify(product?.images || [])));
    }
    const [saved] = await db.batch(writes);
    if (!saved.meta.changes) return conflict();
    return json({ ok: true, product: product ? { ...product, id: key, revision } : null });
  } catch (error) {
    if (String(error?.message || '').includes('products_active_code_title')) {
      return json({ ok: false, error: 'duplicate_product_title' }, 409);
    }
    return json({ ok: false, error: 'storage_unavailable' }, 503);
  }
}

async function productPhoto(request, env, id) {
  if (!['GET', 'HEAD'].includes(request.method)) return json({ ok: false }, 405);
  if (!env.ORDERS_DB) return json({ ok: false }, 503);
  try {
    const row = await env.ORDERS_DB.prepare('SELECT data FROM product_images WHERE id = ?').bind(id).first();
    if (!row) return json({ ok: false }, 404);
    return new Response(request.method === 'HEAD' ? null : new Uint8Array(row.data), {
      headers: { 'Content-Type': 'image/jpeg', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'public, max-age=300' }
    });
  } catch {
    return json({ ok: false }, 503);
  }
}

/* ---------- 첫 화면 대표 사진 ---------- */
async function shopHomePhoto(request, env) {
  const method = request.method;
  const db = env.ORDERS_DB;
  if (method === 'GET' || method === 'HEAD') {
    let row;
    try {
      row = await db?.prepare(method === 'HEAD'
        ? 'SELECT id FROM home_photo WHERE id = 1'
        : 'SELECT photo FROM home_photo WHERE id = 1').first();
    } catch {
      // The initial static photo also works before the schema is installed.
    }
    if (!row) {
      return new Response(null, {
        status: 307,
        headers: { Location: '/images/home-victoria-linen.webp', 'Cache-Control': 'no-store' }
      });
    }
    return new Response(method === 'HEAD' ? null : new Uint8Array(row.photo), {
      headers: { 'Content-Type': 'image/jpeg', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' }
    });
  }
  if (method !== 'PUT') return json({ ok: false }, 405);
  if (!sameOrigin(request)) return json({ ok: false }, 403);
  if (!await isAdmin(request, env)) return json({ ok: false }, 401);
  if (!db) return json({ ok: false }, 503);
  if (request.headers.get('Content-Type') !== 'image/jpeg' ||
      Number(request.headers.get('Content-Length')) > MAX_UPLOAD_BYTES) return json({ ok: false }, 400);

  const photo = await request.arrayBuffer().catch(() => null);
  if (!photo || photo.byteLength < 4 || photo.byteLength > MAX_UPLOAD_BYTES) return json({ ok: false }, 400);
  const bytes = new Uint8Array(photo);
  if (bytes[0] !== 255 || bytes[1] !== 216 || bytes.at(-2) !== 255 || bytes.at(-1) !== 217) {
    return json({ ok: false }, 400);
  }
  try {
    await db.prepare('INSERT INTO home_photo (id, photo) VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET photo = excluded.photo')
      .bind(photo).run();
    return json({ ok: true });
  } catch {
    return json({ ok: false }, 503);
  }
}

/* ---------- 첫 화면 소식 슬라이드 ---------- */
const HOME_NEWS_LIMIT = 5;
const HOME_NEWS_PHOTO_BYTES = 150000;
const HOME_NEWS_TONES = ['deep', 'leaf', 'cream', 'navy'];
const HOME_NEWS_ID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;

function homeNewsLink(value, origin) {
  if (typeof value !== 'string' || value.length > 500) return null;
  if (!value.trim()) return '';
  try {
    const text = value.trim();
    const url = new URL(text, origin);
    if (url.username || url.password) return null;
    if (/^[/#?]/.test(text) && url.origin === origin) return url.pathname + url.search + url.hash;
    if (/^https:\/\//i.test(text) && url.protocol === 'https:') return url.href;
  } catch {}
  return null;
}

async function saveHomeNews(request, db) {
  const invalid = () => json({ ok: false, error: 'invalid_home_news' }, 400);
  const conflict = () => json({ ok: false, error: 'home_news_changed' }, 409);
  if (Number(request.headers.get('Content-Length')) > HOME_NEWS_LIMIT * HOME_NEWS_PHOTO_BYTES + 16000 ||
      !request.headers.get('Content-Type')?.startsWith('multipart/form-data;')) return invalid();

  let data, form;
  try {
    form = await request.formData();
    const fields = form.get('news');
    if (typeof fields !== 'string' || fields.length > 12000) return invalid();
    data = JSON.parse(fields);
  } catch {
    return invalid();
  }
  if (!Number.isSafeInteger(data?.revision) || data.revision < 0 ||
      !Array.isArray(data.cards) || data.cards.length > HOME_NEWS_LIMIT) return invalid();

  const settings = await db.prepare('SELECT revision, body FROM home_news_settings WHERE id = 1').first();
  if (data.revision !== settings.revision) return conflict();
  const previous = new Map(JSON.parse(settings.body).map((card) => [card.id, card]));
  const cards = [];
  const seen = new Set();
  const origin = new URL(request.url).origin;
  for (const card of data.cards) {
    const id = card?.id;
    const title = inquiryText(card?.title, 70);
    const subtitle = inquiryText(card?.subtitle, 110);
    const link = homeNewsLink(card?.link, origin);
    if (typeof id !== 'string' || !HOME_NEWS_ID.test(id) || seen.has(id) || !title ||
        typeof card.subtitle !== 'string' || card.subtitle.length > 110 ||
        link === null || !HOME_NEWS_TONES.includes(card.tone) || typeof card.enabled !== 'boolean' ||
        typeof card.removePhoto !== 'boolean') return invalid();
    seen.add(id);

    let photo = card.removePhoto ? null : previous.get(id)?.photo || null;
    const file = form.get('photo-' + id);
    if (file !== null) {
      if (typeof file === 'string' || file.type !== 'image/jpeg' || file.size < 4 ||
          file.size > HOME_NEWS_PHOTO_BYTES) return invalid();
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (bytes[0] !== 255 || bytes[1] !== 216 || bytes.at(-2) !== 255 || bytes.at(-1) !== 217) return invalid();
      photo = bytesToBase64(bytes);
    }
    cards.push({ id, title, subtitle, link, tone: card.tone, enabled: card.enabled, photo });
  }
  const result = await db.prepare('UPDATE home_news_settings SET body = ?, revision = revision + 1 WHERE id = 1 AND revision = ?')
    .bind(JSON.stringify(cards), data.revision).run();
  return result.meta.changes ? json({ ok: true, revision: data.revision + 1 }) : conflict();
}

async function homeNews(request, env, admin, photoOnly) {
  if (request.method !== 'GET' && !(admin && !photoOnly && request.method === 'PUT')) return json({ ok: false }, 405);
  if (admin && (!sameOrigin(request) || !await isAdmin(request, env))) return json({ ok: false }, 401);
  const db = env.ORDERS_DB;
  try {
    if (request.method === 'PUT') return await saveHomeNews(request, db);
    if (photoOnly) {
      const params = new URL(request.url).searchParams;
      const id = params.get('id') || '';
      const revision = Number(params.get('v'));
      if (!HOME_NEWS_ID.test(id) || !Number.isSafeInteger(revision) || revision < 0) return json({ ok: false }, 404);
      const row = await db.prepare(
        "SELECT json_extract(c.value, '$.photo') AS photo FROM home_news_settings s, json_each(s.body) c " +
        "WHERE s.id = 1 AND s.revision = ? AND json_extract(c.value, '$.id') = ? " +
        "AND (? = 1 OR json_extract(c.value, '$.enabled') = 1)"
      ).bind(revision, id, Number(admin)).first();
      return row?.photo ? new Response(base64ToBytes(row.photo), {
        headers: { 'Content-Type': 'image/jpeg', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }
      }) : json({ ok: false }, 404);
    }

    const { results } = await db.prepare(
      "SELECT s.revision, json_remove(c.value, '$.photo') AS card, json_extract(c.value, '$.photo') IS NOT NULL AS hasPhoto " +
      "FROM home_news_settings s LEFT JOIN json_each(s.body) c ON (? = 1 OR json_extract(c.value, '$.enabled') = 1) " +
      'WHERE s.id = 1 ORDER BY c.key'
    ).bind(Number(admin)).all();
    return json({ ok: true, revision: results[0]?.revision ?? 0, cards: results.filter((row) => row.card).map((row) => ({
      ...JSON.parse(row.card), hasPhoto: Boolean(row.hasPhoto)
    })) });
  } catch {
    return json({ ok: false }, 503);
  }
}

/* ---------- 주인장 작품 갤러리 ---------- */
const OWNER_WORK_ID = /^[a-f0-9]{32}$/;
const OWNER_WORK_IMAGE_PATH = /^\/api\/owner-work-images\/([a-f0-9]{32})$/;
const OWNER_WORK_TITLE_LIMIT = 80;
const OWNER_WORKS_LIMIT = 100;
const OWNER_WORK_COLUMNS = 'id, title, image, product_url, sort_order, created_at';
let ownerWorksSchemaReady = false;

/* D1 owner_works 테이블은 처음 쓰일 때 한 번만 만듭니다(owner-works-schema.sql과 같은 모양). */
async function ensureOwnerWorksTable(db) {
  if (ownerWorksSchemaReady) return;
  await db.prepare(
    'CREATE TABLE IF NOT EXISTS owner_works (' +
    'id TEXT PRIMARY KEY NOT NULL, ' +
    'title TEXT NOT NULL, ' +
    "product_url TEXT NOT NULL DEFAULT '', " +
    'image TEXT NOT NULL, ' +
    'sort_order INTEGER NOT NULL DEFAULT 0, ' +
    'created_at TEXT NOT NULL, ' +
    'photo BLOB)'
  ).run();
  ownerWorksSchemaReady = true;
}

function ownerWorkImageRef(value) {
  if (typeof value !== 'string') return null;
  const text = value.trim();
  if (!text || text.length > 1600) return null;
  if (PRODUCT_IMAGE_PATH.test(text) || OWNER_WORK_IMAGE_PATH.test(text)) return text;
  if (/^images\/[a-z0-9_.-]+(?:\/[a-z0-9_.-]+)*\.(?:gif|jpe?g|png|webp|avif)$/i.test(text) &&
      !text.split('/').some((part) => part === '..' || part === '.')) return text;
  try {
    const url = new URL(text);
    if (url.protocol === 'https:' && !url.username && !url.password) return url.href;
  } catch {}
  return null;
}

function jpegUpload(bytes) {
  if (!bytes || bytes.byteLength < 4 || bytes.byteLength > MAX_UPLOAD_BYTES) return null;
  if (bytes[0] !== 255 || bytes[1] !== 216 ||
      bytes[bytes.byteLength - 2] !== 255 || bytes[bytes.byteLength - 1] !== 217) return null;
  return bytes;
}

/* multipart: work(JSON) + photo(JPEG 파일) / application/json: {title, product_url, sort_order, image_base64 또는 image} */
async function readOwnerWorkInput(request) {
  const length = Number(request.headers.get('Content-Length'));
  if (length > MAX_UPLOAD_BYTES + 24000) return null;
  const type = (request.headers.get('Content-Type') || '').split(';')[0].trim().toLowerCase();
  if (type === 'multipart/form-data') {
    const form = await request.formData().catch(() => null);
    if (!form) return null;
    const raw = form.get('work');
    if (typeof raw !== 'string' || raw.length > 8000) return null;
    let data;
    try { data = JSON.parse(raw); } catch { return null; }
    const file = form.get('photo');
    let photo = null;
    if (file !== null) {
      if (typeof file === 'string' || file.size < 4 || file.size > MAX_UPLOAD_BYTES) return null;
      photo = jpegUpload(new Uint8Array(await file.arrayBuffer()));
      if (!photo) return null;
    }
    return { data, photo };
  }
  if (type === 'application/json') {
    const data = await readJson(request);
    if (!data || typeof data !== 'object' || Array.isArray(data)) return null;
    let photo = null;
    if (data.image_base64 !== undefined) {
      if (typeof data.image_base64 !== 'string' || !data.image_base64 || data.image_base64.length > 720000) return null;
      try { photo = jpegUpload(base64ToBytes(data.image_base64.replace(/^data:image\/jpeg;base64,/i, ''))); } catch { photo = null; }
      if (!photo) return null;
    }
    return { data, photo };
  }
  return null;
}

function ownerWorkFields(data, origin) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return null;
  const fields = {};
  if (data.title !== undefined) {
    const title = inquiryText(data.title, OWNER_WORK_TITLE_LIMIT);
    if (!title) return null;
    fields.title = title;
  }
  if (data.product_url !== undefined) {
    if (typeof data.product_url !== 'string' || data.product_url.length > 500) return null;
    const link = homeNewsLink(data.product_url, origin);
    if (link === null) return null;
    fields.product_url = link;
  }
  if (data.sort_order !== undefined && data.sort_order !== null && data.sort_order !== '') {
    if (!Number.isSafeInteger(data.sort_order) || Math.abs(data.sort_order) > 1000000) return null;
    fields.sort_order = data.sort_order;
  }
  if (data.image !== undefined) {
    const image = ownerWorkImageRef(data.image);
    if (!image) return null;
    fields.image = image;
  }
  return fields;
}

async function listOwnerWorks(db) {
  const { results } = await db.prepare(
    'SELECT ' + OWNER_WORK_COLUMNS + ' FROM owner_works ORDER BY sort_order ASC, created_at ASC, id ASC'
  ).all();
  return results;
}

async function ownerWorks(request, env) {
  if (request.method !== 'GET') return json({ ok: false }, 405);
  const db = env.ORDERS_DB;
  if (!db) return json({ ok: false, error: 'owner_works_unavailable' }, 503);
  try {
    await ensureOwnerWorksTable(db);
    return json({ ok: true, works: await listOwnerWorks(db) });
  } catch {
    return json({ ok: false, error: 'owner_works_unavailable' }, 503);
  }
}

async function ownerWorkPhoto(request, env, id) {
  if (!['GET', 'HEAD'].includes(request.method)) return json({ ok: false }, 405);
  const db = env.ORDERS_DB;
  if (!db || !OWNER_WORK_ID.test(id)) return json({ ok: false }, 404);
  try {
    await ensureOwnerWorksTable(db);
    const row = await db.prepare('SELECT photo FROM owner_works WHERE id = ?').bind(id).first();
    if (!row?.photo) return json({ ok: false }, 404);
    return new Response(request.method === 'HEAD' ? null : new Uint8Array(row.photo), {
      headers: { 'Content-Type': 'image/jpeg', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'public, max-age=300' }
    });
  } catch {
    return json({ ok: false }, 503);
  }
}

async function adminOwnerWorks(request, env, url, path) {
  if (!sameOrigin(request)) return json({ ok: false, error: 'forbidden' }, 403);
  if (!await isAdmin(request, env)) return json({ ok: false, error: 'unauthorized' }, 401);
  const db = env.ORDERS_DB;
  if (!db) return json({ ok: false, error: 'owner_works_unavailable' }, 503);
  const method = request.method;
  const invalid = () => json({ ok: false, error: 'invalid_work' }, 400);
  try {
    await ensureOwnerWorksTable(db);

    if (path === '/api/admin/owner-works/order') {
      if (method !== 'PUT') return json({ ok: false }, 405);
      if (Number(request.headers.get('Content-Length')) > 24000) return invalid();
      const data = await readJson(request);
      const ids = data?.ids;
      if (!Array.isArray(ids) || !ids.length || ids.length > OWNER_WORKS_LIMIT ||
          !ids.every((id) => typeof id === 'string' && OWNER_WORK_ID.test(id)) ||
          new Set(ids).size !== ids.length) return invalid();
      const { results } = await db.prepare('SELECT id FROM owner_works').all();
      if (results.length !== ids.length || results.some((row) => !ids.includes(row.id))) {
        return json({ ok: false, error: 'works_changed' }, 409);
      }
      await db.batch(ids.map((id, index) =>
        db.prepare('UPDATE owner_works SET sort_order = ? WHERE id = ?').bind(index + 1, id)));
      return json({ ok: true, works: await listOwnerWorks(db) });
    }

    if (path === '/api/admin/owner-works') {
      if (method !== 'POST') return json({ ok: false }, 405);
      const input = await readOwnerWorkInput(request);
      if (!input) return invalid();
      const fields = ownerWorkFields(input.data, url.origin);
      if (!fields || !fields.title || (!input.photo && !fields.image)) return invalid();
      const count = await db.prepare('SELECT COUNT(*) AS total FROM owner_works').first();
      if ((count?.total || 0) >= OWNER_WORKS_LIMIT) return json({ ok: false, error: 'too_many_works' }, 409);
      const id = crypto.randomUUID().replace(/-/g, '');
      const image = input.photo ? '/api/owner-work-images/' + id : fields.image;
      const createdAt = new Date().toISOString();
      let sortOrder = fields.sort_order;
      if (sortOrder === undefined) {
        const last = await db.prepare('SELECT COALESCE(MAX(sort_order), 0) AS last FROM owner_works').first();
        sortOrder = (last?.last || 0) + 1;
      }
      const work = { id, title: fields.title, image, product_url: fields.product_url || '', sort_order: sortOrder, created_at: createdAt };
      await db.prepare(
        'INSERT INTO owner_works (id, title, image, product_url, sort_order, created_at, photo) VALUES (?, ?, ?, ?, ?, ?, ?)'
      ).bind(id, work.title, image, work.product_url, sortOrder, createdAt, input.photo || null).run();
      return json({ ok: true, work }, 201);
    }

    const match = /^\/api\/admin\/owner-works\/([a-f0-9]{32})$/.exec(path);
    if (!match) return invalid();
    const id = match[1];
    if (method === 'DELETE') {
      const result = await db.prepare('DELETE FROM owner_works WHERE id = ?').bind(id).run();
      if (!result.meta.changes) return json({ ok: false, error: 'not_found' }, 404);
      return json({ ok: true, id });
    }
    if (method !== 'PATCH' && method !== 'PUT') return json({ ok: false }, 405);
    const input = await readOwnerWorkInput(request);
    if (!input) return invalid();
    const fields = ownerWorkFields(input.data, url.origin);
    if (!fields) return invalid();
    const existing = await db.prepare(
      'SELECT id, title, image, product_url, sort_order, created_at FROM owner_works WHERE id = ?'
    ).bind(id).first();
    if (!existing) return json({ ok: false, error: 'not_found' }, 404);
    const title = fields.title === undefined ? existing.title : fields.title;
    const productUrl = fields.product_url === undefined ? existing.product_url : fields.product_url;
    const sortOrder = fields.sort_order === undefined ? existing.sort_order : fields.sort_order;
    if (!title) return invalid();
    let image = existing.image;
    const writes = [];
    if (input.photo) {
      image = '/api/owner-work-images/' + id;
      writes.push(db.prepare('UPDATE owner_works SET photo = ? WHERE id = ?').bind(input.photo, id));
    } else if (fields.image && fields.image !== existing.image) {
      image = fields.image;
      writes.push(db.prepare('UPDATE owner_works SET photo = NULL WHERE id = ?').bind(id));
    }
    writes.unshift(db.prepare(
      'UPDATE owner_works SET title = ?, product_url = ?, sort_order = ?, image = ? WHERE id = ?'
    ).bind(title, productUrl, sortOrder, image, id));
    await db.batch(writes);
    return json({ ok: true, work: { id, title, image, product_url: productUrl, sort_order: sortOrder, created_at: existing.created_at } });
  } catch {
    return json({ ok: false, error: 'owner_works_unavailable' }, 503);
  }
}

const PUBLIC_SHOP_ORIGIN = 'https://joang-fabric.soo105562.workers.dev';

function publicProductUrl(origin, id) {
  const url = new URL('/', origin);
  url.searchParams.set('product', id);
  return url.href;
}

function escapeMarkup(value) {
  return String(value ?? '').replace(/[&<>"']/g, (char) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' })[char]);
}

function plainSummary(value, limit) {
  const text = String(value ?? '').replace(/\s+/g, ' ').trim();
  return text.length > limit ? text.slice(0, limit - 1).trimEnd() + '…' : text;
}

function sitemapEntry(url, lastmod) {
  const date = typeof lastmod === 'string' && Number.isFinite(Date.parse(lastmod))
    ? '<lastmod>' + new Date(lastmod).toISOString() + '</lastmod>' : '';
  return '<url><loc>' + escapeMarkup(url) + '</loc>' + date + '</url>';
}

async function productSitemap(request, env) {
  try {
    const [{ results }, home] = await env.ORDERS_DB.batch([
      env.ORDERS_DB.prepare('SELECT product_key, updated_at FROM products WHERE body IS NOT NULL ORDER BY product_key'),
      env.ORDERS_DB.prepare('SELECT MAX(updated_at) AS updated_at FROM products')
    ]);
    const entries = [sitemapEntry(PUBLIC_SHOP_ORIGIN + '/', home.results[0]?.updated_at)];
    for (const row of results) {
      if (PRODUCT_ID.test(row.product_key)) {
        entries.push(sitemapEntry(publicProductUrl(PUBLIC_SHOP_ORIGIN, row.product_key), row.updated_at));
      }
    }
    return new Response(request.method === 'HEAD' ? null :
      '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
      entries.join('\n') + '\n</urlset>\n', {
      headers: { 'Content-Type': 'application/xml; charset=utf-8', 'Cache-Control': 'no-cache' }
    });
  } catch {
    return new Response('Sitemap temporarily unavailable', { status: 503, headers: { 'Retry-After': '60' } });
  }
}

function verificationTags(env) {
  return [
    ['naver-site-verification', env.NAVER_SITE_VERIFICATION],
    ['google-site-verification', env.GOOGLE_SITE_VERIFICATION]
  ].filter(([, token]) => typeof token === 'string' && token.trim() &&
    token.trim().length <= 256).map(([name, token]) =>
    '<meta name="' + name + '" content="' + escapeMarkup(token.trim()) + '">').join('');
}

function publicProductImage(product, origin) {
  const value = product.images?.[0] || product.image;
  if (!value) return '';
  try {
    const url = new URL(value, origin + '/');
    if (url.protocol === 'https:' && !url.username && !url.password) return url.href;
  } catch {}
  return '';
}

function productSeo(product, id, origin) {
  const name = plainSummary(product.name, 250);
  const description = plainSummary(product.summary || product.detail || name, 160);
  const detail = plainSummary(product.detail, 440);
  const image = publicProductImage(product, origin);
  const canonical = publicProductUrl(origin, id);
  const availability = product.soldOut ? 'OutOfStock' : 'InStock';
  const structured = {
    '@context': 'https://schema.org', '@type': 'Product', name, sku: id, description, url: canonical,
    ...(image ? { image: [image] } : {}),
    offers: {
      '@type': 'Offer', url: canonical, priceCurrency: 'KRW', price: product.price,
      availability: 'https://schema.org/' + availability
    }
  };
  const defaultUnit = product.unit === '세트' && product.setLength ? product.setLength + '마 1세트' : '1' + product.unit;
  const unit = typeof product.price_unit === 'string' && product.price_unit && product.price_unit !== defaultUnit
    ? product.price_unit
    : (product.unit === '세트' && product.setLength ? product.setLength + '마 한 세트' : '1' + product.unit);
  const summary = '<h1>' + escapeMarkup(name) + '</h1><p>' + escapeMarkup(description) + '</p>' +
    (detail && detail !== description ? '<p>' + escapeMarkup(detail) + '</p>' : '') +
    '<p><strong>' + escapeMarkup(new Intl.NumberFormat('ko-KR').format(product.price)) +
    '원</strong> / ' + escapeMarkup(unit) + (product.soldOut ? ' · 품절' : '') + '</p>' +
    (image ? '<img src="' + escapeMarkup(image) + '" alt="' + escapeMarkup(name) + '">' : '');
  return { title: name + ' | 조앙원단', name, description, image, canonical, structured, summary };
}

/* 개별 상품 페이지의 정적 JSON-LD(@graph)에서 홈페이지용 ItemList(홈 대표 상품 소개)만 빼고
   Store·WebSite는 그대로 남긴다. 파싱에 실패하거나 빼 낼 ItemList가 없으면 null을 돌려 원문을 유지한다. */
function stripHomeItemList(json) {
  let data;
  try { data = JSON.parse(json); } catch { return null; }
  if (!data || typeof data !== 'object' || !Array.isArray(data['@graph'])) return null;
  const isItemList = (node) => {
    const type = node && node['@type'];
    return type === 'ItemList' || (Array.isArray(type) && type.includes('ItemList'));
  };
  const graph = data['@graph'].filter((node) => !isItemList(node));
  if (graph.length === data['@graph'].length) return null;
  return JSON.stringify({ ...data, '@graph': graph }).replace(/</g, '\\u003c');
}

function rewriteShopDocument(asset, tags, seo, method) {
  const headers = new Headers(asset.headers);
  for (const key of ['content-length', 'content-encoding', 'etag', 'last-modified']) headers.delete(key);
  headers.set('Cache-Control', 'no-store');
  if (method === 'HEAD') return new Response(null, { status: asset.status, headers });
  const rewrite = new HTMLRewriter();
  rewrite.on('head', { element: (el) => {
    const jsonLd = seo ? '<script type="application/ld+json">' +
      JSON.stringify(seo.structured).replace(/</g, '\\u003c') + '</script>' : '';
    el.append(tags + jsonLd, { html: true });
  }});
  if (seo) {
    rewrite.on('title', { element: (el) => el.setInnerContent(seo.title) });
    rewrite.on('link[rel="canonical"]', { element: (el) => el.setAttribute('href', seo.canonical) });
    const fields = {
      'meta[name="description"]': seo.description,
      'meta[property="og:type"]': 'product',
      'meta[property="og:title"]': seo.title,
      'meta[property="og:description"]': seo.description,
      'meta[property="og:url"]': seo.canonical,
      'meta[property="og:image"]': seo.image,
      'meta[property="og:image:alt"]': seo.image ? seo.name : '',
      'meta[name="twitter:title"]': seo.title,
      'meta[name="twitter:description"]': seo.description,
      'meta[name="twitter:image"]': seo.image
    };
    for (const [selector, value] of Object.entries(fields)) {
      rewrite.on(selector, { element: (el) => {
        if (value) el.setAttribute('content', escapeMarkup(value));
        else el.remove();
      }});
    }
    rewrite.on('#productPageIntro', { element: (el) => {
      el.removeAttribute('hidden');
      el.setInnerContent(seo.summary, { html: true });
    }});
    /* 개별 상품 페이지에서는 index.html의 정적 JSON-LD에서 홈페이지용 ItemList를 뺀다.
       script 본문은 여러 텍스트 청크로 나뉘어 올 수 있어 마지막 청크까지 모은 뒤 한 번에 바꾼다.
       (script 안에서는 html:false가 엔티티를 이스케이프하므로, < 를 \\u003c로 바꾼 JSON을 html:true로 넣는다.) */
    let jsonLdText = '';
    rewrite.on('script[type="application/ld+json"]', {
      text: (chunk) => {
        jsonLdText += chunk.text;
        if (!chunk.lastInTextNode) {
          chunk.remove();
          return;
        }
        const original = jsonLdText;
        jsonLdText = '';
        const filtered = stripHomeItemList(original);
        chunk.replace(filtered === null ? original : filtered, { html: true });
      }
    });
  }
  return rewrite.transform(new Response(asset.body, { status: asset.status, headers }));
}

function missingProductPage(request) {
  return new Response(request.method === 'HEAD' ? null :
    '<!doctype html><html lang="ko"><meta charset="utf-8"><meta name="robots" content="noindex">' +
    '<title>상품을 찾을 수 없습니다 | 조앙원단</title><h1>상품을 찾을 수 없습니다.</h1>' +
    '<p><a href="/">조앙원단 상품 목록으로 돌아가기</a></p></html>', {
    status: 404, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }
  });
}

async function shopDocument(request, env, url) {
  const tags = verificationTags(env);
  const product = url.searchParams.get('product');
  if (!env.ASSETS) return new Response('Store unavailable', { status: 503 });
  if (product === null && !tags) return env.ASSETS.fetch(request);

  try {
    let seo = null;
    if (product !== null) {
      const isId = PRODUCT_ID.test(product);
      if (!isId && !PRODUCT_CODE.test(product)) return missingProductPage(request);
      const id = isId ? product : 'p_legacy_' + Array.from(product.toLowerCase(), (char) =>
        char.charCodeAt(0).toString(16).padStart(2, '0')).join('');
      const row = await env.ORDERS_DB.prepare(
        'SELECT p.body, s.sale_price FROM products p LEFT JOIN storefront_sale_prices s ON s.product_key = p.product_key ' +
        "AND date('now', '+9 hours') BETWEEN s.starts_on AND s.ends_on WHERE p.product_key = ? AND p.body IS NOT NULL"
      ).bind(id).first();
      if (!isId) {
        if (row) return Response.redirect(publicProductUrl(url.origin, id), 301);
        const match = await env.ORDERS_DB.prepare(
          'SELECT product_key FROM products WHERE body IS NOT NULL AND lower(code) = ? ' +
          "ORDER BY json_extract(body, '$.posted_date') DESC, updated_at DESC, product_key LIMIT 1"
        ).bind(product.toLowerCase()).first();
        if (!match) return missingProductPage(request);
        // A code can be reused, so resolve it again on the next visit.
        return new Response(null, {
          status: 301,
          headers: { Location: publicProductUrl(url.origin, match.product_key), 'Cache-Control': 'no-store' }
        });
      }
      if (!row) return missingProductPage(request);
      const entry = JSON.parse(row.body);
      seo = productSeo({ ...entry, price: row.sale_price ?? entry.price }, id, PUBLIC_SHOP_ORIGIN);
    }

    const asset = await env.ASSETS.fetch(new Request(new URL('/', url), { method: request.method }));
    if (!asset.ok) return asset;
    return rewriteShopDocument(asset, tags, seo, request.method);
  } catch {
    return new Response('Catalog temporarily unavailable', {
      status: 503, headers: { 'Retry-After': '60', 'Cache-Control': 'no-store' }
    });
  }
}

async function pushSettings(request, env, shipment = false) {
  const method = request.method;
  if (method !== 'GET' && method !== 'POST') return json({ ok: false }, 405);
  if (!sameOrigin(request)) return json({ ok: false }, 403);
  const user = await currentUser(request, env);
  if (!user) return json({ ok: false }, 401);
  const db = env.ORDERS_DB;
  try {
    if (!shipment) {
      const allowed = await db.prepare('SELECT 1 AS allowed FROM staff_roles WHERE user_id = ?').bind(user.id).first();
      if (!allowed) return json({ ok: false }, 403);
    }
    const table = shipment ? 'shipment_push_subscriptions' : 'push_subscriptions';
    const config = pushConfig(env);
    if (method === 'GET') return json({ ok: true, publicKey: config?.publicKey ?? null });
    const data = await readInquiryInput(request);
    const endpoint = data?.subscription?.endpoint ?? data?.endpoint;
    if (!pushEndpoint(endpoint) || !['subscribe', 'unsubscribe', 'status', ...(shipment ? [] : ['test'])].includes(data?.action)) {
      return json({ ok: false, error: 'invalid_subscription' }, 400);
    }
    if (data.action === 'status') {
      const saved = await db.prepare('SELECT 1 AS active FROM ' + table + ' WHERE user_id = ? AND endpoint = ?')
        .bind(user.id, endpoint).first();
      return json({ ok: true, active: !!saved });
    }
    if (data.action === 'unsubscribe') {
      await db.prepare('DELETE FROM ' + table + ' WHERE user_id = ? AND endpoint = ?').bind(user.id, endpoint).run();
      return json({ ok: true });
    }
    if (!config) return json({ ok: false, error: 'push_not_configured' }, 503);
    if (data.action === 'subscribe') {
      if (!await validatePushSubscription(data.subscription)) return json({ ok: false, error: 'invalid_subscription' }, 400);
      const { p256dh, auth } = data.subscription.keys;
      const result = await db.prepare(
        'INSERT INTO ' + table + ' (endpoint, subscription_id, user_id, p256dh, auth) VALUES (?, ?, ?, ?, ?) ' +
        'ON CONFLICT(endpoint) DO UPDATE SET p256dh = excluded.p256dh, auth = excluded.auth ' +
        'WHERE ' + table + '.user_id = excluded.user_id'
      ).bind(endpoint, crypto.randomUUID(), user.id, p256dh, auth).run();
      return result.meta.changes ? json({ ok: true }) : json({ ok: false, error: 'device_in_use' }, 409);
    }

    const now = Math.floor(Date.now() / 1000);
    const saved = await db.prepare(
      'UPDATE push_subscriptions SET last_test_at = ? WHERE user_id = ? AND endpoint = ? AND last_test_at <= ? ' +
      'RETURNING endpoint, p256dh, auth, subscription_id'
    ).bind(now, user.id, endpoint, now - 30).first();
    if (!saved) {
      const subscribed = await db.prepare('SELECT 1 FROM push_subscriptions WHERE user_id = ? AND endpoint = ?')
        .bind(user.id, endpoint).first();
      return subscribed ? json({ ok: false, error: 'wait_to_test' }, 429) : json({ ok: false, error: 'subscribe_first' }, 409);
    }
    const status = await sendWebPush(config, saved, 'test', crypto.randomUUID(), 300);
    if (status === 404 || status === 410) {
      await db.prepare('DELETE FROM push_subscriptions WHERE subscription_id = ?').bind(saved.subscription_id).run();
      return json({ ok: false, error: 'subscription_expired' }, 410);
    }
    return status >= 200 && status < 300 ? json({ ok: true }) : json({ ok: false, error: 'push_rejected' }, 502);
  } catch {
    return json({ ok: false, error: 'push_unavailable' }, 503);
  }
}

function scheduleWebPush(ctx, env, response, shipment = false) {
  if (response.ok && ctx) ctx.waitUntil(drainWebPush(env, shipment).catch(() => {
    console.warn('Web Push delivery retry is pending');
  }));
  return response;
}

export default {
  async scheduled(controller, env) {
    if (controller.cron === '*/5 * * * *') {
      await Promise.all([drainWebPush(env), drainWebPush(env, true)]);
      return;
    }
    const staleDay = shopDate(controller.scheduledTime - 29 * SHOP_DAY);
    await env.ORDERS_DB.prepare('DELETE FROM shop_daily_visitors WHERE day < ?')
      .bind(staleDay).run();
    /* 새 통계 테이블은 아직 만들어지지 않았을 수 있어 실패해도 정리 작업을 멈추지 않습니다. */
    await Promise.all(['shop_daily_referrers', 'shop_daily_product_views', 'shop_daily_dwell'].map((table) =>
      env.ORDERS_DB.prepare('DELETE FROM ' + table + ' WHERE day < ?').bind(staleDay).run().catch(() => {})));
    await env.ORDERS_DB.prepare('DELETE FROM push_deliveries WHERE done_at < ?')
      .bind(new Date(controller.scheduledTime - 7 * SHOP_DAY).toISOString()).run();
    await env.ORDERS_DB.prepare('DELETE FROM shipment_push_deliveries WHERE done_at < ?')
      .bind(new Date(controller.scheduledTime - 7 * SHOP_DAY).toISOString()).run();
  },

  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';

    if (request.method === 'GET' || request.method === 'HEAD') {
      if (path === '/sitemap.xml') return productSitemap(request, env);
      if (path === '/' || (path === '/index.html' && url.searchParams.has('product'))) {
        return shopDocument(request, env, url);
      }
    }


    if (path === '/api/shop-visit') return recordShopVisit(request, env);
    if (path === '/api/shop-track') return recordShopTrack(request, env);
    if (path === '/api/admin-shop-stats') return adminShopStats(request, env);
    if (path === '/api/staff-shop-stats') return staffShopStats(request, env);
    const photo = PRODUCT_IMAGE_PATH.exec(path);
    if (photo) return productPhoto(request, env, photo[1]);
    if (path === '/api/admin-storefront-promotions') return adminStorefrontPromotions(request, env);
    if (path === '/api/catalog-products') return catalogProducts(request, env);
    if (path === '/api/catalog-menu') return catalogMenu(request, env);
    if (path === '/api/home-photo') return shopHomePhoto(request, env);
    if (path === '/api/home-news' || path === '/api/home-news-photo') return homeNews(request, env, false, path.endsWith('-photo'));
    if (path === '/api/admin-home-news' || path === '/api/admin-home-news-photo') return homeNews(request, env, true, path.endsWith('-photo'));
    if (path === '/api/owner-works') return ownerWorks(request, env);
    const ownerPhoto = OWNER_WORK_IMAGE_PATH.exec(path);
    if (ownerPhoto) return ownerWorkPhoto(request, env, ownerPhoto[1]);
    if (path === '/api/admin/owner-works' || path.startsWith('/api/admin/owner-works/')) {
      return adminOwnerWorks(request, env, url, path);
    }

    /* ---------- 회원 인증 ---------- */
    if (path === '/api/auth/me') {
      if (request.method !== 'GET') return json({ ok: false, error: 'method_not_allowed' }, 405);
      return meUser(request, env);
    }
    if (path === '/api/auth/register') {
      if (request.method !== 'POST') return json({ ok: false, error: 'method_not_allowed' }, 405);
      return registerUser(request, env);
    }
    if (path === '/api/auth/login') {
      if (request.method !== 'POST') return json({ ok: false, error: 'method_not_allowed' }, 405);
      return loginUser(request, env);
    }
    if (path === '/api/auth/logout') {
      if (request.method !== 'POST') return json({ ok: false, error: 'method_not_allowed' }, 405);
      if (!sameOrigin(request)) return json({ ok: false, error: 'forbidden' }, 403);
      return logoutUser();
    }
    if (path === '/api/admin-members') return manageMembers(request, env, url);
    if (path === '/api/admin-reset-user-password') return adminResetUserPassword(request, env);

    /* ---------- 주문 접수 → 입금 계좌 안내 (회원 로그인 필수) ---------- */
    if (path === '/api/order' || path === '/api/orders') {
      if (request.method !== 'POST') return json({ ok: false, error: 'method_not_allowed' }, 405);
      if (!sameOrigin(request)) return json({ ok: false, error: 'forbidden' }, 403);
      const member = await currentUser(request, env);
      if (!member) return json({ ok: false, error: 'login_required' }, 401);
      return scheduleWebPush(ctx, env, await saveOrder(request, env, member));
    }
    if (['/api/inquiries', '/api/member-inquiries', '/api/admin-inquiries'].includes(path)) {
      const response = await inquiriesApi(request, env, url, path);
      return path === '/api/inquiries' && response.status === 201 ? scheduleWebPush(ctx, env, response) : response;
    }
    if (path === '/api/staff-push') return pushSettings(request, env);
    if (path === '/api/member-shipment-push') return pushSettings(request, env, true);
    if (path === '/api/staff-dashboard') return staffDashboard(request, env);
    if (path === '/api/staff-activity') return staffActivity(request, env, url);
    if (path === '/api/home-notice') return publicHomeNotice(request, env);
    if (path === '/api/home-notice-photo') return homeNoticePhoto(request, env.ORDERS_DB, false);
    if (path === '/api/staff-home-notice') return staffHomeNotice(request, env, false);
    if (path === '/api/staff-home-notice-photo') return staffHomeNotice(request, env, true);
    if (path === '/api/admin-staff' || path === '/api/admin-order-seen') {
      return operationsSettings(request, env, path);
    }
    if (path === '/api/product-reviews' || path === '/api/staff-product-reviews') {
      return productReviews(request, env, url, path === '/api/staff-product-reviews');
    }
    if (path === '/api/member-favorites') return memberFavorites(request, env);
    if (path === '/api/member-recent-purchases') return memberRecentPurchases(request, env);
    if (path === '/api/member-orders') return memberOrders(request, env, url);
    if (path === '/api/admin-shipment') return scheduleWebPush(ctx, env, await saveShipment(request, env), true);
    if (path === '/api/admin-orders') return manageOrders(request, env);
    if (path === '/api/admin-session') {
      if (request.method !== 'GET') return json({ ok: false, error: 'method_not_allowed' }, 405);
      const ok = sameOrigin(request) && await isAdmin(request, env);
      return json({ ok }, ok ? 200 : 401);
    }

    /* ---------- 운영방 비밀번호 확인 ---------- */
    if (path === '/api/admin-verify') {
      if (request.method !== 'POST') return json({ ok: false, error: 'method_not_allowed' }, 405);
      if (!sameOrigin(request)) return json({ ok: false, error: 'forbidden' }, 403);
      let body = null;
      try { body = await request.json(); } catch (e) { body = null; }
      const pw = body && typeof body.password === 'string' ? body.password : '';
      if (!pw) return json({ ok: false, error: 'password_required' }, 400);
      const ok = await secretMatches(pw, env.ADMIN_PASSWORD);
      if (!ok) return json({ ok: false, error: 'invalid_password' }, 401);
      /* 비밀번호가 맞은 운영자에게는 주문서 복사에 쓸 계좌 안내도 함께 줍니다. */
      const info = readAccounts(env);
      const payload = { ok: true };
      if (info) { payload.holder = info.holder; payload.accounts = info.accounts; }
      if (!env.ADMIN_SESSION_SECRET) return json({ ok: false, error: 'session_unavailable' }, 503);
      const expiry = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
      const session = expiry + '.' + crypto.randomUUID();
      const signature = await sessionSignature(session, env.ADMIN_SESSION_SECRET);
      const response = json(payload);
      response.headers.set('Set-Cookie', SESSION_COOKIE + '=' + session + '.' + signature +
        '; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=' + SESSION_SECONDS);
      return response;
    }

    if (path.startsWith('/api/')) return json({ ok: false, error: 'not_found' }, 404);

    /* ---------- 나머지는 정적 파일 ---------- */
    if (env.ASSETS) return env.ASSETS.fetch(request);
    return new Response('Not Found', { status: 404 });
  }
};
