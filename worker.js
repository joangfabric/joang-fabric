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
const SESSION_SECONDS = 8 * 60 * 60;
const SESSION_COOKIE = '__Host-joang-admin';
const ORDER_ID = /^J[0-9]{8}-[a-f0-9]{16}$/;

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

function validOrder(order) {
  const money = (value) => Number.isSafeInteger(value) && value >= 0;
  const fields = { name: 100, phone: 40, depositor: 100, postcode: 10, address: 300, addressDetail: 200, request: 1000, feeLabel: 100 };
  return !!order && ORDER_ID.test(order.id) &&
    Object.entries(fields).every(([key, max]) => typeof order[key] === 'string' && order[key].length <= max) &&
    !!order.name.trim() && !!order.address.trim() && order.phone.replace(/[^0-9]/g, '').length >= 9 &&
    Array.isArray(order.items) && order.items.length > 0 && order.items.length <= 100 &&
    order.items.every((item) => item && ['code', 'name', 'unit'].every((key) =>
      typeof item[key] === 'string' && item[key].length <= 300) &&
      Number.isFinite(item.qty) && item.qty > 0 && money(item.price) && money(item.line) &&
      item.line === Math.round(item.qty * item.price)) &&
    ['subtotal', 'fee', 'total', 'depositAmount'].every((key) => money(order[key])) &&
    order.subtotal === order.items.reduce((sum, item) => sum + item.line, 0) &&
    order.total === order.subtotal + order.fee;
}

async function saveOrder(request, env) {
  const body = await request.json().catch(() => null);
  const order = body?.order;
  if (!validOrder(order)) return json({ ok: false, error: 'bad_request' }, 400);
  const info = readAccounts(env);
  if (!env.ORDERS_DB || !info) return json({ ok: false, error: 'orders_unavailable' }, 503);
  const { id, items, name, phone, depositor, postcode, address, addressDetail, request: note,
    subtotal, fee, feeLabel, total, depositAmount, island } = order;
  const orderItems = items.map(({ code, name, unit, qty, price, line }) =>
    ({ code, name, unit, qty, price, line }));
  const record = { items: orderItems, name, phone, depositor, postcode, address, addressDetail, request: note,
    subtotal, fee, feeLabel, total, depositAmount, island: island === true };
  const serialized = JSON.stringify(record);
  const createdAt = new Date().toISOString();
  try {
    await env.ORDERS_DB.prepare(
      'INSERT INTO orders (id, created_at, body) VALUES (?, ?, ?) ON CONFLICT(id) DO NOTHING'
    ).bind(id, createdAt, serialized).run();
    const saved = await env.ORDERS_DB.prepare('SELECT body, created_at FROM orders WHERE id = ?').bind(id).first();
    if (!saved || saved.body !== serialized) return json({ ok: false, error: 'order_conflict' }, 409);
    return json({ ok: true, id, createdAt: saved.created_at, ...info });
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
        'SELECT id, created_at, body, status FROM orders ORDER BY created_at DESC'
      ).all();
      return json({ ok: true, orders: results.map((row) => ({
        ...JSON.parse(row.body), id: row.id, createdAt: row.created_at, status: row.status
      })) });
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

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';

    if (path === '/api/catalog-menu') return catalogMenu(request, env);

    /* ---------- 주문 접수 → 입금 계좌 안내 ---------- */
    if (path === '/api/order') {
      if (request.method !== 'POST') return json({ ok: false, error: 'method_not_allowed' }, 405);
      if (!sameOrigin(request)) return json({ ok: false, error: 'forbidden' }, 403);
      return saveOrder(request, env);
    }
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
