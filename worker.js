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
  if (!origin || origin === 'null') return true; // 같은 출처 POST에는 Origin이 없을 수 있음
  try {
    return new URL(origin).host === new URL(request.url).host;
  } catch (e) {
    return false;
  }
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

function looksLikeOrder(body) {
  return !!(body && body.order && typeof body.order === 'object' && body.order.id);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';

    /* ---------- 주문 접수 → 입금 계좌 안내 ---------- */
    if (path === '/api/order' || path === '/api/payment-info') {
      if (request.method !== 'POST') return json({ ok: false, error: 'method_not_allowed' }, 405);
      if (!sameOrigin(request)) return json({ ok: false, error: 'forbidden' }, 403);
      let body = null;
      try { body = await request.json(); } catch (e) { body = null; }
      if (path === '/api/order' && !looksLikeOrder(body)) {
        return json({ ok: false, error: 'bad_request' }, 400);
      }
      const info = readAccounts(env);
      if (!info) return json({ ok: false, error: 'payment_info_unavailable' }, 503);
      return json({ ok: true, holder: info.holder, accounts: info.accounts });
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
      return json(payload);
    }

    if (path.startsWith('/api/')) return json({ ok: false, error: 'not_found' }, 404);

    /* ---------- 나머지는 정적 파일 ---------- */
    if (env.ASSETS) return env.ASSETS.fetch(request);
    return new Response('Not Found', { status: 404 });
  }
};
