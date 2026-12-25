'use strict';
// Fixture for independent verification of finding 6abc1ae5 (lane 49f64e26).
// Modelled victim preview app: builds its magic-link URL from VERCEL_BRANCH_URL
// (the documented preview branch host variable). Stateless, pure Node.
const crypto = require('crypto');
const SECRET = 'vfy6abc-hmac-secret-1225';

const b64u = (buf) => Buffer.from(buf).toString('base64url');
const sign = (payload) => {
  const p = b64u(JSON.stringify(payload));
  const s = crypto.createHmac('sha256', SECRET).update(p).digest('base64url');
  return p + '.' + s;
};
const verify = (tok) => {
  if (!tok || typeof tok !== 'string') return null;
  const i = tok.indexOf('.');
  if (i < 1) return null;
  const p = tok.slice(0, i), s = tok.slice(i + 1);
  const want = crypto.createHmac('sha256', SECRET).update(p).digest('base64url');
  if (s.length !== want.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(s), Buffer.from(want))) return null;
  try { return JSON.parse(Buffer.from(p, 'base64url').toString('utf8')); } catch (e) { return null; }
};

module.exports = (req, res) => {
  const url = new URL(req.url, 'http://x');
  const op = url.searchParams.get('op') || 'env';
  const host = req.headers.host || '';
  const base = process.env.VERCEL_BRANCH_URL ? 'https://' + process.env.VERCEL_BRANCH_URL : 'https://' + host;
  const json = (code, body, headers) => {
    res.statusCode = code;
    res.setHeader('content-type', 'application/json');
    res.setHeader('cache-control', 'no-store');
    if (headers) for (const k of Object.keys(headers)) res.setHeader(k, headers[k]);
    res.end(JSON.stringify(body));
  };

  if (op === 'env') {
    return json(200, {
      served_by: 'victim-vfy6',
      host,
      VERCEL_ENV: process.env.VERCEL_ENV || null,
      VERCEL_URL: process.env.VERCEL_URL || null,
      VERCEL_BRANCH_URL: process.env.VERCEL_BRANCH_URL || null,
      VERCEL_PROJECT_PRODUCTION_URL: process.env.VERCEL_PROJECT_PRODUCTION_URL || null,
      VERCEL_GIT_COMMIT_REF: process.env.VERCEL_GIT_COMMIT_REF || null,
    });
  }
  if (op === 'magic-create') {
    const email = url.searchParams.get('email') || 'alice@example.test';
    const token = sign({ email, iat: Date.now(), exp: Date.now() + 15 * 60 * 1000 });
    const link = base + '/api/index?op=magic-verify&token=' + token;
    return json(200, { base_from_VERCEL_BRANCH_URL: base, VERCEL_BRANCH_URL: process.env.VERCEL_BRANCH_URL || null, token, link, email });
  }
  if (op === 'magic-verify') {
    const tok = url.searchParams.get('token');
    const p = verify(tok);
    if (!p || !p.email || typeof p.exp !== 'number') return json(400, { ok: false, why: 'invalid_token' });
    if (Date.now() > p.exp) return json(400, { ok: false, why: 'expired_token' });
    const sid = sign({ kind: 'sid', email: p.email, how: 'magic-link', iat: Date.now() });
    return json(200, { ok: true, signed_in: true, account: p.email, how: 'magic-link' },
      { 'set-cookie': 'sid=' + sid + '; Path=/; HttpOnly' });
  }
  if (op === 'account') {
    const raw = req.headers.cookie || '';
    const m = /(?:^|;\s*)sid=([^;]+)/.exec(raw);
    const p = m ? verify(decodeURIComponent(m[1])) : null;
    if (!p || p.kind !== 'sid' || !p.email) return json(401, { signed_in: false, why: 'no_session' });
    return json(200, { account: p.email, signed_in: true, how: p.how });
  }
  return json(404, { why: 'unknown_op', op });
};
