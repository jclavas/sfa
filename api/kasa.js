// Shared ledger API for the expense-splitting page (Vercel serverless function).
// Every event has its own unguessable id and its own password, chosen by whoever creates it.
// Reading or writing an event needs the session token that the password unlocks.
//
//   GET  /api/kasa                               -> { legacy? }              (home page)
//   POST /api/kasa        {op:"create",name,pass} -> { id, token }           (open to anyone, rate-limited)
//   POST /api/kasa?e=ID   {op:"open",pass}       -> { token }                (rate-limited per event and address)
//   POST /api/kasa?e=ID   {op:"setpass",pass}    -> { token }                (for an event that has none yet, or to change it)
//   Everything below needs the token in x-kasa-token, unless the event has no password.
//   GET  /api/kasa?e=ID                          -> { people, expenses, payments, meta }
//   POST /api/kasa?e=ID   {op:"add",col,data}    -> { id, state }
//   POST /api/kasa?e=ID   {op:"update",col:"people",id,data}        (merge)
//   POST /api/kasa?e=ID   {op:"set",col:"expenses",id,data}         (replace an existing expense)
//   POST /api/kasa?e=ID   {op:"set",col:"meta",id:"settings",data}  ({closed:true} locks expenses and people)
//   POST /api/kasa?e=ID   {op:"delete",col,id}
//
// Storage: Upstash Redis over REST, one hash per event and collection. The env vars are
// the ones Vercel injects when an Upstash Redis store is connected to the project.
// KASA_CODE is only the code that protected the single ledger before events existed: a visitor
// who still holds it is handed that old ledger as an event. Nothing else needs a code.

const crypto = require('crypto');

const COLS = ['people', 'expenses', 'payments', 'meta'];
const MAX_DOCS = 300;      // per collection, per event
const MAX_EVENTS = 2000;   // per deployment
const CREATES_PER_HOUR = 20;   // per visitor address, so one script cannot fill the store
const OPENS_PER_10_MIN = 10;   // password attempts per event and visitor address
const key = (ev, col) => 'kasa:e:' + ev + ':' + col;
const passKey = ev => 'kasa:e:' + ev + ':pass';

/* Passwords are kept only as a salted scrypt hash. The session token is derived from that hash,
   so checking it on every request is cheap and changing the password signs everyone out. */
const cleanPass = v => { const s = typeof v === 'string' ? v.trim() : ''; return s.length >= 4 && s.length <= 60 ? s : null; };
const hashPass = (pass, salt) => crypto.scryptSync(pass, salt, 32).toString('base64url');
const tokenOf = rec => crypto.createHmac('sha256', rec.hash).update('kasa-session').digest('base64url');
const newPassRecord = pass => { const salt = crypto.randomBytes(16).toString('base64url'); return {salt, hash: hashPass(pass, salt)}; };
function same(a, b){
  const h = s => crypto.createHash('sha256').update(String(s)).digest();
  return crypto.timingSafeEqual(h(a), h(b));
}
function visitor(req){
  const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || 'unknown';
  return crypto.createHash('sha256').update(ip).digest('base64url').slice(0, 16);
}
const newId = bytes => crypto.randomBytes(bytes).toString('base64url');

function store(){
  const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
  return url && token ? {url: url.replace(/\/+$/, ''), token} : null;
}

async function redis(cmds){
  const s = store();
  const r = await fetch(s.url + '/pipeline', {
    method: 'POST',
    headers: {authorization: 'Bearer ' + s.token, 'content-type': 'application/json'},
    body: JSON.stringify(cmds)
  });
  if (!r.ok) throw new Error('store responded ' + r.status);
  const out = await r.json();
  return out.map(o => { if (o.error) throw new Error(o.error); return o.result; });
}

const parse = raw => { try { return typeof raw === 'string' ? JSON.parse(raw) : raw || null; } catch (_){ return null; } };
function toMap(res){
  const m = {};
  const put = (id, raw) => { const d = parse(raw); if (d) m[id] = d; };
  if (Array.isArray(res)) for (let i = 0; i + 1 < res.length; i += 2) put(res[i], res[i + 1]);
  else if (res && typeof res === 'object') Object.keys(res).forEach(id => put(id, res[id]));
  return m;
}
async function readAll(ev){
  const res = await redis(COLS.map(c => ['HGETALL', key(ev, c)]));
  const state = {};
  COLS.forEach((c, i) => { state[c] = toMap(res[i]); });
  return state;
}

/* ---- validation: nothing from the browser is stored as sent ---- */
const text = (v, max) => (typeof v === 'string' ? v.trim().replace(/\s+/g, ' ').slice(0, max) : '');
const isId = v => typeof v === 'string' && /^[A-Za-z0-9_-]{1,40}$/.test(v);
const isEventId = v => typeof v === 'string' && /^[A-Za-z0-9_-]{8,40}$/.test(v);
const isCents = v => Number.isInteger(v) && v > 0 && v <= 100000000;
const iban = v => (typeof v === 'string' ? v.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 34) : '');

function clean(col, d){
  if (!d || typeof d !== 'object') return null;
  if (col === 'people'){
    const name = text(d.name, 30);
    if (!name) return null;
    const out = {name};
    if (d.iban != null) out.iban = iban(d.iban);
    return out;
  }
  if (col === 'expenses'){
    const what = text(d.what, 60);
    if (!what || !isCents(d.cents) || !isId(d.by)) return null;
    const out = {what, cents: d.cents, by: d.by};
    if (d.for != null){
      if (!Array.isArray(d.for) || !d.for.length || d.for.length > 100 || !d.for.every(isId)) return null;
      out.for = Array.from(new Set(d.for));
    }
    return out;
  }
  if (col === 'payments'){
    if (!isId(d.from) || !isId(d.to) || d.from === d.to || !isCents(d.cents)) return null;
    return {from: d.from, to: d.to, cents: d.cents};
  }
  return null;
}

function codeOk(req){
  const need = process.env.KASA_CODE;
  if (!need) return true;
  let got = '';
  try { got = decodeURIComponent(String(req.headers['x-kasa-code'] || '')); } catch (_){ return false; }
  const h = s => crypto.createHash('sha256').update(s).digest();
  return crypto.timingSafeEqual(h(got.trim()), h(need.trim()));
}

/* Data entered before events existed lived under kasa:<collection>. Move it, once, into an
   event of its own and hand its id to visitors who hold the code they already used for it. */
async function claimLegacy(){
  const [saved] = await redis([['GET', 'kasa:legacy']]);
  if (saved){
    const [raw] = await redis([['HGET', key(saved, 'meta'), 'settings']]);
    const cur = parse(raw);
    return cur ? {id: saved, name: cur.name || ''} : null;
  }
  const ex = await redis(COLS.map(c => ['EXISTS', 'kasa:' + c]));
  if (!ex[0] && !ex[1]) return null;   // no people and no expenses: nothing worth keeping
  const id = newId(12), name = 'Naujųjų vakarėlis';
  await redis(COLS.filter((c, i) => ex[i]).map(c => ['RENAME', 'kasa:' + c, key(id, c)]));
  const [raw] = await redis([['HGET', key(id, 'meta'), 'settings']]);
  const cur = parse(raw) || {};
  await redis([
    ['HSET', key(id, 'meta'), 'settings', JSON.stringify({name, closed: cur.closed === true, at: Date.now()})],
    ['SET', 'kasa:legacy', id],
    ['SADD', 'kasa:events', id]
  ]);
  return {id, name};
}

module.exports = async function handler(req, res){
  res.setHeader('cache-control', 'no-store');
  const send = (code, body) => res.status(code).json(body);
  if (!store()) return send(503, {error: 'no_store'});

  try {
    let ev = null;
    try { ev = new URL(req.url, 'http://x').searchParams.get('e'); } catch (_){ ev = null; }
    let b = req.body;
    if (typeof b === 'string'){ try { b = JSON.parse(b); } catch (_){ b = null; } }

    /* ---- no event: home page info, or creating an event ---- */
    if (!ev){
      if (req.method === 'GET'){
        const out = {};
        if (process.env.KASA_CODE && codeOk(req)){ const legacy = await claimLegacy(); if (legacy) out.legacy = legacy; }
        return send(200, out);
      }
      if (req.method !== 'POST' || !b || b.op !== 'create') return send(400, {error: 'bad_request'});
      const name = text(b.name, 60), pass = cleanPass(b.pass);
      if (!name || !pass) return send(400, {error: 'bad_data'});
      const bucket = 'kasa:rl:' + visitor(req) + ':' + Math.floor(Date.now() / 3600000);
      const [made] = await redis([['INCR', bucket], ['EXPIRE', bucket, 3700]]);
      if (made > CREATES_PER_HOUR) return send(429, {error: 'slow_down'});
      const [count] = await redis([['SCARD', 'kasa:events']]);
      if (count >= MAX_EVENTS) return send(409, {error: 'full'});
      const id = newId(12), rec = newPassRecord(pass);
      await redis([
        ['HSET', key(id, 'meta'), 'settings', JSON.stringify({name, closed: false, at: Date.now()})],
        ['SET', passKey(id), JSON.stringify(rec)],
        ['SADD', 'kasa:events', id]
      ]);
      return send(200, {id, token: tokenOf(rec)});
    }

    /* ---- inside one event ---- */
    if (!isEventId(ev)) return send(404, {error: 'no_event'});
    const [rawSettings, rawPass] = await redis([['HGET', key(ev, 'meta'), 'settings'], ['GET', passKey(ev)]]);
    const settings = parse(rawSettings);
    if (!settings) return send(404, {error: 'no_event'});
    const rec = parse(rawPass);   // null: an event from before passwords, open to whoever has the link
    const hasPass = !!(rec && rec.salt && rec.hash);
    const read = async () => { const st = await readAll(ev); if (st.meta.settings) st.meta.settings.hasPass = hasPass; return st; };

    if (req.method === 'POST' && b && b.op === 'open'){
      if (!hasPass) return send(200, {token: ''});
      const bucket = 'kasa:rl:open:' + ev + ':' + visitor(req) + ':' + Math.floor(Date.now() / 600000);
      const [tries] = await redis([['INCR', bucket], ['EXPIRE', bucket, 700]]);
      if (tries > OPENS_PER_10_MIN) return send(429, {error: 'slow_down'});
      const pass = typeof b.pass === 'string' ? b.pass.trim().slice(0, 60) : '';
      if (!pass || !same(hashPass(pass, rec.salt), rec.hash)) return send(401, {error: 'pass'});
      return send(200, {token: tokenOf(rec)});
    }
    if (hasPass && !same(req.headers['x-kasa-token'] || '', tokenOf(rec))) return send(401, {error: 'pass'});

    if (req.method === 'GET') return send(200, await read());
    if (req.method !== 'POST') return send(405, {error: 'method'});
    if (b && b.op === 'setpass'){
      const pass = cleanPass(b.pass);
      if (!pass) return send(400, {error: 'bad_data'});
      const next = newPassRecord(pass);
      await redis([['SET', passKey(ev), JSON.stringify(next)]]);
      return send(200, {token: tokenOf(next)});
    }
    if (!b || !COLS.includes(b.col)) return send(400, {error: 'bad_request'});
    const col = b.col;
    let id = null;

    /* A closed event still takes payments, account numbers and re-opening, nothing else. */
    if (settings.closed === true && (col === 'expenses' || (col === 'people' && b.op !== 'update'))){
      return send(423, {error: 'closed'});
    }

    if (b.op === 'add'){
      if (col === 'meta') return send(400, {error: 'bad_request'});
      const doc = clean(col, b.data);
      if (!doc) return send(400, {error: 'bad_data'});
      const [count] = await redis([['HLEN', key(ev, col)]]);
      if (count >= MAX_DOCS) return send(409, {error: 'full'});
      doc.at = Date.now();
      id = newId(9);
      await redis([['HSET', key(ev, col), id, JSON.stringify(doc)]]);
    } else if (b.op === 'update'){
      if (col !== 'people' || !isId(b.id) || !b.data || typeof b.data !== 'object') return send(400, {error: 'bad_request'});
      const [raw] = await redis([['HGET', key(ev, col), b.id]]);
      const cur = parse(raw);
      if (!cur) return send(400, {error: 'missing'});
      const doc = clean(col, Object.assign({}, cur, b.data));
      if (!doc) return send(400, {error: 'bad_data'});
      doc.at = cur.at;
      id = b.id;
      await redis([['HSET', key(ev, col), id, JSON.stringify(doc)]]);
    } else if (b.op === 'set'){
      if (!b.data || typeof b.data !== 'object') return send(400, {error: 'bad_data'});
      let doc;
      if (col === 'meta' && b.id === 'settings'){
        doc = {name: text(b.data.name, 60) || settings.name || '', closed: b.data.closed === true, at: Date.now()};
      } else if (col === 'expenses' && isId(b.id)){
        doc = clean(col, b.data);
        if (!doc) return send(400, {error: 'bad_data'});
        const [raw] = await redis([['HGET', key(ev, col), b.id]]);
        const cur = parse(raw);
        if (!cur) return send(400, {error: 'missing'});
        doc.at = cur.at;
      } else return send(400, {error: 'bad_request'});
      id = b.id;
      await redis([['HSET', key(ev, col), id, JSON.stringify(doc)]]);
    } else if (b.op === 'delete'){
      if (col === 'meta' || !isId(b.id)) return send(400, {error: 'bad_request'});
      id = b.id;
      await redis([['HDEL', key(ev, col), id]]);
    } else return send(400, {error: 'bad_op'});

    return send(200, {id, state: await read()});
  } catch (e){
    console.error('kasa:', e && e.message);
    return send(502, {error: 'store_unavailable'});
  }
};
