// Shared ledger API for the party expense page (Vercel serverless function).
//
//   GET  /api/kasa                      -> { people, expenses, payments }
//   POST /api/kasa {op:"add",col,data}  -> { id, state }
//   POST /api/kasa {op:"update",col:"people",id,data}        (merge)
//   POST /api/kasa {op:"set",col:"expenses",id,data}         (replace an existing expense)
//   POST /api/kasa {op:"set",col:"meta",id:"settings",data}  ({closed:true} locks expenses and people)
//   POST /api/kasa {op:"delete",col,id}
//
// Storage: Upstash Redis over REST, one hash per collection. The env vars are
// the ones Vercel injects when an Upstash Redis store is connected to the project.
// Optional KASA_CODE: when set, every request must carry it in x-kasa-code.

const crypto = require('crypto');

const COLS = ['people', 'expenses', 'payments', 'meta'];
const MAX_DOCS = 300;
const key = col => 'kasa:' + col;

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

function toMap(res){
  const m = {};
  const put = (id, raw) => { try { m[id] = typeof raw === 'string' ? JSON.parse(raw) : raw; } catch (_){ /* skip unreadable row */ } };
  if (Array.isArray(res)) for (let i = 0; i + 1 < res.length; i += 2) put(res[i], res[i + 1]);
  else if (res && typeof res === 'object') Object.keys(res).forEach(id => put(id, res[id]));
  return m;
}
async function readAll(){
  const res = await redis(COLS.map(c => ['HGETALL', key(c)]));
  const state = {};
  COLS.forEach((c, i) => { state[c] = toMap(res[i]); });
  return state;
}

/* ---- validation: nothing from the browser is stored as sent ---- */
const text = (v, max) => (typeof v === 'string' ? v.trim().replace(/\s+/g, ' ').slice(0, max) : '');
const isId = v => typeof v === 'string' && /^[A-Za-z0-9_-]{1,40}$/.test(v);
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
  if (col === 'meta') return {closed: d.closed === true};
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

module.exports = async function handler(req, res){
  res.setHeader('cache-control', 'no-store');
  const send = (code, body) => res.status(code).json(body);
  if (!store()) return send(503, {error: 'no_store'});
  if (!codeOk(req)) return send(401, {error: 'code'});

  try {
    if (req.method === 'GET') return send(200, await readAll());
    if (req.method !== 'POST') return send(405, {error: 'method'});

    let b = req.body;
    if (typeof b === 'string'){ try { b = JSON.parse(b); } catch (_){ b = null; } }
    if (!b || !COLS.includes(b.col)) return send(400, {error: 'bad_request'});
    const col = b.col;
    let id = null;

    /* A closed ledger still takes payments, account numbers and re-opening, nothing else. */
    if (col === 'expenses' || (col === 'people' && b.op !== 'update')){
      const [raw] = await redis([['HGET', key('meta'), 'settings']]);
      let meta = null;
      try { meta = typeof raw === 'string' ? JSON.parse(raw) : raw; } catch (_){ meta = null; }
      if (meta && meta.closed === true) return send(423, {error: 'closed'});
    }

    if (b.op === 'add'){
      if (col === 'meta') return send(400, {error: 'bad_request'});
      const doc = clean(col, b.data);
      if (!doc) return send(400, {error: 'bad_data'});
      const [count] = await redis([['HLEN', key(col)]]);
      if (count >= MAX_DOCS) return send(409, {error: 'full'});
      doc.at = Date.now();
      id = crypto.randomBytes(9).toString('base64url');
      await redis([['HSET', key(col), id, JSON.stringify(doc)]]);
    } else if (b.op === 'update'){
      if (col !== 'people' || !isId(b.id) || !b.data || typeof b.data !== 'object') return send(400, {error: 'bad_request'});
      const [raw] = await redis([['HGET', key(col), b.id]]);
      if (!raw) return send(400, {error: 'missing'});
      const cur = typeof raw === 'string' ? JSON.parse(raw) : raw;
      const doc = clean(col, Object.assign({}, cur, b.data));
      if (!doc) return send(400, {error: 'bad_data'});
      doc.at = cur.at;
      id = b.id;
      await redis([['HSET', key(col), id, JSON.stringify(doc)]]);
    } else if (b.op === 'set'){
      const doc = clean(col, b.data);
      if (!doc) return send(400, {error: 'bad_data'});
      if (col === 'meta' && b.id === 'settings') doc.at = Date.now();
      else if (col === 'expenses' && isId(b.id)){
        const [raw] = await redis([['HGET', key(col), b.id]]);
        if (!raw) return send(400, {error: 'missing'});
        const cur = typeof raw === 'string' ? JSON.parse(raw) : raw;
        doc.at = cur.at;
      } else return send(400, {error: 'bad_request'});
      id = b.id;
      await redis([['HSET', key(col), id, JSON.stringify(doc)]]);
    } else if (b.op === 'delete'){
      if (col === 'meta' || !isId(b.id)) return send(400, {error: 'bad_request'});
      id = b.id;
      await redis([['HDEL', key(col), id]]);
    } else return send(400, {error: 'bad_op'});

    return send(200, {id, state: await readAll()});
  } catch (e){
    console.error('kasa:', e && e.message);
    return send(502, {error: 'store_unavailable'});
  }
};
