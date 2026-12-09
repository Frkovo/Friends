import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { probeFriendUrl } from './liveness.mjs';
import { mergeSnapshot } from './dual.mjs';

const origin = (process.env.LONDON_PROBE_URL || '').replace(/\/+$/, '');
const secret = (process.env.PROBE_SECRET || '').trim();
if (!origin.startsWith('https://') || secret.length < 32) throw new Error('LONDON_PROBE_URL 须为 HTTPS，PROBE_SECRET 至少 32 字符');
const dir = process.env.DATA_DIR || '/data';
const file = path.join(dir, 'snapshot.json');
const maxAge = Math.max(5, Number(process.env.PROBE_MAX_AGE_MINUTES || 150)) * 60000;
const interval = Math.max(5, Number(process.env.CHECK_INTERVAL_MINUTES || 60)) * 60000;
const trusted = new Set((process.env.TRUSTED_DOMAINS || '').split(/[\s,]+/).filter(Boolean));
let snapshot = { checkedAt: null, items: [] }, nextProbe = 0, running = false;
await fs.mkdir(dir, { recursive: true });
try { const saved = JSON.parse(await fs.readFile(file, 'utf8')); if (Array.isArray(saved.items)) snapshot = saved; } catch {}
async function request(endpoint, options = {}) {
  const res = await fetch(`${origin}/internal/probes/${endpoint}`, { ...options, headers: { Authorization: `Bearer ${secret}`, ...options.headers }, signal: AbortSignal.timeout(15000), redirect: 'error' });
  if (!res.ok) throw new Error(`London ${endpoint}: HTTP ${res.status}`);
  return res.json();
}
async function sync() {
  if (running) return;
  running = true;
  try {
    if (Date.now() >= nextProbe) {
      const list = await request('list');
      if (typeof list.version !== 'string' || !Array.isArray(list.items) || !list.items.length || list.items.length > 500) throw new Error('伦敦友链名单不可用');
      let cursor = 0;
      const items = new Array(list.items.length);
      await Promise.all(Array.from({ length: Math.min(4, items.length) }, async () => {
        while (cursor < items.length) { const i = cursor++; items[i] = await probeFriendUrl(list.items[i].url); }
      }));
      await request('results', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ node: 'beijing', version: list.version, items }) });
      nextProbe = Date.now() + interval;
    }
    const next = await request('snapshot');
    if (!Array.isArray(next.items)) throw new Error('伦敦状态快照无效');
    const tmp = `${file}.${crypto.randomUUID()}.tmp`;
    await fs.writeFile(tmp, JSON.stringify(next));
    await fs.rename(tmp, file);
    snapshot = next;
  } catch (err) { console.error('[beijing-probe]', err.message); }
  finally { running = false; }
}
function currentSnapshot() {
  const local = { checkedAt: snapshot.checkedAt, items: snapshot.items.map(item => ({ name: item.name, url: item.url, rss: item.rss, ...item.probes?.london })) };
  const remote = { items: snapshot.items.filter(item => item.probes?.beijing).map(item => ({ url: item.url, ...item.probes.beijing })) };
  return { ...mergeSnapshot(local, remote, Date.now(), maxAge), generatedAt: snapshot.generatedAt };
}
const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (req.method !== 'GET' || !['/health', '/track/api/friends/status'].includes(url.pathname)) { res.writeHead(404); return res.end(); }
  const originHeader = req.headers.origin;
  const headers = { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', Vary: 'Origin', ...(trusted.has(originHeader) ? { 'Access-Control-Allow-Origin': originHeader } : {}) };
  res.writeHead(200, headers);
  res.end(JSON.stringify(url.pathname === '/health' ? { ok: true, generatedAt: snapshot.generatedAt || null } : currentSnapshot()));
});
server.listen(Number(process.env.PORT || 23378), '0.0.0.0');
void sync();
const timer = setInterval(() => void sync(), 60000);
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => { clearInterval(timer); server.close(() => process.exit(0)); });
