import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

export const MAX_AGE = 150 * 60 * 1000;
export function listVersion(items) {
  return crypto.createHash('sha256').update(JSON.stringify(items.map(x => x.url).sort())).digest('hex');
}
export function fresh(item, now = Date.now(), maxAge = MAX_AGE) {
  const t = Date.parse(item?.checkedAt);
  return Number.isFinite(t) && t <= now + 60000 && now - t <= maxAge;
}
export function mergeSnapshot(london, beijing, now = Date.now(), maxAge = MAX_AGE) {
  const remote = new Map((beijing?.items || []).map(x => [x.url, x]));
  return { checkedAt: london.checkedAt, generatedAt: new Date(now).toISOString(), items: london.items.map(local => {
    const candidates = [['london', local], ['beijing', remote.get(local.url)]]
      .filter(([, x]) => x && fresh(x, now, maxAge));
    const rank = x => x.statusCode >= 200 && x.statusCode < 400 ? 0 : x.status === 'warn' ? 1 : 2;
    candidates.sort((a, b) => rank(a[1]) - rank(b[1]) || (rank(a[1]) < 2 ? (a[1].latencyMs ?? Infinity) - (b[1].latencyMs ?? Infinity) : 0));
    const winner = candidates[0];
    const offlineIncomplete = winner?.[1].status === 'offline' && candidates.length < 2;
    const base = { name: local.name, url: local.url, ...(local.rss ? { rss: local.rss } : {}) };
    const probes = Object.fromEntries(candidates.map(([node, item]) => [node, {
      status: item.status, statusCode: item.statusCode, latencyMs: item.status === 'offline' ? null : item.latencyMs,
      checkedAt: item.checkedAt, ...(item.reason ? { reason: item.reason } : {}),
    }]));
    if (!winner || offlineIncomplete) return { ...base, status: 'unknown', statusCode: null, latencyMs: null, probes };
    const [node, item] = winner;
    return { ...base, status: item.status, statusCode: item.statusCode, latencyMs: item.status === 'offline' ? null : item.latencyMs,
      checkedAt: item.checkedAt, ...(item.reason ? { reason: item.reason } : {}), node, probes };
  }) };
}
export function authorized(header, secret) {
  if (!secret || typeof header !== 'string') return false;
  const actual = Buffer.from(header), expected = Buffer.from(`Bearer ${secret}`);
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}
export class DualMonitor {
  constructor(monitor, config) { this.monitor = monitor; this.config = config; this.remote = null; this.file = path.join(config.dataDir, 'beijing-probes.json'); }
  async init() { try { this.remote = JSON.parse(await fs.readFile(this.file, 'utf8')); } catch {} }
  list() { const items = this.monitor.getSnapshot().items.map(({ url }) => ({ url })); return { version: listVersion(items), items }; }
  snapshot() {
    const local = this.monitor.getSnapshot();
    const remote = this.remote?.version === listVersion(local.items) ? this.remote : null;
    return mergeSnapshot(local, remote, Date.now(), this.config.probeMaxAgeMs);
  }
  async accept(body) {
    const list = this.list();
    if (!list.items.length || body?.version !== list.version || body.node !== 'beijing' || !Array.isArray(body.items) || body.items.length !== list.items.length) throw new Error('名单版本或结果数量不匹配');
    const allowed = new Set(list.items.map(x => x.url)), seen = new Set();
    for (const item of body.items) {
      if (!item || !allowed.has(item.url) || seen.has(item.url) || !['online', 'warn', 'offline'].includes(item.status) || !fresh(item, Date.now(), this.config.probeMaxAgeMs) ||
          !(item.statusCode === null || Number.isInteger(item.statusCode) && item.statusCode >= 100 && item.statusCode <= 599) ||
          !Number.isFinite(item.latencyMs) || item.latencyMs < 0 || item.latencyMs > 120000 || (item.reason != null && (typeof item.reason !== 'string' || item.reason.length > 300))) throw new Error('探测结果无效');
      seen.add(item.url);
    }
    const next = { version: body.version, items: body.items.map(({url, status, statusCode, latencyMs, checkedAt, reason}) => ({url, status, statusCode, latencyMs, checkedAt, ...(reason ? {reason} : {})})) };
    const oldByUrl = new Map((this.remote?.version === next.version ? this.remote.items : []).map(x => [x.url, x]));
    if (next.items.some(x => Date.parse(x.checkedAt) < Date.parse(oldByUrl.get(x.url)?.checkedAt))) throw new Error('探测结果早于现有记录');
    await fs.mkdir(this.config.dataDir, { recursive: true });
    const tmp = `${this.file}.${crypto.randomUUID()}.tmp`;
    await fs.writeFile(tmp, JSON.stringify(next));
    await fs.rename(tmp, this.file);
    this.remote = next;
  }
}
