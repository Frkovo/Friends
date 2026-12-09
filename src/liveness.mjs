import fs from 'node:fs/promises';
import path from 'node:path';
import { probeRssFeed } from './rss.mjs';
import { safeFetch } from './security.mjs';

export function classifyProbeResult({ statusCode, latencyMs, headers, error }) {
  if (error || !statusCode) {
    return { status: 'offline', reason: error || '连接失败' };
  }

  if (statusCode >= 200 && statusCode < 400) {
    if (typeof latencyMs === 'number' && latencyMs > 4000) {
      return { status: 'warn', reason: `响应较慢 (${latencyMs} ms)` };
    }
    return { status: 'online' };
  }

  if (statusCode === 403 || statusCode === 429) {
    return { status: 'warn', reason: `访问受限 (HTTP ${statusCode})` };
  }

  const serverHeader = headers?.get?.('server') || '';
  const hasCfRay = Boolean(headers?.get?.('cf-ray'));
  if (statusCode === 503 && (hasCfRay || /cloudflare|ddos|waf/i.test(serverHeader))) {
    return { status: 'warn', reason: '站点开启了防护拦截 (HTTP 503)' };
  }

  return { status: 'offline', reason: `HTTP ${statusCode}` };
}

function summarizeError(err) {
  if (!err) return '连接失败';
  if (err.name === 'TimeoutError' || err.name === 'AbortError') return '请求超时';
  const code = err.cause?.code || err.code;
  if (code === 'ENOTFOUND') return '域名解析失败';
  if (code === 'ECONNREFUSED') return '连接被拒绝';
  if (code === 'CERT_HAS_EXPIRED' || code === 'ERR_TLS_CERT_ALTNAME_INVALID') return 'TLS 证书异常';
  return err.message || '连接失败';
}

export async function probeFriendUrl(url, options = {}) {
  const { timeoutMs = 8000, fetchFn, lookupFn } = options;

  const attempt = async () => {
    const start = Date.now();
    try {
      let result = await safeFetch(url, {
        method: 'HEAD',
        readBody: false,
        requireHttps: false,
        timeoutMs,
        fetchFn,
        lookupFn,
      });

      if ([403, 405, 501].includes(result.res.status)) {
        result = await safeFetch(url, {
          method: 'GET',
          readBody: false,
          requireHttps: false,
          timeoutMs,
          fetchFn,
          lookupFn,
        });
      }

      const latencyMs = Date.now() - start;
      const verdict = classifyProbeResult({
        ok: result.res.ok,
        statusCode: result.res.status,
        latencyMs,
        headers: result.res.headers,
      });

      return {
        url,
        status: verdict.status,
        statusCode: result.res.status,
        latencyMs,
        checkedAt: new Date().toISOString(),
        ...(verdict.reason ? { reason: verdict.reason } : {}),
      };
    } catch (err) {
      const latencyMs = Date.now() - start;
      return {
        url,
        status: 'offline',
        statusCode: null,
        latencyMs,
        checkedAt: new Date().toISOString(),
        reason: summarizeError(err),
      };
    }
  };

  const first = await attempt();
  if (first.status !== 'offline') return first;
  return await attempt();
}

export class LivenessMonitor {
  constructor(config, deps = {}) {
    this.config = config;
    this.fetchFn = deps.fetchFn;
    this.lookupFn = deps.lookupFn;
    this.snapshotFile = path.join(config.dataDir, 'liveness.json');
    this.friendsCacheFile = path.join(config.dataDir, 'friends-cache.json');
    this.snapshot = { checkedAt: null, items: [] };
    this.refreshPromise = null;
    this.timer = null;
  }

  async init() {
    await fs.mkdir(this.config.dataDir, { recursive: true });
    try {
      const raw = await fs.readFile(this.snapshotFile, 'utf8');
      const parsed = JSON.parse(raw);
      if (parsed && Array.isArray(parsed.items)) {
        this.snapshot = parsed;
      }
    } catch {}
  }

  start() {
    if (this.timer) return;
    // 启动后异步刷新一次，不阻塞端口监听
    void this.refresh().catch(() => {});
    this.timer = setInterval(() => {
      void this.refresh().catch(() => {});
    }, this.config.checkIntervalMs);
    this.timer.unref?.();
  }

  stop() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  getSnapshot() {
    return this.snapshot;
  }

  async #loadFriendsList() {
    const url = this.config.friendsJsonUrl;
    if (url) {
      try {
        const allowHttp = url.startsWith('http://127.0.0.1') || url.startsWith('http://localhost');
        let res;
        let buffer;
        if (allowHttp) {
          res = await (this.fetchFn || fetch)(url, { signal: AbortSignal.timeout(8000) });
          buffer = Buffer.from(await res.arrayBuffer());
        } else {
          const fetched = await safeFetch(url, {
            method: 'GET',
            requireHttps: true,
            timeoutMs: 8000,
            maxBytes: 512 * 1024,
            fetchFn: this.fetchFn,
            lookupFn: this.lookupFn,
          });
          res = fetched.res;
          buffer = fetched.buffer;
        }
        if (res.ok) {
          const data = JSON.parse(buffer.toString('utf8'));
          if (Array.isArray(data.active)) {
            await fs.writeFile(this.friendsCacheFile, JSON.stringify(data.active, null, 2));
            return data.active;
          }
        }
      } catch {}
    }

    try {
      const cached = await fs.readFile(this.friendsCacheFile, 'utf8');
      const parsed = JSON.parse(cached);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  async refresh() {
    if (this.refreshPromise) return this.refreshPromise;
    this.refreshPromise = (async () => {
      const friends = await this.#loadFriendsList();
      if (friends.length === 0) return this.snapshot;

      const results = new Array(friends.length);
      let cursor = 0;
      const concurrency = Math.min(4, friends.length);

      const prevRssByUrl = new Map();
      for (const oldItem of this.snapshot.items || []) {
        if (oldItem?.url && oldItem?.rss?.url && oldItem.rss.status !== 'error') {
          prevRssByUrl.set(oldItem.url, oldItem.rss.url);
        }
      }

      const workers = Array.from({ length: concurrency }, async () => {
        while (cursor < friends.length) {
          const index = cursor++;
          const friend = friends[index];
          const probe = await probeFriendUrl(friend.url, {
            fetchFn: this.fetchFn,
            lookupFn: this.lookupFn,
          });
          let rss = null;
          if (probe.status !== 'offline' || friend.rss) {
            rss = await probeRssFeed(friend, {
              cachedRssUrl: prevRssByUrl.get(friend.url),
              fetchFn: this.fetchFn,
              lookupFn: this.lookupFn,
            });
          }
          results[index] = {
            name: friend.name,
            ...probe,
            ...(rss ? { rss } : {}),
          };
        }
      });

      await Promise.all(workers);
      const next = {
        checkedAt: new Date().toISOString(),
        items: results,
      };
      this.snapshot = next;
      await fs.mkdir(this.config.dataDir, { recursive: true });
      await fs.writeFile(this.snapshotFile, JSON.stringify(next, null, 2));
      return next;
    })().finally(() => {
      this.refreshPromise = null;
    });

    return this.refreshPromise;
  }
}
