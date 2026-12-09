import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';

export class GatewayError extends Error {
  constructor(status, message, code = 'BAD_REQUEST') {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function isPrivateIpv4Number(n) {
  const b0 = (n >>> 24) & 0xff;
  const b1 = (n >>> 16) & 0xff;
  const b2 = (n >>> 8) & 0xff;

  if (b0 === 0) return true; // 0.0.0.0/8
  if (b0 === 10) return true; // 10.0.0.0/8
  if (b0 === 100 && b1 >= 64 && b1 <= 127) return true; // 100.64.0.0/10 CGNAT
  if (b0 === 127) return true; // 127.0.0.0/8 loopback
  if (b0 === 169 && b1 === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (b0 === 172 && b1 >= 16 && b1 <= 31) return true; // 172.16.0.0/12
  if (b0 === 192 && b1 === 0 && b2 === 0) return true; // 192.0.0.0/24
  if (b0 === 192 && b1 === 0 && b2 === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (b0 === 192 && b1 === 168) return true; // 192.168.0.0/16
  if (b0 === 198 && (b1 === 18 || b1 === 19)) return true; // 198.18.0.0/15 benchmarking
  if (b0 === 198 && b1 === 51 && b2 === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (b0 === 203 && b1 === 0 && b2 === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (b0 >= 224) return true; // multicast (224.0.0.0/4) & reserved (240.0.0.0/4)
  return false;
}

function parseIpv4ToUint32(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const num = Number(part);
    if (num < 0 || num > 255) return null;
    value = ((value << 8) | num) >>> 0;
  }
  return value;
}

function expandIpv6Words(raw) {
  const cleaned = raw.split('%')[0].toLowerCase();
  if (!cleaned) return null;

  const halves = cleaned.split('::');
  if (halves.length > 2) return null;

  const parseSide = (side) => {
    if (!side) return [];
    const tokens = side.split(':');
    const words = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (!token) return null;
      if (token.includes('.')) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4ToUint32(token);
        if (v4 === null) return null;
        words.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/i.test(token)) return null;
        words.push(Number.parseInt(token, 16));
      }
    }
    return words;
  };

  const left = parseSide(halves[0]);
  if (!left) return null;

  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }

  const right = parseSide(halves[1]);
  if (!right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...new Array(missing).fill(0), ...right];
}

export function isPrivateIp(rawIp) {
  if (!rawIp || typeof rawIp !== 'string') return true;
  const ip = rawIp.trim().replace(/^\[|\]$/g, '').split('%')[0];
  const kind = net.isIP(ip);

  if (kind === 4) {
    const v4 = parseIpv4ToUint32(ip);
    return v4 === null || isPrivateIpv4Number(v4);
  }

  if (kind === 6) {
    const words = expandIpv6Words(ip);
    if (!words) return true;

    const allZeroExceptLast = words.slice(0, 7).every((w) => w === 0);
    if (allZeroExceptLast && (words[7] === 0 || words[7] === 1)) return true; // :: and ::1

    // ::ffff:0:0/96 IPv4-mapped & ::ffff:0:0:0/96 & 64:ff9b::/96 NAT64
    if (
      (words[0] === 0 && words[1] === 0 && words[2] === 0 && words[3] === 0 && words[4] === 0 && words[5] === 0xffff) ||
      (words[0] === 0x0064 && words[1] === 0xff9b && words[2] === 0 && words[3] === 0 && words[4] === 0 && words[5] === 0)
    ) {
      const embeddedV4 = ((words[6] << 16) | words[7]) >>> 0;
      return isPrivateIpv4Number(embeddedV4);
    }

    // 2002::/16 (6to4 embeds IPv4 in words[1] & words[2])
    if (words[0] === 0x2002) {
      const embeddedV4 = ((words[1] << 16) | words[2]) >>> 0;
      if (isPrivateIpv4Number(embeddedV4)) return true;
    }

    if ((words[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
    if ((words[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((words[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
    if (words[0] === 0x0100 && words[1] === 0 && words[2] === 0 && words[3] === 0) return true; // 100::/64 discard
    if (words[0] === 0x2001 && words[1] === 0x0db8) return true; // 2001:db8::/32 documentation
    return false;
  }

  return true;
}

export async function assertSafeHttpUrl(rawUrl, options = {}) {
  const { requireHttps = true, lookupFn = dns.lookup } = options;
  let parsed;
  try {
    parsed = new URL(String(rawUrl).trim());
  } catch {
    throw new GatewayError(400, 'URL 格式不合法', 'INVALID_URL');
  }

  if (parsed.username || parsed.password) {
    throw new GatewayError(400, 'URL 不允许包含用户名或密码', 'INVALID_URL');
  }

  const allowedProtocols = requireHttps ? ['https:'] : ['https:', 'http:'];
  if (!allowedProtocols.includes(parsed.protocol)) {
    throw new GatewayError(
      400,
      requireHttps ? '仅支持 HTTPS 链接' : '仅支持 HTTP/HTTPS 链接',
      'INVALID_PROTOCOL',
    );
  }

  const allowedPorts = parsed.protocol === 'https:' ? ['', '443'] : ['', '80', '443'];
  if (!allowedPorts.includes(parsed.port)) {
    throw new GatewayError(400, '不允许使用非标准端口', 'INVALID_PORT');
  }

  const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (
    !hostname ||
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal')
  ) {
    throw new GatewayError(400, '禁止访问内网或本地主机地址', 'FORBIDDEN_HOST');
  }

  if (net.isIP(hostname)) {
    if (isPrivateIp(hostname)) {
      throw new GatewayError(400, '禁止访问私有或保留 IP 地址', 'FORBIDDEN_IP');
    }
    return parsed;
  }

  let records;
  try {
    records = await lookupFn(hostname, { all: true, verbatim: true });
  } catch {
    throw new GatewayError(422, `域名解析失败：${hostname}`, 'DNS_FAILED');
  }

  if (!Array.isArray(records) || records.length === 0) {
    throw new GatewayError(422, `域名没有可用解析记录：${hostname}`, 'DNS_EMPTY');
  }

  for (const rec of records) {
    if (isPrivateIp(rec.address)) {
      throw new GatewayError(400, '目标域名解析到了受限内网 IP', 'FORBIDDEN_IP');
    }
  }

  return parsed;
}

async function readStreamWithLimit(body, maxBytes) {
  if (!body) return Buffer.alloc(0);
  const reader = body.getReader();
  const chunks = [];
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new GatewayError(413, `响应体积超过限制（最大 ${Math.round(maxBytes / 1024)} KB）`, 'PAYLOAD_TOO_LARGE');
    }
    chunks.push(Buffer.from(value));
  }

  return Buffer.concat(chunks);
}

export async function safeFetch(rawUrl, options = {}) {
  const {
    method = 'GET',
    headers = {},
    timeoutMs = 10_000,
    maxBytes = 2 * 1024 * 1024,
    maxRedirects = 5,
    requireHttps = true,
    readBody = true,
    signal = undefined,
    fetchFn = fetch,
    lookupFn = dns.lookup,
  } = options;

  let current = String(rawUrl).trim();
  for (let hop = 0; hop <= maxRedirects; hop++) {
    signal?.throwIfAborted?.();
    const verifiedUrl = await assertSafeHttpUrl(current, { requireHttps, lookupFn });
    const timeoutSignal = AbortSignal.timeout(timeoutMs);
    const fetchSignal = signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal;
    const res = await fetchFn(verifiedUrl.href, {
      method,
      headers: {
        'User-Agent': 'Friends-Gateway/1.0',
        ...headers,
      },
      redirect: 'manual',
      signal: fetchSignal,
    });

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location');
      await res.body?.cancel().catch(() => {});
      if (!location) {
        throw new GatewayError(502, '目标站点返回了空的重定向响应', 'BAD_REDIRECT');
      }
      if (hop === maxRedirects) {
        throw new GatewayError(422, '目标站点重定向次数过多', 'TOO_MANY_REDIRECTS');
      }
      current = new URL(location, verifiedUrl).href;
      continue;
    }

    if (!readBody) {
      await res.body?.cancel().catch(() => {});
      return { res, url: verifiedUrl.href, buffer: Buffer.alloc(0) };
    }

    const buffer = await readStreamWithLimit(res.body, maxBytes);
    return { res, url: verifiedUrl.href, buffer };
  }

  throw new GatewayError(422, '目标站点重定向次数过多', 'TOO_MANY_REDIRECTS');
}

export function normalizeSiteUrl(rawUrl) {
  const parsed = new URL(String(rawUrl).trim());
  const pathname = parsed.pathname.replace(/\/+$/, '');
  return `${parsed.origin}${pathname}`.toLowerCase();
}

export function hashFriendEmail(secret, email) {
  return crypto
    .createHmac('sha256', secret)
    .update(`friend-email:${String(email || '').trim().toLowerCase()}`)
    .digest('hex');
}

export function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

export function sameSiteDomain(siteUrl, targetUrl) {
  try {
    const a = new URL(siteUrl).hostname.replace(/^www\./i, '').toLowerCase();
    const b = new URL(targetUrl).hostname.replace(/^www\./i, '').toLowerCase();
    if (!a || !b) return false;
    return b === a || b.endsWith(`.${a}`);
  } catch {
    return false;
  }
}

export function getClientIp(req, proxyHeader = 'cf-connecting-ip') {
  const headerVal = req.headers?.[proxyHeader];
  if (typeof headerVal === 'string' && headerVal.trim()) {
    return headerVal.split(',')[0].trim();
  }
  return req.socket?.remoteAddress || '0.0.0.0';
}

export async function verifyTurnstile(token, remoteIp, secretKey, fetchFn = fetch) {
  if (!secretKey) return { ok: true, skipped: true };
  if (!token || typeof token !== 'string' || !token.trim()) {
    return { ok: false, error: '请先完成人机验证' };
  }

  const form = new URLSearchParams();
  form.set('secret', secretKey);
  form.set('response', token.trim());
  if (remoteIp) form.set('remoteip', remoteIp);

  try {
    const res = await fetchFn('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString(),
      signal: AbortSignal.timeout(8000),
    });
    const data = await res.json();
    if (!res.ok || !data?.success) {
      return { ok: false, error: '人机验证未通过或已过期，请刷新验证码后重试' };
    }
    return { ok: true };
  } catch {
    return { ok: false, error: '人机验证服务请求失败，请稍后重试' };
  }
}

export function formatWaitSeconds(seconds) {
  const sec = Math.max(1, Math.ceil(Number(seconds) || 1));
  if (sec < 60) return `${sec} 秒`;
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return s ? `${m} 分 ${s} 秒` : `${m} 分钟`;
}

export class RateLimiter {
  constructor() {
    this.buckets = new Map();
  }

  check(key, limit, windowMs, now = Date.now()) {
    const cutoff = now - windowMs;
    const prev = this.buckets.get(key) || [];
    const recent = prev.filter((ts) => ts > cutoff);
    this.buckets.set(key, recent);
    if (recent.length >= limit) {
      const retryAfterSec = Math.max(1, Math.ceil((recent[0] + windowMs - now) / 1000));
      return { allowed: false, retryAfterSec };
    }
    return { allowed: true, remaining: limit - recent.length };
  }

  record(key, windowMs, now = Date.now()) {
    const cutoff = now - windowMs;
    const prev = this.buckets.get(key) || [];
    const recent = prev.filter((ts) => ts > cutoff);
    recent.push(now);
    this.buckets.set(key, recent);
  }

  consume(key, limit, windowMs, now = Date.now()) {
    const cutoff = now - windowMs;
    const prev = this.buckets.get(key) || [];
    const recent = prev.filter((ts) => ts > cutoff);
    if (recent.length >= limit) {
      this.buckets.set(key, recent);
      const retryAfterSec = Math.max(1, Math.ceil((recent[0] + windowMs - now) / 1000));
      return { allowed: false, retryAfterSec };
    }
    recent.push(now);
    this.buckets.set(key, recent);
    return { allowed: true, remaining: limit - recent.length };
  }
}
