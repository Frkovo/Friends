import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { loadConfig } from './config.mjs';
import { checkBacklink } from './crawler.mjs';
import { checkSiteDomain } from './domains.mjs';
import { createFriendEditPr, createFriendPr } from './github.mjs';
import { LivenessMonitor } from './liveness.mjs';
import { DualMonitor, authorized } from './dual.mjs';
import { createMailer } from './mailer.mjs';
import { OtpStore } from './otp.mjs';
import {
  GatewayError,
  RateLimiter,
  formatWaitSeconds,
  getClientIp,
  hashFriendEmail,
  normalizeSiteUrl,
  verifyTurnstile,
} from './security.mjs';

const MAX_JSON_BODY = 64 * 1024;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const embedAssets = new Map(await Promise.all([
  ['friend-links.js', 'text/javascript'],
  ['friend-links-element.js', 'text/javascript'],
  ['friend-links.css', 'text/css'],
].map(async ([name, type]) => [
  `/embed/${name}`, { type, body: await readFile(new URL(`../embed/${name}`, import.meta.url)) },
])));

function isValidHttps(raw) {
  try {
    const u = new URL(String(raw).trim());
    return u.protocol === 'https:' && Boolean(u.hostname);
  } catch {
    return false;
  }
}

function assertSiteDomain(url, config) {
  const verdict = checkSiteDomain(url, config);
  if (!verdict.allowed) throw new GatewayError(400, verdict.reason, verdict.code);
}

function readEmail(body) {
  const email = String(body.email || '').trim().toLowerCase();
  if (!EMAIL_RE.test(email) || email.length > 120) {
    throw new GatewayError(400, '联系邮箱格式不正确', 'INVALID_EMAIL');
  }
  return email;
}

// 申请和修改共用的字段校验。修改时头像 / 横幅可以沿用站内已有的 /images/friends/ 路径。
function readFriendFields(body, { allowLocalImages = false } = {}) {
  const fields = {
    name: String(body.name || '').trim(),
    url: String(body.url || '').trim(),
    avatar: String(body.avatar || '').trim(),
    banner: body.banner ? String(body.banner).trim() : '',
    rss: body.rss ? String(body.rss).trim() : '',
    description: String(body.description || '').trim(),
    friendsPage: body.friendsPage ? String(body.friendsPage).trim() : '',
  };
  const isLocal = (v) => allowLocalImages && /^\/images\/friends\/[^/]+\.webp$/i.test(v);

  if (!fields.name || fields.name.length > 60) {
    throw new GatewayError(400, '网站名称须在 1~60 字之间', 'INVALID_NAME');
  }
  if (!isValidHttps(fields.url)) {
    throw new GatewayError(400, '网站地址必须为合法的 HTTPS 链接', 'INVALID_URL');
  }
  if (!isValidHttps(fields.avatar) && !isLocal(fields.avatar) && !(allowLocalImages && !fields.avatar)) {
    throw new GatewayError(400, '网站头像必须为合法的 HTTPS 链接', 'INVALID_AVATAR');
  }
  if (fields.banner && !isValidHttps(fields.banner) && !isLocal(fields.banner)) {
    throw new GatewayError(400, '卡片背景图必须为合法的 HTTPS 链接', 'INVALID_BANNER');
  }
  if (fields.rss && !isValidHttps(fields.rss)) {
    throw new GatewayError(400, 'RSS / Feed 地址必须为合法的 HTTPS 链接', 'INVALID_RSS');
  }
  if (!fields.description || fields.description.length > 80) {
    throw new GatewayError(400, '网站简介须在 1~80 字之间', 'INVALID_DESCRIPTION');
  }
  if (fields.friendsPage && !isValidHttps(fields.friendsPage)) {
    throw new GatewayError(400, '友链页面地址格式不合法', 'INVALID_FRIENDS_PAGE');
  }
  return fields;
}

async function readJsonBody(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.byteLength;
    if (total > MAX_JSON_BODY) {
      throw new GatewayError(413, '请求体过大', 'BODY_TOO_LARGE');
    }
    chunks.push(chunk);
  }
  const text = Buffer.concat(chunks).toString('utf8').trim();
  if (!text) return {};
  try {
    const parsed = JSON.parse(text);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('not object');
    }
    return parsed;
  } catch {
    throw new GatewayError(400, '请求体不是有效的 JSON 对象', 'INVALID_JSON');
  }
}

function resolveCorsOrigin(origin, trustedDomains) {
  if (!origin) return null;
  const normalized = origin.trim().replace(/\/+$/, '');
  return trustedDomains.some((item) => item.replace(/\/+$/, '') === normalized) ? origin : null;
}

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders,
  });
  res.end(body);
}

export async function createGatewayServer(overrides = {}) {
  const config = overrides.config || loadConfig();
  const otpStore = overrides.otpStore || new OtpStore(config.otpSecret);
  const rateLimiter = overrides.rateLimiter || new RateLimiter();
  const inFlightApplies = new Set();
  const mailer = overrides.mailer || createMailer(config);
  const monitor = overrides.monitor || new LivenessMonitor(config);
  const verifyTurnstileFn = overrides.verifyTurnstileFn || verifyTurnstile;
  const checkBacklinkFn = overrides.checkBacklinkFn || checkBacklink;
  const createPrFn = overrides.createPrFn || createFriendPr;
  const createEditPrFn = overrides.createEditPrFn || createFriendEditPr;

  await monitor.init();
  if (config.probeSecret && config.probeSecret.length < 32) throw new Error('PROBE_SECRET 至少需要 32 个字符');
  const dual = config.probeSecret ? new DualMonitor(monitor, config) : null;
  if (dual) await dual.init();

  const server = http.createServer(async (req, res) => {
    const origin = req.headers.origin;
    const allowedOrigin = resolveCorsOrigin(origin, config.trustedDomains);
    const corsHeaders = {
      Vary: 'Origin',
      ...(allowedOrigin
        ? {
            'Access-Control-Allow-Origin': allowedOrigin,
            'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
            'Access-Control-Allow-Headers': 'Content-Type',
            'Access-Control-Max-Age': '86400',
          }
        : {}),
    };

    if (req.method === 'OPTIONS') {
      if (origin && !allowedOrigin) {
        sendJson(res, 403, { ok: false, error: '来源不在允许列表中', code: 'FORBIDDEN_ORIGIN' }, corsHeaders);
        return;
      }
      res.writeHead(204, corsHeaders);
      res.end();
      return;
    }

    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
    const rawPathname = reqUrl.pathname;
    const basePath = config.basePath || '';
    const pathname =
      basePath && (rawPathname === basePath || rawPathname.startsWith(`${basePath}/`))
        ? rawPathname.slice(basePath.length) || '/'
        : rawPathname;

    try {
      const asset = embedAssets.get(pathname);
      if (asset && (req.method === 'GET' || req.method === 'HEAD')) {
        res.writeHead(200, {
          'Content-Type': `${asset.type}; charset=utf-8`,
          'Cache-Control': 'public, max-age=300',
          'Access-Control-Allow-Origin': '*',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end(req.method === 'GET' ? asset.body : undefined);
        return;
      }
      if (pathname.startsWith('/internal/probes/')) {
        if (!dual || !authorized(req.headers.authorization, config.probeSecret)) throw new GatewayError(401, '未授权', 'UNAUTHORIZED');
        const limit = rateLimiter.consume('beijing-probe', 20, 60 * 1000);
        if (!limit.allowed) throw new GatewayError(429, '请求过于频繁', 'RATE_LIMITED');
        if (req.method === 'GET' && pathname === '/internal/probes/list') return sendJson(res, 200, dual.list(), { 'Cache-Control': 'no-store' });
        if (req.method === 'GET' && pathname === '/internal/probes/snapshot') return sendJson(res, 200, dual.snapshot(), { 'Cache-Control': 'no-store' });
        if (req.method === 'POST' && pathname === '/internal/probes/results') {
          const body = await readJsonBody(req);
          try { await dual.accept(body); } catch (err) { throw new GatewayError(400, err.message, 'INVALID_PROBES'); }
          return sendJson(res, 200, { ok: true }, { 'Cache-Control': 'no-store' });
        }
        throw new GatewayError(404, '接口不存在', 'NOT_FOUND');
      }
      if (req.method === 'GET' && pathname === '/health') {
        const snap = monitor.getSnapshot();
        sendJson(res, 200, {
          ok: true,
          checkedAt: snap.checkedAt,
          friendCount: snap.items.length,
        }, corsHeaders);
        return;
      }

      if (req.method === 'GET' && pathname === '/api/friends/status') {
        const snap = dual ? dual.snapshot() : monitor.getSnapshot();
        sendJson(res, 200, snap, {
          ...corsHeaders,
          'Cache-Control': dual ? 'no-store' : 'public, max-age=60',
        });
        return;
      }

      if (origin && !allowedOrigin) {
        throw new GatewayError(403, '请求来源不在允许列表中', 'FORBIDDEN_ORIGIN');
      }

      const clientIp = getClientIp(req, config.httpProxyHeader);

      if (req.method === 'GET' && pathname === '/api/friends/domain') {
        const limit = rateLimiter.consume(`domain:${clientIp}`, 120, 60 * 1000);
        if (!limit.allowed) {
          throw new GatewayError(429, `请求过于频繁，请 ${formatWaitSeconds(limit.retryAfterSec)}后再试`, 'RATE_LIMITED');
        }
        const verdict = checkSiteDomain(reqUrl.searchParams.get('url') || '', config);
        sendJson(res, 200, { ok: true, ...verdict }, { ...corsHeaders, 'Cache-Control': 'public, max-age=300' });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/friends/otp') {
        const burst = rateLimiter.consume(`otp-burst:${clientIp}`, 15, 60 * 1000);
        if (!burst.allowed) {
          throw new GatewayError(429, `验证码请求过于频繁，请 ${formatWaitSeconds(burst.retryAfterSec)}后再试`, 'RATE_LIMITED');
        }
        const sendLimit = rateLimiter.check(`otp-send:${clientIp}`, 10, 10 * 60 * 1000);
        if (!sendLimit.allowed) {
          throw new GatewayError(429, `验证码发送过于频繁，请 ${formatWaitSeconds(sendLimit.retryAfterSec)}后再试`, 'RATE_LIMITED');
        }

        const body = await readJsonBody(req);
        const email = String(body.email || '').trim().toLowerCase();
        if (!EMAIL_RE.test(email) || email.length > 120) {
          throw new GatewayError(400, '请提供有效的邮箱地址', 'INVALID_EMAIL');
        }

        const ts = await verifyTurnstileFn(body.turnstileToken, clientIp, config.turnstileSecretKey);
        if (!ts.ok) {
          throw new GatewayError(400, ts.error || '人机验证未通过', 'TURNSTILE_FAILED');
        }

        const issued = otpStore.issue(email);
        await mailer.sendOtp(email, issued, body.purpose === 'edit' ? 'edit' : 'apply');
        rateLimiter.record(`otp-send:${clientIp}`, 10 * 60 * 1000);
        sendJson(res, 200, { ok: true, ttlMinutes: issued.ttlMinutes }, corsHeaders);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/friends/apply') {
        const burst = rateLimiter.consume(`apply-burst:${clientIp}`, 15, 60 * 1000);
        if (!burst.allowed) {
          throw new GatewayError(429, `提交过于频繁，请 ${formatWaitSeconds(burst.retryAfterSec)}后再试`, 'RATE_LIMITED');
        }
        const prLimit = rateLimiter.check(`apply-pr:${clientIp}`, 5, 10 * 60 * 1000);
        if (!prLimit.allowed) {
          throw new GatewayError(429, `提交过于频繁，请 ${formatWaitSeconds(prLimit.retryAfterSec)}后再试`, 'RATE_LIMITED');
        }

        const body = await readJsonBody(req);
        const { name, url, avatar, banner, rss, description, friendsPage } = readFriendFields(body);
        const verifyMethod = body.verifyMethod === 'manual' ? 'manual' : 'crawl';
        const emailCode = String(body.emailCode || '').trim();

        if (verifyMethod === 'crawl' && !isValidHttps(friendsPage)) {
          throw new GatewayError(400, '自动抓取验证模式下必须提供 HTTPS 友链页地址', 'INVALID_FRIENDS_PAGE');
        }
        assertSiteDomain(url, config);
        const email = readEmail(body);
        if (inFlightApplies.has(email)) {
          throw new GatewayError(429, '该邮箱有一笔申请正在处理中，请稍候', 'APPLY_IN_PROGRESS');
        }
        inFlightApplies.add(email);
        try {
          const ts = await verifyTurnstileFn(body.turnstileToken, clientIp, config.turnstileSecretKey);
          if (!ts.ok) {
            throw new GatewayError(400, ts.error || '人机验证未通过', 'TURNSTILE_FAILED');
          }

          // 先校验但不销毁 OTP，避免抓取回链失败后切换人工审核时验证码失效
          otpStore.verify(email, emailCode, Date.now(), { consume: false });

          let backlinkResult = null;
          if (verifyMethod === 'crawl') {
            backlinkResult = await checkBacklinkFn(friendsPage, url, config.siteDomains);
          }

          const emailHash = hashFriendEmail(config.otpSecret, email);
          const pr = await createPrFn(config, {
            name,
            url,
            avatar,
            banner,
            description,
            friendsPage,
            rss,
            verifyMethod,
            emailHash,
            backlinkResult,
          });

          rateLimiter.record(`apply-pr:${clientIp}`, 10 * 60 * 1000);
          otpStore.verify(email, emailCode, Date.now(), { consume: true });

          const viaSuffix =
            backlinkResult?.matchedVia === 'script'
              ? '，经由 JS 资源'
              : backlinkResult?.matchedVia === 'data'
                ? '，经由数据资源'
                : '';
          const verifySummary =
            verifyMethod === 'crawl'
              ? `已自动检测到回链（${backlinkResult?.matchedDomain || ''}${viaSuffix}）`
              : '提交为人工审核';

          void mailer
            .sendAdminApplyNotice({
              name,
              url,
              description,
              email,
              verifySummary,
              prUrl: pr.prUrl,
              prNumber: pr.prNumber,
            })
            .catch(() => {});

          sendJson(
            res,
            200,
            {
              ok: true,
              prUrl: pr.prUrl,
              prNumber: pr.prNumber,
              verification: {
                method: verifyMethod,
                passed: verifyMethod === 'crawl' ? Boolean(backlinkResult?.passed) : true,
                message: verifySummary,
              },
            },
            corsHeaders,
          );
          return;
        } finally {
          inFlightApplies.delete(email);
        }
      }

      if (req.method === 'POST' && pathname === '/api/friends/edit') {
        const burst = rateLimiter.consume(`edit-burst:${clientIp}`, 15, 60 * 1000);
        if (!burst.allowed) {
          throw new GatewayError(429, `提交过于频繁，请 ${formatWaitSeconds(burst.retryAfterSec)}后再试`, 'RATE_LIMITED');
        }
        const prLimit = rateLimiter.check(`edit-pr:${clientIp}`, 5, 10 * 60 * 1000);
        if (!prLimit.allowed) {
          throw new GatewayError(429, `提交过于频繁，请 ${formatWaitSeconds(prLimit.retryAfterSec)}后再试`, 'RATE_LIMITED');
        }

        const body = await readJsonBody(req);
        const originalUrl = String(body.originalUrl || '').trim();
        if (!isValidHttps(originalUrl)) {
          throw new GatewayError(400, '请先选择要修改的站点', 'INVALID_URL');
        }
        const fields = readFriendFields(body, { allowLocalImages: true });
        if (normalizeSiteUrl(fields.url) !== normalizeSiteUrl(originalUrl)) {
          assertSiteDomain(fields.url, config);
        }
        const verifyMethod = body.verifyMethod === 'manual' ? 'manual' : 'email';
        const email = readEmail(body);
        const emailCode = String(body.emailCode || '').trim();
        if (inFlightApplies.has(email)) {
          throw new GatewayError(429, '该邮箱有一笔申请正在处理中，请稍候', 'APPLY_IN_PROGRESS');
        }
        inFlightApplies.add(email);
        try {
          const ts = await verifyTurnstileFn(body.turnstileToken, clientIp, config.turnstileSecretKey);
          if (!ts.ok) {
            throw new GatewayError(400, ts.error || '人机验证未通过', 'TURNSTILE_FAILED');
          }
          // 先校验但不销毁 OTP，若预留邮箱不匹配可保留同一验证码直接切到人工审核重试
          otpStore.verify(email, emailCode, Date.now(), { consume: false });

          const emailHash = hashFriendEmail(config.otpSecret, email);
          const pr = await createEditPrFn(config, {
            originalUrl,
            changes: {
              name: fields.name,
              url: fields.url,
              avatar: fields.avatar,
              banner: fields.banner,
              description: fields.description,
              friendsPage: fields.friendsPage,
              rss: fields.rss,
            },
            verifyMethod,
            emailHash,
          });

          rateLimiter.record(`edit-pr:${clientIp}`, 10 * 60 * 1000);
          otpStore.verify(email, emailCode, Date.now(), { consume: true });

          const verifySummary = verifyMethod === 'email' ? '已通过预留邮箱验证' : '提交为人工审核（待站长确认）';
          void mailer
            .sendAdminApplyNotice({
              kind: 'edit',
              name: fields.name,
              url: fields.url,
              description: fields.description,
              email,
              verifySummary,
              prUrl: pr.prUrl,
              prNumber: pr.prNumber,
            })
            .catch(() => {});

          sendJson(
            res,
            200,
            {
              ok: true,
              prUrl: pr.prUrl,
              prNumber: pr.prNumber,
              verification: {
                method: verifyMethod,
                passed: verifyMethod === 'email' || Boolean(pr.verifiedByEmail),
                message: verifySummary,
              },
            },
            corsHeaders,
          );
          return;
        } finally {
          inFlightApplies.delete(email);
        }
      }

      sendJson(res, 404, { ok: false, error: '接口不存在', code: 'NOT_FOUND' }, corsHeaders);
    } catch (err) {
      if (err instanceof GatewayError) {
        sendJson(res, err.status, { ok: false, error: err.message, code: err.code }, corsHeaders);
        return;
      }
      console.error('[friends-gateway] unhandled error:', err);
      sendJson(res, 500, { ok: false, error: '服务器内部错误，请稍后重试', code: 'INTERNAL_ERROR' }, corsHeaders);
    }
  });

  if (overrides.startMonitor !== false) {
    monitor.start();
  }

  return {
    config,
    server,
    monitor,
    otpStore,
    async close() {
      monitor.stop();
      await new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const gateway = await createGatewayServer();
  if (!gateway.config.hasExplicitOtpSecret) {
    console.warn('[friends-gateway] 警告：未设置 OTP_SECRET，当前使用进程临时随机密钥。');
  }
  gateway.server.listen(gateway.config.port, '0.0.0.0', () => {
    console.log(`[friends-gateway] listening on http://0.0.0.0:${gateway.config.port}`);
  });
  const shutdown = () => {
    void gateway.close().then(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
