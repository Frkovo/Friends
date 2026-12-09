import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_ALLOWED_SUFFIXES, DEFAULT_BLOCKED_SUFFIXES } from './domains.mjs';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function splitList(raw, fallback = []) {
  if (!raw || !String(raw).trim()) return fallback;
  return String(raw)
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function normalizeBasePath(raw) {
  const cleaned = String(raw ?? '/track').trim().replace(/\/+$/, '');
  if (!cleaned || cleaned === '/') return '';
  return cleaned.startsWith('/') ? cleaned : `/${cleaned}`;
}

export function loadConfig(env = process.env) {
  const port = Number(env.PORT || 23377);
  const smtpPort = Number(env.SMTP_PORT || 465);
  const checkIntervalMinutes = Math.max(5, Number(env.CHECK_INTERVAL_MINUTES || 60));
  const siteUrl = (env.SITE_URL || '').trim().replace(/\/+$/, '');
  const site = URL.parse(siteUrl);

  return {
    probeSecret: (env.PROBE_SECRET || '').trim(),
    probeMaxAgeMs: Math.max(5, Number(env.PROBE_MAX_AGE_MINUTES || 150)) * 60000,
    port: Number.isFinite(port) && port > 0 ? port : 23377,
    basePath: normalizeBasePath(env.BASE_PATH),
    siteName: env.SITE_NAME || 'Friends Gateway',
    siteUrl,
    trustedDomains: splitList(env.TRUSTED_DOMAINS, site ? [site.origin] : []),
    httpProxyHeader: (env.HTTP_PROXY_HEADER || '').toLowerCase(),
    turnstileSecretKey: (env.TURNSTILE_SECRET_KEY || '').trim(),
    otpSecret: (env.OTP_SECRET || '').trim() || crypto.randomBytes(32).toString('hex'),
    hasExplicitOtpSecret: Boolean((env.OTP_SECRET || '').trim()),
    dataDir: path.resolve(env.DATA_DIR || path.join(rootDir, 'data')),
    mailTplDir: path.resolve(env.MAIL_TPL_DIR || path.join(rootDir, 'mail_tpl')),
    smtp: {
      host: (env.SMTP_HOST || '').trim(),
      port: Number.isFinite(smtpPort) ? smtpPort : 465,
      secure: String(env.SMTP_SECURE ?? 'true').toLowerCase() !== 'false',
      user: (env.SMTP_USER || '').trim(),
      pass: env.SMTP_PASS || '',
      from: (env.SMTP_FROM || env.SMTP_USER || '').trim(),
    },
    adminEmail: (env.ADMIN_EMAIL || '').trim(),
    github: {
      token: (env.GITHUB_TOKEN || '').trim(),
      owner: (env.GITHUB_OWNER || '').trim(),
      repo: (env.GITHUB_REPO || '').trim(),
      baseBranch: (env.GITHUB_BASE_BRANCH || 'main').trim(),
      friendsPath: (env.GITHUB_FRIENDS_PATH || 'src/data/friends.json').trim(),
    },
    friendsJsonUrl: (env.FRIENDS_JSON_URL || (site ? `${siteUrl}/friends.json` : '')).trim(),
    siteDomains: splitList(env.SITE_DOMAINS, site ? [site.hostname] : []).map((d) => d.toLowerCase()),
    blockedSuffixes: splitList(env.BLOCKED_DOMAIN_SUFFIXES, DEFAULT_BLOCKED_SUFFIXES).map((d) => d.toLowerCase()),
    allowedSuffixes: splitList(env.ALLOWED_DOMAIN_SUFFIXES, DEFAULT_ALLOWED_SUFFIXES).map((d) => d.toLowerCase()),
    checkIntervalMs: checkIntervalMinutes * 60 * 1000,
  };
}
