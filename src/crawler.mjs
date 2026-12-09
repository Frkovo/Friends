import { GatewayError, safeFetch, sameSiteDomain } from './security.mjs';

const FRIEND_KEYWORDS = [
  'friend',
  'friends',
  'link',
  'links',
  'blogroll',
  'neighbor',
  'neighbors',
  'fellow',
  'flink',
  'flinks',
  'youlian',
  'partner',
  'partners',
];

const GENERIC_PATH_SEGMENTS = new Set(['index', 'html', 'page', 'pages', 'p', 'post', 'posts']);

const STATIC_ROOT_SEGMENTS = new Set([
  'assets',
  '_next',
  '_nuxt',
  '_astro',
  'static',
  'chunks',
  'js',
  'scripts',
  'data',
]);

const IGNORED_EXT_RE =
  /\.(?:css|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot|otf|mp4|mp3|webm|pdf|zip|wasm|map)$/i;

const SERVICE_WORKER_RE = /(?:^|\/)(?:sw|service-worker|workbox[^/]*)\.(?:m?js|cjs)$/i;

const CONFIG_JSON_RE =
  /(?:^|\/)(?:manifest|site\.webmanifest|asset-manifest|package|tsconfig|jsconfig)\.json$|\.webmanifest$/i;

const VENDOR_LIB_RE =
  /(?:^|\/|[_.-])(?:jquery|polyfill|core-js|katex|mathjax|mermaid|echarts|three|prism|highlight|hljs|waline|twikoo|artalk|giscus|utterances|disqus|analytics|gtag|clarity|umami|51la|turnstile|recaptcha|sentry|lottie|swiper|lightbox|fancybox|viewerjs|nprogress|aos|gsap|lodash|moment|dayjs|axios)(?:[._-]|$)|(?:^|\/)hm\.js$/i;

const EMBEDDED_URL_RE =
  /(?:https?:(?:\/\/|\\\/\\\/|\\\\\/\\\\\/|\\u002f\\u002f|\\x2f\\x2f)|(?<![:\w/])\/\/)([a-z0-9.-]{1,253})(?![a-z0-9-]|\.[a-z0-9])/gi;

function hostMatchesDomain(hostname, domains) {
  const host = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  return domains.some((domain) => host === domain || host.endsWith(`.${domain}`));
}

function parseTagAttrs(attrText) {
  const attrs = {};
  for (const m of attrText.matchAll(/([a-zA-Z0-9_:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g)) {
    attrs[m[1].toLowerCase()] = m[2] ?? m[3] ?? m[4] ?? '';
  }
  return attrs;
}

function normalizeUrlKey(rawUrl) {
  try {
    const u = new URL(rawUrl);
    u.hash = '';
    return u.href;
  } catch {
    return String(rawUrl || '').trim();
  }
}

export function matchBacklinkHtml(html, siteDomains = []) {
  const domains = siteDomains.map((d) => d.trim().toLowerCase()).filter(Boolean);
  if (!html || domains.length === 0) return { matched: false };

  const text = String(html);
  const lower = text.toLowerCase();
  if (!domains.some((d) => lower.includes(d))) return { matched: false };

  // 1. 优先匹配 <a href="...">
  for (const match of text.matchAll(/\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'=<>`]+))/gi)) {
    const rawHref = (match[1] ?? match[2] ?? match[3] ?? '').replace(/&amp;/gi, '&').trim();
    if (!rawHref) continue;
    const candidate = rawHref.startsWith('//') ? `https:${rawHref}` : rawHref;
    if (!/^https?:\/\//i.test(candidate)) continue;
    try {
      const parsed = new URL(candidate);
      if (hostMatchesDomain(parsed.hostname, domains)) {
        return { matched: true, matchedDomain: parsed.hostname.toLowerCase(), matchedUrl: parsed.href };
      }
    } catch {}
  }

  // 2. 兜底匹配内嵌文本、JS 字面量与转义 JSON 中的完整 URL
  for (const match of text.matchAll(EMBEDDED_URL_RE)) {
    const host = match[1].toLowerCase();
    if (host.includes('.') && hostMatchesDomain(host, domains)) {
      return { matched: true, matchedDomain: host, matchedUrl: match[0] };
    }
  }

  return { matched: false };
}

export function detectChallengePage(html, res) {
  const cfMitigated = res?.headers?.get?.('cf-mitigated')?.toLowerCase() || '';
  if (cfMitigated === 'challenge') {
    return { blocked: true, reason: 'Cloudflare 人机验证拦截' };
  }

  const text = String(html || '');
  if (!text) return { blocked: false };

  if (
    /cf-browser-verification|\/cdn-cgi\/challenge-platform\/|_cf_chl_opt|<title>\s*Just a moment\.\.\.\s*<\/title>/i.test(
      text,
    )
  ) {
    return { blocked: true, reason: 'Cloudflare 人机验证拦截' };
  }

  if (
    /anubis_challenge|making sure you(?:'|&#39;|&apos;)re not a bot|sl-challenge|acw_sc__v2|__jsl_clearance|btwaf/i.test(
      text,
    )
  ) {
    return { blocked: true, reason: '站点触发了 WAF 或人机验证拦截' };
  }

  return { blocked: false };
}

export function extractMetaRefreshUrl(html, baseUrl) {
  if (!html || !baseUrl) return null;
  const clean = String(html).replace(/<!--[\s\S]*?-->/g, '');
  for (const m of clean.matchAll(/<meta\b([^>]*?)>/gi)) {
    const attrs = parseTagAttrs(m[1]);
    if ((attrs['http-equiv'] || '').toLowerCase() !== 'refresh') continue;
    const content = (attrs.content || '').replace(/&amp;/gi, '&');
    const urlMatch = /(?:^|;)\s*url\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s;]+))/i.exec(content);
    const rawTarget = (urlMatch?.[1] ?? urlMatch?.[2] ?? urlMatch?.[3] ?? '').trim();
    if (!rawTarget) continue;
    try {
      const resolved = new URL(rawTarget, baseUrl);
      if (resolved.protocol === 'https:' || resolved.protocol === 'http:') {
        resolved.hash = '';
        return resolved.href;
      }
    } catch {}
  }
  return null;
}

function isAllowedAssetUrl(assetUrl, siteUrl, pageUrl) {
  try {
    const u = new URL(assetUrl);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return false;
  } catch {
    return false;
  }
  return sameSiteDomain(siteUrl, assetUrl) || sameSiteDomain(pageUrl, assetUrl);
}

function extractPageKeywords(pageUrl, finalUrl) {
  const pageSlugs = [];
  const seen = new Set(FRIEND_KEYWORDS);

  for (const rawUrl of [pageUrl, finalUrl]) {
    if (!rawUrl) continue;
    try {
      const pathname = new URL(rawUrl).pathname;
      for (const seg of pathname.split('/')) {
        if (!seg) continue;
        let decoded = seg;
        try {
          decoded = decodeURIComponent(seg);
        } catch {}
        const cleaned = decoded.replace(/\.(?:html?|php|aspx?)$/i, '').trim().toLowerCase();
        if (cleaned.length < 2 || GENERIC_PATH_SEGMENTS.has(cleaned)) continue;
        if (!seen.has(cleaned)) {
          seen.add(cleaned);
          pageSlugs.push(cleaned);
        }
      }
    } catch {}
  }

  return { pageSlugs, keywords: [...seen] };
}

function shouldIgnoreAssetUrl(parsedUrl) {
  const pathname = parsedUrl.pathname.toLowerCase();
  if (IGNORED_EXT_RE.test(pathname)) return true;
  if (SERVICE_WORKER_RE.test(pathname)) return true;
  if (CONFIG_JSON_RE.test(pathname)) return true;
  const filename = pathname.slice(pathname.lastIndexOf('/') + 1);
  if (VENDOR_LIB_RE.test(pathname) || VENDOR_LIB_RE.test(filename)) return true;
  return false;
}

function scoreAssetCandidate(urlStr, kind, keywords) {
  let score = 0;
  try {
    const u = new URL(urlStr);
    const lowerPath = `${u.pathname}${u.search}`.toLowerCase();
    if (
      keywords.some((kw) => lowerPath.includes(kw)) ||
      lowerPath.includes('/_next/data/') ||
      lowerPath.endsWith('_payload.json')
    ) {
      score += 100;
    }
    if (kind === 'data') {
      score += 60;
    }
    if (
      /(?:^|[/_.-])(?:index|main|app|entry|router|routes|page|pages)(?:[._-]|$)|\/_astro\/|\/_next\/static\/chunks\/pages\/|\/_nuxt\//i.test(
        lowerPath,
      )
    ) {
      score += 30;
    }
    if (
      /(?:^|[/_.-])(?:vendor|vendors|chunk-vendors|framework|runtime|common|polyfills?)(?:[._-]|$)/i.test(
        lowerPath,
      )
    ) {
      score -= 20;
    }
  } catch {}
  return score === 0 ? 10 : score;
}

function resolveBundlerAssetUrl(raw, parentUrl, pageUrl) {
  const clean = String(raw || '')
    .trim()
    .replace(/\\\//g, '/')
    .replace(/&amp;/gi, '&');
  if (!clean || /^(?:data:|javascript:|blob:|#|about:)/i.test(clean) || clean.includes('${')) {
    return null;
  }

  try {
    const parent = new URL(parentUrl);
    const page = new URL(pageUrl);
    let resolved;

    if (/^(?:https?:)?\/\//i.test(clean) || clean.startsWith('/') || clean.startsWith('./') || clean.startsWith('../')) {
      resolved = new URL(clean, parent);
    } else if (clean.includes('/')) {
      const firstSegment = clean.split('/')[0];
      const idx = parent.pathname.indexOf(`/${firstSegment}/`);
      if (idx !== -1) {
        resolved = new URL(parent.pathname.slice(0, idx + 1) + clean, parent.origin);
      } else if (STATIC_ROOT_SEGMENTS.has(firstSegment)) {
        resolved = new URL(`/${clean}`, parent.origin);
      } else {
        resolved = new URL(clean, parent);
      }
    } else {
      const barePath = clean.split('?')[0].split('#')[0].toLowerCase();
      resolved = barePath.endsWith('.json') ? new URL(clean, page) : new URL(clean, parent);
    }

    if (resolved.protocol !== 'https:' && resolved.protocol !== 'http:') return null;
    resolved.hash = '';
    return resolved.href;
  } catch {
    return null;
  }
}

function addCandidate(map, resolvedUrl, kind, { siteUrl, pageUrl, keywords }) {
  if (!resolvedUrl || !isAllowedAssetUrl(resolvedUrl, siteUrl, pageUrl)) return;
  let parsed;
  try {
    parsed = new URL(resolvedUrl);
  } catch {
    return;
  }
  if (shouldIgnoreAssetUrl(parsed)) return;
  const key = normalizeUrlKey(parsed.href);
  const score = scoreAssetCandidate(key, kind, keywords);
  const prev = map.get(key);
  if (!prev || score > prev.score || (score === prev.score && kind === 'data' && prev.kind !== 'data')) {
    map.set(key, { url: key, kind, score });
  }
}

export function extractAssetCandidatesFromJs(jsText, jsUrl, { siteUrl, pageUrl, keywords = FRIEND_KEYWORDS }) {
  const candidates = new Map();
  if (!jsText || !jsUrl) return [];
  const text = String(jsText);
  const kwLower = keywords.map((k) => k.toLowerCase());

  // 1. ES import / dynamic import
  for (const m of text.matchAll(
    /(?:import\s*\(|from\s*|import\s+)["'`]([^"'`\s\\<>]{1,260}\.(?:m?js|cjs)(?:\?[^"'`\s\\<>]{0,120})?)["'`]/gi,
  )) {
    const resolved = resolveBundlerAssetUrl(m[1], jsUrl, pageUrl);
    addCandidate(candidates, resolved, 'script', { siteUrl, pageUrl, keywords: kwLower });
  }

  // 2. 打包器 / 路径前缀明确的 JS 与 JSON 资源字面量
  for (const m of text.matchAll(
    /["'`]((?:https?:(?:\/|\\\/){2}|\/|\.\.?\/|(?:assets|_next|_nuxt|_astro|static|chunks|js|scripts|data|pages)(?:\/|\\\/))[^"'`\s<>]{1,240}\.(?:m?js|json)(?:\?[^"'`\s<>]{0,100})?)["'`]/gi,
  )) {
    const raw = m[1];
    const cleanPath = raw.replace(/\\\//g, '/').split('?')[0].toLowerCase();
    const kind = cleanPath.endsWith('.json') ? 'data' : 'script';
    const resolved = resolveBundlerAssetUrl(raw, jsUrl, pageUrl);
    addCandidate(candidates, resolved, kind, { siteUrl, pageUrl, keywords: kwLower });
  }

  // 3. 含友链关键字的裸文件名（例如 friends.json、Friends-abc.js）
  for (const m of text.matchAll(/["'`]([a-z0-9._-]{1,120}\.(?:m?js|json)(?:\?[^"'`\s<>]{0,80})?)["'`]/gi)) {
    const raw = m[1];
    const lower = raw.toLowerCase();
    if (!kwLower.some((kw) => lower.includes(kw))) continue;
    const kind = lower.split('?')[0].endsWith('.json') ? 'data' : 'script';
    const resolved = resolveBundlerAssetUrl(raw, jsUrl, pageUrl);
    addCandidate(candidates, resolved, kind, { siteUrl, pageUrl, keywords: kwLower });
  }

  // 4. 友链 / 列表接口路径
  for (const m of text.matchAll(
    /["'`]((?:https?:(?:\/|\\\/){2}[a-z0-9.-]{1,120})?(?:\$\{[^}]{1,60}\})?\/(?:api|v[12]|wp-json|data|json|friends?|links?|blogroll|neighbors?)[^"'`\s<>]{0,160})["'`]/gi,
  )) {
    let raw = m[1].replace(/\\\//g, '/');
    let usedOriginFallback = false;
    if (/^\$\{[^}]+\}/.test(raw)) {
      raw = raw.replace(/^\$\{[^}]+\}/, '');
      usedOriginFallback = true;
    }
    if (!raw || raw.includes('{') || raw.includes('}') || raw.includes('*') || /\/:[a-z0-9_]+/i.test(raw)) {
      continue;
    }
    const baseForApi = usedOriginFallback ? new URL(pageUrl).origin : pageUrl;
    const resolved = resolveBundlerAssetUrl(raw, baseForApi, pageUrl);
    if (!resolved) continue;
    try {
      const u = new URL(resolved);
      const pathAndQuery = `${u.pathname}${u.search}`.toLowerCase();
      const lowerPath = u.pathname.toLowerCase();
      const hasApiPrefix = /^\/(?:api|v[12]|wp-json|data|json)(?:\/|$)/i.test(lowerPath);
      const isSingleSegmentRoute = /^\/[^/]+\/?$/.test(lowerPath) && !lowerPath.endsWith('.json') && !u.search;
      if (isSingleSegmentRoute && !hasApiPrefix) {
        continue;
      }
      if (!kwLower.some((kw) => pathAndQuery.includes(kw)) && !lowerPath.endsWith('.json')) {
        continue;
      }
      addCandidate(candidates, resolved, 'data', { siteUrl, pageUrl, keywords: kwLower });
    } catch {}
  }

  // 5. Webpack chunk 名称与哈希映射启发式拼装
  if (kwLower.some((kw) => text.toLowerCase().includes(kw))) {
    const nameMap = new Map();
    const hashMap = new Map();
    for (const m of text.matchAll(
      /(?:[{,]\s*)(?:["']?([a-z0-9_-]{1,24})["']?)\s*:\s*["']([a-z0-9._/-]{1,80})["']/gi,
    )) {
      const id = m[1];
      const val = m[2];
      if (/^[0-9a-f]{8,20}$/i.test(val)) {
        if (!hashMap.has(id)) hashMap.set(id, val);
      } else if (kwLower.some((kw) => val.toLowerCase().includes(kw))) {
        if (!nameMap.has(id)) nameMap.set(id, val);
      }
    }

    let synthesized = 0;
    for (const [id, name] of nameMap) {
      const hash = hashMap.get(id);
      if (!hash) continue;
      for (const suffix of [`.${hash}.chunk.js`, `.${hash}.js`]) {
        if (synthesized >= 4) break;
        const resolved = resolveBundlerAssetUrl(`${name}${suffix}`, jsUrl, pageUrl);
        if (resolved) {
          addCandidate(candidates, resolved, 'script', { siteUrl, pageUrl, keywords: kwLower });
          synthesized += 1;
        }
      }
      if (synthesized >= 4) break;
    }
  }

  return [...candidates.values()].sort((a, b) => b.score - a.score);
}

export function extractAssetCandidatesFromHtml(html, baseUrl, { siteUrl, pageUrl, keywords = FRIEND_KEYWORDS }) {
  const candidates = new Map();
  if (!html || !baseUrl) return [];
  const cleanHtml = String(html).replace(/<!--[\s\S]*?-->/g, '');
  const kwLower = keywords.map((k) => k.toLowerCase());

  let effectiveBase = baseUrl;
  const baseMatch = /<base\b([^>]*?)>/i.exec(cleanHtml);
  if (baseMatch) {
    const baseAttrs = parseTagAttrs(baseMatch[1]);
    if (baseAttrs.href) {
      try {
        const resolvedBase = new URL(baseAttrs.href.replace(/&amp;/gi, '&').trim(), baseUrl);
        if (isAllowedAssetUrl(resolvedBase.href, siteUrl, pageUrl)) {
          effectiveBase = resolvedBase.href;
        }
      } catch {}
    }
  }

  // <script src="..."> 与内联 <script>
  for (const m of cleanHtml.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const attrs = parseTagAttrs(m[1]);
    const body = m[2] || '';
    if (attrs.src) {
      const resolved = resolveBundlerAssetUrl(attrs.src, effectiveBase, pageUrl);
      addCandidate(candidates, resolved, 'script', { siteUrl, pageUrl, keywords: kwLower });
      continue;
    }

    if (attrs.id === '__NEXT_DATA__') {
      try {
        const nextData = JSON.parse(body);
        const buildId = nextData?.buildId;
        if (typeof buildId === 'string' && /^[a-zA-Z0-9._-]{1,128}$/.test(buildId)) {
          const pathname = new URL(pageUrl).pathname;
          const route = pathname === '/' ? '/index' : pathname.replace(/\/+$/, '');
          const nextDataUrl = new URL(`/_next/data/${buildId}${route}.json`, new URL(pageUrl).origin).href;
          addCandidate(candidates, nextDataUrl, 'data', { siteUrl, pageUrl, keywords: kwLower });
        }
      } catch {}
      continue;
    }

    const scriptType = (attrs.type || '').toLowerCase();
    if (scriptType === 'application/ld+json') continue;
    if (body.trim()) {
      for (const sub of extractAssetCandidatesFromJs(body, effectiveBase, { siteUrl, pageUrl, keywords: kwLower })) {
        addCandidate(candidates, sub.url, sub.kind, { siteUrl, pageUrl, keywords: kwLower });
      }
    }
  }

  // <link rel="modulepreload|preload|prefetch" ...>
  for (const m of cleanHtml.matchAll(/<link\b([^>]*?)\/?>/gi)) {
    const attrs = parseTagAttrs(m[1]);
    if (!attrs.href) continue;
    const relTokens = (attrs.rel || '').toLowerCase().split(/\s+/).filter(Boolean);
    const asVal = (attrs.as || '').toLowerCase().trim();
    const hrefPath = attrs.href.split('?')[0].split('#')[0].toLowerCase();

    let kind = null;
    if (relTokens.includes('modulepreload')) {
      kind = 'script';
    } else if (relTokens.includes('preload') || relTokens.includes('prefetch')) {
      if (asVal === 'script' || hrefPath.endsWith('.js') || hrefPath.endsWith('.mjs')) {
        kind = 'script';
      } else if (asVal === 'fetch' || hrefPath.endsWith('.json')) {
        kind = 'data';
      }
    }

    if (kind) {
      const resolved = resolveBundlerAssetUrl(attrs.href, effectiveBase, pageUrl);
      addCandidate(candidates, resolved, kind, { siteUrl, pageUrl, keywords: kwLower });
    }
  }

  // Astro island
  for (const m of cleanHtml.matchAll(/<astro-island\b([^>]*?)>/gi)) {
    const attrs = parseTagAttrs(m[1]);
    if (attrs['component-url']) {
      const resolved = resolveBundlerAssetUrl(attrs['component-url'], effectiveBase, pageUrl);
      addCandidate(candidates, resolved, 'script', { siteUrl, pageUrl, keywords: kwLower });
    }
  }

  // Nuxt 3 payload
  if (cleanHtml.includes('/_nuxt/') && (cleanHtml.includes('__NUXT_DATA__') || cleanHtml.includes('data-nuxt-data'))) {
    try {
      const pagePathname = new URL(pageUrl).pathname.replace(/\/+$/, '');
      const payloadUrl = new URL(`${pagePathname}/_payload.json`, pageUrl).href;
      addCandidate(candidates, payloadUrl, 'data', { siteUrl, pageUrl, keywords: kwLower });
    } catch {}
  }

  // data-* 属性里的 JSON / API 链接
  for (const m of cleanHtml.matchAll(/\bdata-[a-z0-9-]+\s*=\s*(?:"([^"]{2,260})"|'([^']{2,260})')/gi)) {
    const val = (m[1] ?? m[2] ?? '').replace(/&amp;/gi, '&').trim();
    if (!val || val.includes(' ')) continue;
    const lowerVal = val.toLowerCase();
    const pathNoQuery = lowerVal.split('?')[0].split('#')[0];
    const looksLikeData =
      pathNoQuery.endsWith('.json') ||
      lowerVal.startsWith('/api/') ||
      lowerVal.startsWith('/wp-json/') ||
      (val.includes('/') && kwLower.some((kw) => lowerVal.includes(kw)));
    if (!looksLikeData) continue;
    const resolved = resolveBundlerAssetUrl(val, effectiveBase, pageUrl);
    addCandidate(candidates, resolved, 'data', { siteUrl, pageUrl, keywords: kwLower });
  }

  return [...candidates.values()].sort((a, b) => b.score - a.score);
}

export async function inspectBacklink(
  friendsPageUrl,
  siteUrl,
  siteDomains = [],
  options = {},
) {
  const {
    requireSameSitePage = true,
    requireHttps = true,
    totalTimeoutMs = 15_000,
    htmlTimeoutMs = 10_000,
    assetTimeoutMs = 5_000,
    maxAssetRequests = 12,
    maxAssetBytes = 1.5 * 1024 * 1024,
    maxTotalAssetBytes = 6 * 1024 * 1024,
    maxDepth = 2,
    concurrency = 3,
    headers: customHeaders = {},
    fetchFn,
    lookupFn,
  } = options;

  if (requireSameSitePage && !sameSiteDomain(siteUrl, friendsPageUrl)) {
    return {
      ok: false,
      state: 'domain_mismatch',
      reason: '友链页面地址必须与网站主域名一致',
    };
  }

  const deadline = Date.now() + totalTimeoutMs;
  let res;
  let buffer;
  let finalUrl;

  try {
    const fetched = await safeFetch(friendsPageUrl, {
      method: 'GET',
      headers: {
        Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        ...customHeaders,
      },
      timeoutMs: htmlTimeoutMs,
      maxBytes: 2 * 1024 * 1024,
      requireHttps,
      fetchFn,
      lookupFn,
    });
    res = fetched.res;
    buffer = fetched.buffer;
    finalUrl = fetched.url;
  } catch (err) {
    if (err instanceof GatewayError) {
      return {
        ok: false,
        state: 'fetch_error',
        error: err,
        reason: err.message,
      };
    }
    return {
      ok: false,
      state: 'fetch_error',
      reason: err?.message || '访问友链页面超时或连接失败',
    };
  }

  let html = buffer.toString('utf8');

  if ([403, 429, 503].includes(res.status)) {
    const challenge = detectChallengePage(html, res);
    if (challenge.blocked) {
      return {
        ok: false,
        state: 'blocked',
        statusCode: res.status,
        reason: challenge.reason,
      };
    }
  }

  if (!res.ok) {
    return {
      ok: false,
      state: 'fetch_error',
      statusCode: res.status,
      reason: `友链页面返回 HTTP ${res.status}`,
    };
  }

  if (requireSameSitePage && !sameSiteDomain(siteUrl, finalUrl)) {
    return {
      ok: false,
      state: 'domain_mismatch',
      reason: '友链页面重定向到了站外地址',
    };
  }

  const directMatch = matchBacklinkHtml(html, siteDomains);
  if (directMatch.matched) {
    return {
      ok: true,
      state: 'ok',
      checkedUrl: finalUrl,
      matchedDomain: directMatch.matchedDomain,
      matchedUrl: directMatch.matchedUrl,
      matchedVia: 'html',
      matchedSourceUrl: finalUrl,
      inspectedAssets: 0,
    };
  }

  const challenge = detectChallengePage(html, res);
  if (challenge.blocked) {
    return {
      ok: false,
      state: 'blocked',
      statusCode: res.status,
      reason: challenge.reason,
    };
  }

  const metaRefreshUrl = extractMetaRefreshUrl(html, finalUrl);
  if (
    metaRefreshUrl &&
    isAllowedAssetUrl(metaRefreshUrl, siteUrl, finalUrl) &&
    normalizeUrlKey(metaRefreshUrl) !== normalizeUrlKey(finalUrl)
  ) {
    const remainingMs = deadline - Date.now();
    if (remainingMs > 500) {
      try {
        const refreshed = await safeFetch(metaRefreshUrl, {
          method: 'GET',
          headers: {
            Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            ...customHeaders,
          },
          timeoutMs: Math.min(htmlTimeoutMs, remainingMs),
          maxBytes: 2 * 1024 * 1024,
          requireHttps,
          fetchFn,
          lookupFn,
        });
        if (refreshed.res.ok) {
          if (requireSameSitePage && !sameSiteDomain(siteUrl, refreshed.url)) {
            return {
              ok: false,
              state: 'domain_mismatch',
              reason: '友链页面重定向到了站外地址',
            };
          }
          res = refreshed.res;
          finalUrl = refreshed.url;
          html = refreshed.buffer.toString('utf8');

          const refreshMatch = matchBacklinkHtml(html, siteDomains);
          if (refreshMatch.matched) {
            return {
              ok: true,
              state: 'ok',
              checkedUrl: finalUrl,
              matchedDomain: refreshMatch.matchedDomain,
              matchedUrl: refreshMatch.matchedUrl,
              matchedVia: 'html',
              matchedSourceUrl: finalUrl,
              inspectedAssets: 0,
            };
          }

          const refreshChallenge = detectChallengePage(html, res);
          if (refreshChallenge.blocked) {
            return {
              ok: false,
              state: 'blocked',
              statusCode: res.status,
              reason: refreshChallenge.reason,
            };
          }
        }
      } catch {}
    }
  }

  const { keywords } = extractPageKeywords(friendsPageUrl, finalUrl);
  const visited = new Set([normalizeUrlKey(finalUrl), normalizeUrlKey(friendsPageUrl)]);
  const queue = [];

  const enqueue = (items, depth) => {
    for (const item of items) {
      const key = normalizeUrlKey(item.url);
      if (visited.has(key)) continue;
      visited.add(key);
      queue.push({ url: key, kind: item.kind, depth, score: item.score });
    }
  };

  enqueue(extractAssetCandidatesFromHtml(html, finalUrl, { siteUrl, pageUrl: finalUrl, keywords }), 1);

  let matchedResult = null;
  let fetchedCount = 0;
  let totalAssetBytes = 0;
  let activeWorkers = 0;
  const crawlAbort = new AbortController();
  const waiters = [];
  const notifyAll = () => {
    while (waiters.length > 0) {
      const wake = waiters.shift();
      wake();
    }
  };

  const popHighest = () => {
    if (queue.length === 0) return null;
    let bestIdx = 0;
    for (let i = 1; i < queue.length; i++) {
      if (queue[i].score > queue[bestIdx].score) bestIdx = i;
    }
    return queue.splice(bestIdx, 1)[0];
  };

  const workerCount = Math.max(1, Math.min(concurrency, maxAssetRequests));
  const workers = Array.from({ length: workerCount }, async () => {
    while (true) {
      if (
        matchedResult ||
        fetchedCount >= maxAssetRequests ||
        totalAssetBytes >= maxTotalAssetBytes ||
        Date.now() >= deadline
      ) {
        notifyAll();
        break;
      }

      const candidate = popHighest();
      if (!candidate) {
        if (activeWorkers === 0) {
          notifyAll();
          break;
        }
        await new Promise((resolve) => waiters.push(resolve));
        continue;
      }

      const remainingMs = deadline - Date.now();
      const remainingBytes = maxTotalAssetBytes - totalAssetBytes;
      if (remainingMs <= 0 || remainingBytes <= 0) {
        notifyAll();
        break;
      }

      fetchedCount += 1;
      activeWorkers += 1;

      try {
        const fetchedAsset = await safeFetch(candidate.url, {
          method: 'GET',
          headers: {
            Accept:
              candidate.kind === 'data'
                ? 'application/json, text/plain;q=0.9, */*;q=0.8'
                : 'application/javascript, text/javascript, application/json, text/plain;q=0.9, */*;q=0.8',
            ...customHeaders,
          },
          timeoutMs: Math.min(assetTimeoutMs, remainingMs),
          maxBytes: Math.min(maxAssetBytes, remainingBytes),
          requireHttps,
          signal: crawlAbort.signal,
          fetchFn,
          lookupFn,
        });

        if (matchedResult) continue;
        if (!fetchedAsset.res.ok) continue;
        if (!isAllowedAssetUrl(fetchedAsset.url, siteUrl, finalUrl)) continue;

        totalAssetBytes += fetchedAsset.buffer.byteLength;
        const contentType = (fetchedAsset.res.headers.get('content-type') || '').toLowerCase();
        if (/^(?:image|video|audio|font)\/|text\/css|application\/wasm/i.test(contentType)) continue;
        if (contentType.includes('text/html')) continue;

        const text = fetchedAsset.buffer.toString('utf8');
        const hit = matchBacklinkHtml(text, siteDomains);
        if (hit.matched) {
          matchedResult = {
            ok: true,
            state: 'ok',
            checkedUrl: finalUrl,
            matchedDomain: hit.matchedDomain,
            matchedUrl: hit.matchedUrl,
            matchedVia: candidate.kind === 'data' || contentType.includes('json') ? 'data' : 'script',
            matchedSourceUrl: fetchedAsset.url,
            inspectedAssets: fetchedCount,
          };
          crawlAbort.abort();
          continue;
        }

        if (candidate.depth < maxDepth && candidate.kind === 'script' && !contentType.includes('json')) {
          const nextCandidates = extractAssetCandidatesFromJs(text, fetchedAsset.url, {
            siteUrl,
            pageUrl: finalUrl,
            keywords,
          });
          enqueue(nextCandidates, candidate.depth + 1);
        }
      } catch {
        // 忽略单个资源的超时、404、超大体积或中止错误
      } finally {
        activeWorkers -= 1;
        notifyAll();
      }
    }
  });

  await Promise.all(workers);

  if (matchedResult) return matchedResult;

  return {
    ok: false,
    state: 'not_found',
    checkedUrl: finalUrl,
    hasAnchors: /<a\s/i.test(html),
    inspectedAssets: fetchedCount,
  };
}

export async function checkBacklink(friendsPageUrl, siteUrl, siteDomains, fetchOpts = {}) {
  const result = await inspectBacklink(friendsPageUrl, siteUrl, siteDomains, {
    requireSameSitePage: true,
    requireHttps: true,
    ...fetchOpts,
  });

  if (result.state === 'ok') {
    return {
      passed: true,
      checkedUrl: result.checkedUrl,
      matchedDomain: result.matchedDomain,
      matchedUrl: result.matchedUrl,
      matchedVia: result.matchedVia,
      matchedSourceUrl: result.matchedSourceUrl,
      inspectedAssets: result.inspectedAssets,
    };
  }

  if (result.state === 'domain_mismatch') {
    throw new GatewayError(400, result.reason, 'DOMAIN_MISMATCH');
  }

  if (result.state === 'blocked') {
    throw new GatewayError(
      422,
      '友链页面触发了防爬或人机验证拦截，自动抓取无法绕过，请切换为「人工审核」',
      'BACKLINK_BLOCKED',
    );
  }

  if (result.state === 'fetch_error') {
    if (result.error instanceof GatewayError) throw result.error;
    if (result.statusCode) {
      throw new GatewayError(
        422,
        `友链页面返回 HTTP ${result.statusCode}，无法完成自动抓取，可切换为「人工审核」`,
        'BACKLINK_FETCH_FAILED',
      );
    }
    throw new GatewayError(
      422,
      '访问友链页面超时或连接失败，请确认链接可公网访问，或切换为「人工审核」',
      'BACKLINK_FETCH_FAILED',
    );
  }

  const message =
    result.inspectedAssets > 0
      ? '未在友链页面及其引用的 JS/数据资源中检测到本站链接；若列表来自外部接口或复杂动态逻辑，请切换为「人工审核」'
      : '未在友链页面检测到本站链接；若页面由前端 JS 动态渲染或存在拦截，请切换为「人工审核」';
  throw new GatewayError(422, message, 'BACKLINK_NOT_FOUND');
}
