import { safeFetch } from './security.mjs';

function decodeXmlEntities(raw) {
  if (!raw) return '';
  const noCdata = String(raw).replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1');
  const decoded = noCdata
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#(\d+);/g, (_, n) => {
      const code = Number(n);
      return Number.isFinite(code) && code > 0 ? String.fromCodePoint(code) : '';
    })
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => {
      const code = Number.parseInt(hex, 16);
      return Number.isFinite(code) && code > 0 ? String.fromCodePoint(code) : '';
    });
  return decoded.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
}

function parseTagAttrs(attrText) {
  const attrs = {};
  for (const m of attrText.matchAll(/([a-zA-Z_:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g)) {
    attrs[m[1].toLowerCase()] = m[2] ?? m[3] ?? m[4] ?? '';
  }
  return attrs;
}

export function discoverRssUrl(html, baseUrl) {
  if (!html || !baseUrl) return null;
  for (const m of html.matchAll(/<link\b([^>]*?)\/?>/gi)) {
    const attrs = parseTagAttrs(m[1]);
    const relTokens = (attrs.rel || '').toLowerCase().split(/\s+/);
    if (!relTokens.includes('alternate')) continue;
    const type = (attrs.type || '').toLowerCase().split(';')[0].trim();
    if (!/^application\/(?:rss\+xml|atom\+xml|feed\+json)$/.test(type)) continue;
    const rawHref = decodeXmlEntities(attrs.href || '');
    if (!rawHref) continue;
    try {
      const resolved = new URL(rawHref, baseUrl);
      if (resolved.protocol === 'https:' || resolved.protocol === 'http:') {
        return resolved.href;
      }
    } catch {}
  }
  return null;
}

function extractTag(block, tagNames) {
  for (const tag of tagNames) {
    const re = new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)<\\/${tag}>`, 'i');
    const match = re.exec(block);
    if (match) return decodeXmlEntities(match[1]);
  }
  return '';
}

function resolveOptionalUrl(raw, baseUrl) {
  if (!raw) return undefined;
  try {
    const u = baseUrl ? new URL(raw, baseUrl) : new URL(raw);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.href : undefined;
  } catch {
    return undefined;
  }
}

export function parseFeed(rawText, contentType = '', baseUrl = '', nowMs = Date.now()) {
  const text = String(rawText || '').replace(/^\uFEFF/, '').trim();
  if (!text) return { ok: false, reason: 'Feed 内容为空' };

  const entries = [];

  if (contentType.toLowerCase().includes('json') || text.startsWith('{')) {
    try {
      const json = JSON.parse(text);
      if (json && Array.isArray(json.items)) {
        for (const item of json.items) {
          if (!item || typeof item !== 'object') continue;
          const dateStr = item.date_published || item.date_modified || '';
          const ts = dateStr ? Date.parse(dateStr) : Number.NaN;
          entries.push({
            title: decodeXmlEntities(item.title || item.summary || ''),
            url: resolveOptionalUrl(item.url || item.external_url || '', baseUrl),
            ts: Number.isFinite(ts) ? ts : null,
          });
        }
        if (entries.length === 0 && !String(json.version || '').includes('jsonfeed')) {
          return { ok: false, reason: 'JSON 中没有文章条目' };
        }
      } else {
        return { ok: false, reason: '不是有效的 JSON Feed' };
      }
    } catch {
      return { ok: false, reason: 'JSON Feed 解析失败' };
    }
  } else {
    const looksLikeXmlFeed = /<(?:rss|feed|rdf:rdf|channel|item|entry)\b/i.test(text);
    if (!looksLikeXmlFeed) {
      return { ok: false, reason: '不是有效的 RSS/Atom 文档' };
    }

    const itemBlocks = [...text.matchAll(/<item\b[^>]*>([\s\S]*?)<\/item>/gi)];
    if (itemBlocks.length > 0) {
      for (const m of itemBlocks) {
        const block = m[1];
        const title = extractTag(block, ['title']);
        const rawLink = extractTag(block, ['link', 'guid']);
        const rawDate = extractTag(block, ['pubDate', 'dc:date', 'published', 'updated', 'date']);
        const ts = rawDate ? Date.parse(rawDate) : Number.NaN;
        entries.push({
          title,
          url: resolveOptionalUrl(rawLink, baseUrl),
          ts: Number.isFinite(ts) ? ts : null,
        });
      }
    } else {
      const entryBlocks = [...text.matchAll(/<entry\b[^>]*>([\s\S]*?)<\/entry>/gi)];
      for (const m of entryBlocks) {
        const block = m[1];
        const title = extractTag(block, ['title']);
        let rawLink = '';
        for (const linkMatch of block.matchAll(/<link\b([^>]*?)\/?>/gi)) {
          const attrs = parseTagAttrs(linkMatch[1]);
          if (!attrs.href) continue;
          if (!attrs.rel || attrs.rel.toLowerCase() === 'alternate') {
            rawLink = decodeXmlEntities(attrs.href);
            break;
          }
          if (!rawLink) rawLink = decodeXmlEntities(attrs.href);
        }
        if (!rawLink) rawLink = extractTag(block, ['id']);
        const rawDate = extractTag(block, ['published', 'updated', 'dc:date']);
        const ts = rawDate ? Date.parse(rawDate) : Number.NaN;
        entries.push({
          title,
          url: resolveOptionalUrl(rawLink, baseUrl),
          ts: Number.isFinite(ts) ? ts : null,
        });
      }
    }

    if (entries.length === 0) {
      // 有空 <channel> / <feed> 但暂无文章也算识别到 Feed
      return { ok: true, latestTitle: undefined, latestUrl: undefined, latestDate: undefined, daysSinceUpdate: null };
    }
  }

  let best = entries[0];
  for (const item of entries) {
    if (item.ts != null && (best.ts == null || item.ts > best.ts)) {
      best = item;
    }
  }

  const latestDate = best?.ts != null ? new Date(best.ts).toISOString() : undefined;
  const daysSinceUpdate =
    best?.ts != null ? Math.max(0, Math.floor((nowMs - best.ts) / 86_400_000)) : null;

  return {
    ok: true,
    ...(best?.title ? { latestTitle: best.title } : {}),
    ...(best?.url ? { latestUrl: best.url } : {}),
    ...(latestDate ? { latestDate } : {}),
    daysSinceUpdate,
  };
}

export async function probeRssFeed(friend, options = {}) {
  const { cachedRssUrl, fetchFn, lookupFn, nowMs = Date.now(), staleDays = 180 } = options;
  const fetchCommon = {
    fetchFn,
    lookupFn,
    requireHttps: false,
  };

  const tryFetchFeed = async (feedUrl) => {
    try {
      const { res, url: finalUrl, buffer } = await safeFetch(feedUrl, {
        ...fetchCommon,
        method: 'GET',
        timeoutMs: 8000,
        maxBytes: 1024 * 1024,
        headers: {
          Accept: 'application/rss+xml, application/atom+xml, application/feed+json, application/xml, text/xml;q=0.9, */*;q=0.8',
        },
      });
      if (!res.ok) {
        return { ok: false, url: feedUrl, reason: `HTTP ${res.status}` };
      }
      const parsed = parseFeed(
        buffer.toString('utf8'),
        res.headers.get('content-type') || '',
        finalUrl,
        nowMs,
      );
      if (!parsed.ok) {
        return { ok: false, url: finalUrl, reason: parsed.reason };
      }
      const status =
        parsed.daysSinceUpdate != null && parsed.daysSinceUpdate > staleDays ? 'stale' : 'ok';
      return {
        ok: true,
        result: {
          status,
          url: finalUrl,
          ...(parsed.latestTitle ? { latestTitle: parsed.latestTitle } : {}),
          ...(parsed.latestUrl ? { latestUrl: parsed.latestUrl } : {}),
          ...(parsed.latestDate ? { latestDate: parsed.latestDate } : {}),
          daysSinceUpdate: parsed.daysSinceUpdate,
        },
      };
    } catch (err) {
      return { ok: false, url: feedUrl, reason: err?.message || '请求失败' };
    }
  };

  if (friend.rss) {
    const attempt = await tryFetchFeed(friend.rss);
    if (attempt.ok) return attempt.result;
    return {
      status: 'error',
      url: friend.rss,
      reason: attempt.reason,
    };
  }

  if (cachedRssUrl) {
    const attempt = await tryFetchFeed(cachedRssUrl);
    if (attempt.ok) return attempt.result;
  }

  // 自动发现：<link rel="alternate"> -> 常见默认路径
  let discoveredUrl = null;
  try {
    const { res, url: homeUrl, buffer } = await safeFetch(friend.url, {
      ...fetchCommon,
      method: 'GET',
      timeoutMs: 8000,
      maxBytes: 256 * 1024,
      headers: {
        Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.8',
      },
    });
    if (res.ok) {
      discoveredUrl = discoverRssUrl(buffer.toString('utf8'), homeUrl);
    }
  } catch {}

  const candidates = [];
  if (discoveredUrl) candidates.push(discoveredUrl);
  try {
    const origin = new URL(friend.url).origin;
    for (const suffix of ['/feed.xml', '/atom.xml', '/rss.xml', '/feed/']) {
      const candidate = `${origin}${suffix}`;
      if (!candidates.includes(candidate)) candidates.push(candidate);
    }
  } catch {}

  for (const candidate of candidates) {
    const attempt = await tryFetchFeed(candidate);
    if (attempt.ok) return attempt.result;
  }

  return null;
}
