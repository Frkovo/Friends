import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { loadConfig } from '../src/config.mjs';
import { checkBacklink, matchBacklinkHtml } from '../src/crawler.mjs';
import { checkSiteDomain } from '../src/domains.mjs';
import { createFriendEditPr, createFriendPr, slugifyHost } from '../src/github.mjs';
import { classifyProbeResult } from '../src/liveness.mjs';
import { OtpStore } from '../src/otp.mjs';
import { discoverRssUrl, parseFeed } from '../src/rss.mjs';
import {
  GatewayError,
  RateLimiter,
  assertSafeHttpUrl,
  formatWaitSeconds,
  hashFriendEmail,
  isPrivateIp,
  normalizeSiteUrl,
  safeEqualHex,
  safeFetch,
  sameSiteDomain,
} from '../src/security.mjs';
import { createGatewayServer } from '../src/server.mjs';

test('SSRF: isPrivateIp blocks private, loopback, metadata and mapped IPv6 ranges', () => {
  for (const ip of [
    '127.0.0.1',
    '10.0.0.1',
    '172.16.5.4',
    '192.168.1.10',
    '169.254.169.254',
    '100.64.0.5',
    '0.0.0.0',
    '::1',
    '::',
    'fe80::1',
    'fc00::1',
    'fd12:3456::1',
    '::ffff:127.0.0.1',
    '::ffff:7f00:1',
    '0:0:0:0:0:ffff:a9fe:a9fe',
  ]) {
    assert.equal(isPrivateIp(ip), true, `expected ${ip} to be blocked`);
  }

  for (const ip of ['1.1.1.1', '8.8.8.8', '93.184.216.34', '2606:4700:4700::1111']) {
    assert.equal(isPrivateIp(ip), false, `expected ${ip} to be public`);
  }
});

test('SSRF: assertSafeHttpUrl & safeFetch block unsafe ports, private DNS and redirects to loopback', async () => {
  const publicLookup = async () => [{ address: '93.184.216.34', family: 4 }];
  const privateLookup = async () => [{ address: '127.0.0.1', family: 4 }];

  await assert.rejects(() => assertSafeHttpUrl('http://example.com', { lookupFn: publicLookup }));
  await assert.rejects(() => assertSafeHttpUrl('https://example.com:8443', { lookupFn: publicLookup }));
  await assert.rejects(() => assertSafeHttpUrl('https://localhost/a', { lookupFn: publicLookup }));
  await assert.rejects(() => assertSafeHttpUrl('https://user:pass@example.com/', { lookupFn: publicLookup }));
  await assert.rejects(() => assertSafeHttpUrl('https://evil.example/', { lookupFn: privateLookup }));

  const valid = await assertSafeHttpUrl('https://example.com/friends', { lookupFn: publicLookup });
  assert.equal(valid.hostname, 'example.com');

  await assert.rejects(
    () =>
      safeFetch('https://example.com/start', {
        lookupFn: publicLookup,
        fetchFn: async () =>
          new Response(null, {
            status: 302,
            headers: { location: 'https://127.0.0.1/admin' },
          }),
      }),
    /私有或保留 IP/,
  );
});

test('OTP: issue cooldown, single-use verify and max attempts', () => {
  const store = new OtpStore('test-secret', { ttlMs: 60_000, cooldownMs: 60_000, maxAttempts: 3 });
  const t0 = 1_000_000;
  const { code } = store.issue('Alice@Example.com', t0);
  assert.match(code, /^\d{6}$/);

  assert.throws(() => store.issue('alice@example.com', t0 + 10_000), /发送过于频繁/);
  assert.throws(() => store.verify('alice@example.com', '000000', t0 + 10_000), /不正确/);
  assert.equal(store.verify('alice@example.com', code, t0 + 11_000), true);
  assert.throws(() => store.verify('alice@example.com', code, t0 + 12_000), /先获取邮箱验证码/);

  const second = store.issue('bob@example.com', t0);
  assert.throws(() => store.verify('bob@example.com', '000000', t0 + 1000));
  assert.throws(() => store.verify('bob@example.com', '000000', t0 + 2000));
  assert.throws(() => store.verify('bob@example.com', '000000', t0 + 3000), /次数过多/);
  assert.throws(() => store.verify('bob@example.com', second.code, t0 + 4000), /先获取邮箱验证码/);
});

test('RateLimiter check/record separation and wait-time formatting', () => {
  assert.equal(formatWaitSeconds(0), '1 秒');
  assert.equal(formatWaitSeconds(45), '45 秒');
  assert.equal(formatWaitSeconds(120), '2 分钟');
  assert.equal(formatWaitSeconds(125), '2 分 5 秒');

  const limiter = new RateLimiter();
  const t0 = 1_000_000;
  // check does not consume quota
  for (let i = 0; i < 5; i++) {
    assert.equal(limiter.check('pr:ip', 2, 10_000, t0 + i * 100).allowed, true);
  }
  limiter.record('pr:ip', 10_000, t0);
  limiter.record('pr:ip', 10_000, t0 + 1000);
  const blocked = limiter.check('pr:ip', 2, 10_000, t0 + 2500);
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.retryAfterSec, 8);
  assert.equal(limiter.check('pr:ip', 2, 10_000, t0 + 10_001).allowed, true);
});

test('Domains, URL normalization and backlink HTML matching', () => {
  assert.equal(sameSiteDomain('https://example.com', 'https://www.example.com/friends'), true);
  assert.equal(sameSiteDomain('https://example.com', 'https://links.example.com/'), true);
  assert.equal(sameSiteDomain('https://alice.github.io', 'https://bob.github.io/links'), false);
  assert.equal(normalizeSiteUrl('https://www.PureSys.net/'), 'https://www.puresys.net');

  assert.equal(
    matchBacklinkHtml('<a href="https://www.frkovo.uk/">Frk</a>', ['frkovo.uk', 'frkovo.cn']).matched,
    true,
  );
  assert.equal(
    matchBacklinkHtml('<a href="https://frkovo.cn/posts/">Frk</a>', ['frkovo.uk', 'frkovo.cn']).matched,
    true,
  );
  assert.equal(
    matchBacklinkHtml('<a href="https://notfrkovo.uk/">Fake</a>', ['frkovo.uk', 'frkovo.cn']).matched,
    false,
  );
  assert.equal(
    matchBacklinkHtml('const link = "https:\\/\\/www.frkovo.uk\\/";', ['frkovo.uk', 'frkovo.cn']).matched,
    true,
  );
  assert.equal(
    matchBacklinkHtml('const link = "https:\\\\/\\\\/frkovo.cn\\\\/friends";', ['frkovo.uk', 'frkovo.cn']).matched,
    true,
  );
  assert.equal(
    matchBacklinkHtml('const u = "https:\\u002F\\u002Fwww.frkovo.cn\\u002f";', ['frkovo.uk', 'frkovo.cn']).matched,
    true,
  );
  assert.equal(
    matchBacklinkHtml('const x = "https:\\x2f\\x2fwww.frkovo.uk";', ['frkovo.uk', 'frkovo.cn']).matched,
    true,
  );
  assert.equal(
    matchBacklinkHtml('<astro-island props="{&quot;href&quot;:&quot;https://www.frkovo.uk/&quot;}"></astro-island>', ['frkovo.uk', 'frkovo.cn']).matched,
    true,
  );
  assert.equal(
    matchBacklinkHtml('const url = `https://www.frkovo.cn/friends`;', ['frkovo.uk', 'frkovo.cn']).matched,
    true,
  );
  assert.equal(
    matchBacklinkHtml('{"url":"https:\\/\\/frkovo.uk"}', ['frkovo.uk', 'frkovo.cn']).matched,
    true,
  );
  assert.equal(
    matchBacklinkHtml('const bad = "https://frkovo.uk.evil.com/";', ['frkovo.uk', 'frkovo.cn']).matched,
    false,
  );
  assert.equal(
    matchBacklinkHtml('const bad = "https://frkovo.uk-fake.com/";', ['frkovo.uk', 'frkovo.cn']).matched,
    false,
  );
  assert.equal(
    matchBacklinkHtml('const bad = "ftp://www.frkovo.uk/";', ['frkovo.uk', 'frkovo.cn']).matched,
    false,
  );
  assert.equal(
    slugifyHost('https://www.example.com/', new Set(['example-com'])),
    'example-com-2',
  );
});

test('Crawler: inspects same-site JS chunks, API/JSON data, frameworks, isolation and challenges', async () => {
  const publicLookup = async () => [{ address: '93.184.216.34', family: 4 }];
  const makeRouteFetch = (routes) => {
    const requested = [];
    const fetchFn = async (rawUrl) => {
      requested.push(rawUrl);
      const entry = routes[rawUrl];
      if (!entry) return new Response('Not Found', { status: 404, headers: { 'Content-Type': 'text/plain' } });
      if (typeof entry === 'function') return entry(rawUrl);
      return new Response(entry.body ?? '', {
        status: entry.status ?? 200,
        headers: { 'Content-Type': entry.contentType ?? 'text/html; charset=utf-8', ...(entry.headers || {}) },
      });
    };
    return { fetchFn, requested };
  };

  // 1. Direct HTML match: 1 fetch, matchedVia = 'html'
  {
    const { fetchFn, requested } = makeRouteFetch({
      'https://blog.example/friends': {
        body: '<html><body><a href="https://www.frkovo.uk/">Frk</a></body></html>',
      },
    });
    const res = await checkBacklink('https://blog.example/friends', 'https://blog.example/', ['frkovo.uk', 'frkovo.cn'], {
      fetchFn,
      lookupFn: publicLookup,
    });
    assert.equal(res.passed, true);
    assert.equal(res.matchedVia, 'html');
    assert.equal(res.inspectedAssets, 0);
    assert.equal(requested.length, 1);
  }

  // 2. Depth-1 SPA <script type="module" src="/assets/index.js"> match
  {
    const { fetchFn } = makeRouteFetch({
      'https://spa.example/friends': {
        body: '<!doctype html><html><head><script type="module" src="/assets/index.js"></script></head><body><div id="app"></div></body></html>',
      },
      'https://spa.example/assets/index.js': {
        contentType: 'application/javascript',
        body: 'const links=[{name:"Frk",url:"https://www.frkovo.uk/"}];export default links;',
      },
    });
    const res = await checkBacklink('https://spa.example/friends', 'https://spa.example/', ['frkovo.uk', 'frkovo.cn'], {
      fetchFn,
      lookupFn: publicLookup,
    });
    assert.equal(res.passed, true);
    assert.equal(res.matchedVia, 'script');
    assert.equal(res.matchedSourceUrl, 'https://spa.example/assets/index.js');
  }

  // 3. Depth-2 Vite lazy route chunk match (both bare "assets/Friends-abc.js" and import("./Friends-abc.js"))
  {
    const { fetchFn, requested } = makeRouteFetch({
      'https://vite.example/friends': {
        body: '<html><head><script type="module" src="/assets/index-111.js"></script></head><body><div id="root"></div></body></html>',
      },
      'https://vite.example/assets/index-111.js': {
        contentType: 'application/javascript',
        body: 'const deps=["assets/Friends-abc.js"];const load=()=>import("./Friends-abc.js");',
      },
      'https://vite.example/assets/Friends-abc.js': {
        contentType: 'application/javascript',
        body: 'export const friends=[{name:"Frk",href:"https:\\/\\/www.frkovo.cn\\/"}];',
      },
    });
    const res = await checkBacklink('https://vite.example/friends', 'https://vite.example/', ['frkovo.uk', 'frkovo.cn'], {
      fetchFn,
      lookupFn: publicLookup,
    });
    assert.equal(res.passed, true);
    assert.equal(res.matchedVia, 'script');
    assert.equal(res.matchedDomain, 'www.frkovo.cn');
    assert.equal(res.matchedSourceUrl, 'https://vite.example/assets/Friends-abc.js');
    assert.equal(requested.includes('https://vite.example/assets/assets/Friends-abc.js'), false);
  }

  // 4. Candidate priority ordering under tight maxAssetRequests budget
  {
    const { fetchFn, requested } = makeRouteFetch({
      'https://prio.example/friends': {
        body: [
          '<html><head>',
          '<script src="/assets/vendor-1.js"></script>',
          '<script src="/assets/vendor-2.js"></script>',
          '<script src="/assets/about-1.js"></script>',
          '<script src="/assets/archive-2.js"></script>',
          '<script src="/assets/friends-chunk.js"></script>',
          '</head><body></body></html>',
        ].join(''),
      },
      'https://prio.example/assets/friends-chunk.js': {
        contentType: 'application/javascript',
        body: 'const f="https://www.frkovo.uk/";',
      },
    });
    const res = await checkBacklink('https://prio.example/friends', 'https://prio.example/', ['frkovo.uk', 'frkovo.cn'], {
      fetchFn,
      lookupFn: publicLookup,
      maxAssetRequests: 3,
      concurrency: 1,
    });
    assert.equal(res.passed, true);
    assert.equal(requested[1], 'https://prio.example/assets/friends-chunk.js');
  }

  // 5. JSON / API endpoint discovery from JS
  {
    const { fetchFn } = makeRouteFetch({
      'https://api.example/friends': {
        body: '<html><head><script src="/app.js"></script></head><body></body></html>',
      },
      'https://api.example/app.js': {
        contentType: 'application/javascript',
        body: 'async function load(){return fetch("/api/v2/links").then(r=>r.json())}',
      },
      'https://api.example/api/v2/links': {
        contentType: 'application/json',
        body: JSON.stringify([{ name: 'Frk', url: 'https://www.frkovo.uk/' }]),
      },
    });
    const res = await checkBacklink('https://api.example/friends', 'https://api.example/', ['frkovo.uk', 'frkovo.cn'], {
      fetchFn,
      lookupFn: publicLookup,
    });
    assert.equal(res.passed, true);
    assert.equal(res.matchedVia, 'data');
    assert.equal(res.matchedSourceUrl, 'https://api.example/api/v2/links');
  }

  // 6. Next.js __NEXT_DATA__ buildId JSON fallback
  {
    const { fetchFn } = makeRouteFetch({
      'https://next.example/friends': {
        body: '<html><body><div id="__next"></div><script id="__NEXT_DATA__" type="application/json">{"buildId":"build-999","page":"/friends"}</script></body></html>',
      },
      'https://next.example/_next/data/build-999/friends.json': {
        contentType: 'application/json',
        body: JSON.stringify({ pageProps: { friends: [{ url: 'https://www.frkovo.cn/' }] } }),
      },
    });
    const res = await checkBacklink('https://next.example/friends', 'https://next.example/', ['frkovo.uk', 'frkovo.cn'], {
      fetchFn,
      lookupFn: publicLookup,
    });
    assert.equal(res.passed, true);
    assert.equal(res.matchedVia, 'data');
    assert.equal(res.matchedSourceUrl, 'https://next.example/_next/data/build-999/friends.json');
  }

  // 7. Astro <astro-island component-url="..."> match
  {
    const { fetchFn } = makeRouteFetch({
      'https://astro.example/friends': {
        body: '<html><body><astro-island uid="x" component-url="/_astro/FriendsGrid.1234.js"></astro-island></body></html>',
      },
      'https://astro.example/_astro/FriendsGrid.1234.js': {
        contentType: 'application/javascript',
        body: 'const items=["https://www.frkovo.uk/"];',
      },
    });
    const res = await checkBacklink('https://astro.example/friends', 'https://astro.example/', ['frkovo.uk', 'frkovo.cn'], {
      fetchFn,
      lookupFn: publicLookup,
    });
    assert.equal(res.passed, true);
    assert.equal(res.matchedVia, 'script');
    assert.equal(res.matchedSourceUrl, 'https://astro.example/_astro/FriendsGrid.1234.js');
  }

  // 8. Strict same-site isolation: off-site script must NOT be fetched
  {
    const { fetchFn, requested } = makeRouteFetch({
      'https://iso.example/friends': {
        body: '<html><head><script src="https://other-site.example/friends.js"></script></head><body><a href="https://example.org">x</a></body></html>',
      },
      'https://other-site.example/friends.js': {
        contentType: 'application/javascript',
        body: 'const link="https://www.frkovo.uk/";',
      },
    });
    await assert.rejects(
      () => checkBacklink('https://iso.example/friends', 'https://iso.example/', ['frkovo.uk', 'frkovo.cn'], {
        fetchFn,
        lookupFn: publicLookup,
      }),
      (err) => err.code === 'BACKLINK_NOT_FOUND',
    );
    assert.equal(requested.some((u) => u.includes('other-site.example')), false);
  }

  // 9. Off-site redirect on HTML page is rejected with DOMAIN_MISMATCH
  {
    const fetchFn = async (rawUrl) => {
      if (rawUrl === 'https://redir.example/friends') {
        return new Response(null, { status: 302, headers: { location: 'https://external.example/links' } });
      }
      return new Response('<a href="https://www.frkovo.uk/">Frk</a>', { status: 200, headers: { 'Content-Type': 'text/html' } });
    };
    await assert.rejects(
      () => checkBacklink('https://redir.example/friends', 'https://redir.example/', ['frkovo.uk', 'frkovo.cn'], {
        fetchFn,
        lookupFn: publicLookup,
      }),
      (err) => err.code === 'DOMAIN_MISMATCH',
    );
  }

  // 10. Cloudflare / WAF challenge page throws BACKLINK_BLOCKED immediately without fetching challenge scripts
  {
    const { fetchFn, requested } = makeRouteFetch({
      'https://cf.example/friends': {
        status: 403,
        headers: { 'cf-mitigated': 'challenge' },
        body: '<html><head><title>Just a moment...</title><script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script></head></html>',
      },
    });
    await assert.rejects(
      () => checkBacklink('https://cf.example/friends', 'https://cf.example/', ['frkovo.uk', 'frkovo.cn'], {
        fetchFn,
        lookupFn: publicLookup,
      }),
      (err) => err.code === 'BACKLINK_BLOCKED' && err.status === 422,
    );
    assert.equal(requested.length, 1);
  }

  // 11. Request budget enforcement & SPA 200-OK text/html fallback non-recursion
  {
    const { fetchFn, requested } = makeRouteFetch({
      'https://budget.example/friends': {
        body: '<html><head><script src="/assets/shell.js"></script><script src="/assets/a.js"></script><script src="/assets/b.js"></script><script src="/assets/c.js"></script></head><body></body></html>',
      },
      'https://budget.example/assets/shell.js': {
        contentType: 'text/html; charset=utf-8',
        body: '<html><head><script src="/assets/never-fetched.js"></script></head></html>',
      },
      'https://budget.example/assets/a.js': { contentType: 'application/javascript', body: 'console.log(1);' },
      'https://budget.example/assets/b.js': { contentType: 'application/javascript', body: 'console.log(2);' },
      'https://budget.example/assets/c.js': { contentType: 'application/javascript', body: 'console.log(3);' },
    });
    await assert.rejects(
      () => checkBacklink('https://budget.example/friends', 'https://budget.example/', ['frkovo.uk', 'frkovo.cn'], {
        fetchFn,
        lookupFn: publicLookup,
        maxAssetRequests: 2,
        concurrency: 1,
      }),
      (err) => err.code === 'BACKLINK_NOT_FOUND',
    );
    assert.equal(requested.length, 3); // 1 HTML + max 2 assets
    assert.equal(requested.includes('https://budget.example/assets/never-fetched.js'), false);
  }

  // 12. createFriendPr PR body includes 命中资源 when matched via script/data
  {
    const friendsJson = { active: [], inactive: [] };
    const calls = [];
    const fetchFn = async (url, init = {}) => {
      const p = new URL(url).pathname;
      const body = init.body ? JSON.parse(init.body) : null;
      calls.push({ p, body });
      const ok = (data) => new Response(JSON.stringify(data), { status: 200 });
      if (p.endsWith('/pulls') && !init.method) return ok([]);
      if (p.includes('/branches/')) return ok({ commit: { sha: 'c0', commit: { tree: { sha: 't0' } } } });
      if (p.includes('/contents/src/data/friends.json')) {
        return ok({ content: Buffer.from(JSON.stringify(friendsJson)).toString('base64') });
      }
      if (p.endsWith('/git/blobs')) return ok({ sha: `blob${calls.length}` });
      if (p.endsWith('/git/trees')) return ok({ sha: 'tree1' });
      if (p.endsWith('/git/commits')) return ok({ sha: 'commit1' });
      if (p.endsWith('/git/refs')) return ok({});
      if (p.endsWith('/pulls')) return ok({ html_url: 'https://github.com/x/y/pull/8', number: 8 });
      return new Response('{}', { status: 404 });
    };
    const config = loadConfig({ GITHUB_TOKEN: 't', GITHUB_OWNER: 'x', GITHUB_REPO: 'y', OTP_SECRET: 's' });
    await createFriendPr(
      config,
      {
        name: 'SPA Blog',
        url: 'https://spa-pr.example/',
        avatar: 'https://spa-pr.example/avatar.png',
        friendsPage: 'https://spa-pr.example/friends',
        description: 'SPA blog',
        verifyMethod: 'crawl',
        email: 'owner@spa-pr.example',
        emailHash: hashFriendEmail('s', 'owner@spa-pr.example'),
        backlinkResult: {
          passed: true,
          checkedUrl: 'https://spa-pr.example/friends',
          matchedDomain: 'www.frkovo.uk',
          matchedVia: 'script',
          matchedSourceUrl: 'https://spa-pr.example/assets/Friends-abc.js',
        },
      },
      { fetchFn },
    );
    const prBody = calls.at(-1).body.body;
    assert.match(prBody, /命中资源：https:\/\/spa-pr\.example\/assets\/Friends-abc\.js（JS 资源）/);
  }
});

test('Liveness classification and direct image URL PRs', async () => {
  assert.equal(classifyProbeResult({ ok: true, statusCode: 200, latencyMs: 120 }).status, 'online');
  assert.equal(classifyProbeResult({ ok: true, statusCode: 200, latencyMs: 5200 }).status, 'warn');
  assert.equal(classifyProbeResult({ ok: false, statusCode: 403, latencyMs: 80 }).status, 'warn');
  assert.equal(
    classifyProbeResult({
      ok: false,
      statusCode: 503,
      latencyMs: 80,
      headers: new Headers({ 'cf-ray': 'abc' }),
    }).status,
    'warn',
  );
  assert.equal(classifyProbeResult({ ok: false, statusCode: 404, latencyMs: 80 }).status, 'offline');
  assert.equal(classifyProbeResult({ error: '请求超时' }).status, 'offline');

  const friendsJson = { active: [], inactive: [] };
  const calls = [];
  const fetchFn = async (url, init = {}) => {
    const p = new URL(url).pathname;
    const body = init.body ? JSON.parse(init.body) : null;
    calls.push({ p, method: init.method || 'GET', body });
    const ok = (data) => new Response(JSON.stringify(data), { status: 200 });
    if (p.endsWith('/pulls') && !init.method) return ok([]);
    if (p.includes('/branches/')) return ok({ commit: { sha: 'c0', commit: { tree: { sha: 't0' } } } });
    if (p.includes('/contents/blog/data/friend%20links.json')) {
      return ok({ content: Buffer.from(JSON.stringify(friendsJson)).toString('base64') });
    }
    if (p.endsWith('/git/blobs')) return ok({ sha: `blob${calls.length}` });
    if (p.endsWith('/git/trees')) return ok({ sha: 'tree1' });
    if (p.endsWith('/git/commits')) return ok({ sha: 'commit1' });
    if (p.endsWith('/git/refs')) return ok({});
    if (p.endsWith('/pulls')) return ok({ html_url: 'https://github.com/x/y/pull/5', number: 5 });
    return new Response('{}', { status: 404 });
  };
  const config = loadConfig({
    GITHUB_TOKEN: 't', GITHUB_OWNER: 'x', GITHUB_REPO: 'y', OTP_SECRET: 's', GITHUB_FRIENDS_PATH: 'blog/data/friend links.json',
  });
  const emailHash = hashFriendEmail('s', 'owner@example.com');
  const pr = await createFriendPr(
    config,
    {
      name: 'Direct Img',
      url: 'https://example.com/',
      avatar: 'https://example.com/avatar.svg',
      banner: 'https://example.com/banner.png',
      description: 'hello',
      verifyMethod: 'manual',
      email: 'owner@example.com',
      emailHash,
    },
    { fetchFn },
  );
  assert.equal(pr.entry.avatar, 'https://example.com/avatar.svg');
  assert.equal(pr.entry.banner, 'https://example.com/banner.png');
  assert.equal(pr.entry.emailHash, emailHash);
  const tree = calls.find((c) => c.p.endsWith('/git/trees')).body.tree;
  assert.deepEqual(
    tree.map((e) => e.path),
    ['blog/data/friend links.json'],
    '申请 PR 只修改 friends.json，不托管图片',
  );
  const body = calls.find((c) => c.p.endsWith('/pulls') && c.method === 'POST').body.body;
  assert.doesNotMatch(body, /owner@example\.com/);
});

test('Edit PR: verifies reserved email hash, rewrites entry and cleans up replaced local images', async () => {
  const ownerHash = hashFriendEmail('s', 'Owner@a.com');
  const friendsJson = {
    active: [
      {
        name: 'A',
        url: 'https://a.com/',
        description: 'a',
        avatar: '/images/friends/a.webp',
        banner: '/images/friends/a-banner.webp',
        rss: 'https://a.com/feed',
        emailHash: ownerHash,
      },
      { name: 'B', url: 'https://b.com/', description: 'b' },
    ],
    inactive: [],
  };
  const calls = [];
  const fetchFn = async (url, init = {}) => {
    const p = new URL(url).pathname;
    const body = init.body ? JSON.parse(init.body) : null;
    calls.push({ p, method: init.method || 'GET', body });
    const ok = (data) => new Response(JSON.stringify(data), { status: 200 });
    if (p.endsWith('/pulls') && !init.method) return ok([]);
    if (p.includes('/branches/')) return ok({ commit: { sha: 'c0', commit: { tree: { sha: 't0' } } } });
    if (p.includes('/contents/src/data/friends.json')) {
      return ok({ content: Buffer.from(JSON.stringify(friendsJson)).toString('base64') });
    }
    if (p.endsWith('/git/blobs')) return ok({ sha: `blob${calls.length}` });
    if (p.endsWith('/git/trees')) return ok({ sha: 'tree1' });
    if (p.endsWith('/git/commits')) return ok({ sha: 'commit1' });
    if (p.endsWith('/git/refs')) return ok({});
    if (p.endsWith('/pulls')) return ok({ html_url: 'https://github.com/x/y/pull/7', number: 7 });
    return new Response('{}', { status: 404 });
  };
  const config = loadConfig({ GITHUB_TOKEN: 't', GITHUB_OWNER: 'x', GITHUB_REPO: 'y', OTP_SECRET: 's' });

  // 预留邮箱不匹配 -> EMAIL_MISMATCH
  await assert.rejects(
    () =>
      createFriendEditPr(
        config,
        {
          originalUrl: 'https://a.com',
          changes: { name: 'A2', url: 'https://a.com/', avatar: '/images/friends/a.webp', banner: '', description: 'a', friendsPage: '', rss: '' },
          verifyMethod: 'email',
          email: 'other@a.com',
          emailHash: hashFriendEmail('s', 'other@a.com'),
        },
        { fetchFn },
      ),
    (err) => err.code === 'EMAIL_MISMATCH',
  );

  // 未登记预留邮箱 -> EMAIL_NOT_REGISTERED
  await assert.rejects(
    () =>
      createFriendEditPr(
        config,
        {
          originalUrl: 'https://b.com',
          changes: { name: 'B2', url: 'https://b.com/', avatar: 'https://b.com/a.png', banner: '', description: 'b', friendsPage: '', rss: '' },
          verifyMethod: 'email',
          email: 'owner@b.com',
          emailHash: hashFriendEmail('s', 'owner@b.com'),
        },
        { fetchFn },
      ),
    (err) => err.code === 'EMAIL_NOT_REGISTERED',
  );

  const result = await createFriendEditPr(
    config,
    {
      originalUrl: 'https://a.com',
      changes: {
        name: 'A2 | new',
        url: 'https://a.com/',
        avatar: 'https://a.com/new-avatar.png',
        banner: '',
        description: 'a',
        friendsPage: '',
        rss: '',
      },
      verifyMethod: 'email',
      email: 'owner@a.com',
      emailHash: hashFriendEmail('s', 'owner@a.com'),
    },
    { fetchFn },
  );
  assert.equal(result.prNumber, 7);
  assert.equal(result.entry.name, 'A2 | new');
  assert.equal(result.entry.rss, undefined);
  assert.equal(result.entry.banner, undefined);
  assert.equal(result.entry.avatar, 'https://a.com/new-avatar.png');

  const tree = calls.find((c) => c.p.endsWith('/git/trees')).body.tree;
  const deleted = tree.filter((e) => e.sha === null).map((e) => e.path).sort();
  assert.deepEqual(deleted, ['public/images/friends/a-banner.webp', 'public/images/friends/a.webp']);
  const jsonBlob = calls.find((c) => c.p.endsWith('/git/blobs') && c.body.encoding === 'utf-8').body.content;
  const written = JSON.parse(jsonBlob);
  assert.equal(written.active[0].name, 'A2 | new');
  assert.deepEqual(written.active[1], friendsJson.active[1]);
  const prBody = calls.at(-1).body.body;
  assert.match(prBody, /frk-friend-edit: https:\/\/a\.com/);
  assert.match(prBody, /A2 \\\| new/);
  assert.match(prBody, /与预留邮箱匹配/);

  await assert.rejects(
    () =>
      createFriendEditPr(
        config,
        { originalUrl: 'https://nobody.com/', changes: {}, verifyMethod: 'manual', email: 'a@a.com' },
        { fetchFn },
      ),
    (err) => err.code === 'NOT_A_FRIEND',
  );
  await assert.rejects(
    () =>
      createFriendEditPr(
        config,
        { originalUrl: 'https://b.com/', changes: { name: 'B', url: 'https://b.com/', description: 'b' }, verifyMethod: 'manual', email: 'a@a.com' },
        { fetchFn },
      ),
    (err) => err.code === 'NO_CHANGES',
  );
});

test('Free domain filter: PSL private suffixes and blocked TLDs are rejected', () => {
  for (const url of [
    'https://blog.eu.org/',
    'https://me.cn.eu.org/',
    'https://a.us.kg/',
    'https://b.dpdns.org/',
    'https://site.vercel.app/',
    'https://x.pages.dev/',
    'https://free.tk/',
    'https://1.2.3.4/',
    'https://intranet/',
  ]) {
    assert.equal(checkSiteDomain(url).allowed, false, `expected ${url} to be rejected`);
  }
  for (const url of [
    'https://www.frkovo.uk/',
    'https://whohh.cn/',
    'https://www.example.com.cn/',
    'https://blog.dev/',
    'https://me.github.io/',
    'https://me.github.io/friends/',
  ]) {
    assert.equal(checkSiteDomain(url).allowed, true, `expected ${url} to be allowed`);
  }
  // 默认放行 github.io，但显式传空数组可以整体关掉白名单
  assert.equal(checkSiteDomain('https://me.github.io/', { allowedSuffixes: [] }).allowed, false);
  assert.equal(checkSiteDomain('https://site.vercel.app/', { allowedSuffixes: ['github.io', 'vercel.app'] }).allowed, true);
  assert.equal(checkSiteDomain('https://blog.xyz/', { blockedSuffixes: ['xyz'] }).code, 'DOMAIN_BLOCKED_SUFFIX');
  assert.equal(checkSiteDomain('https://blog.eu.org/').code, 'DOMAIN_FREE_SUFFIX');
});

test('Email hash helper normalizes casing/whitespace and compares safely', () => {
  const h1 = hashFriendEmail('secret', ' User@Example.com ');
  const h2 = hashFriendEmail('secret', 'user@example.com');
  const h3 = hashFriendEmail('secret', 'other@example.com');
  assert.equal(h1, h2);
  assert.equal(safeEqualHex(h1, h2), true);
  assert.equal(safeEqualHex(h1, h3), false);
  assert.equal(safeEqualHex(h1, ''), false);
});

test('RSS: discoverRssUrl and parseFeed (RSS 2.0, Atom, JSON Feed)', () => {
  assert.equal(
    discoverRssUrl(
      '<head><link href="/feed.xml" type="application/rss+xml" rel="alternate"></head>',
      'https://blog.example.com/posts/',
    ),
    'https://blog.example.com/feed.xml',
  );
  assert.equal(
    discoverRssUrl(
      '<head><link rel="alternate noopener" type="application/atom+xml; charset=utf-8" href="atom.xml"></head>',
      'https://blog.example.com/',
    ),
    'https://blog.example.com/atom.xml',
  );
  assert.equal(discoverRssUrl('<head><link rel="stylesheet" href="/app.css"></head>', 'https://a.com'), null);

  const now = Date.parse('2026-11-19T18:00:00Z');
  const rss2 = `<?xml version="1.0"?><rss version="2.0"><channel>
    <item><title>Old Post</title><link>https://blog.example.com/old</link><pubDate>Mon, 01 Jan 2024 00:00:00 GMT</pubDate></item>
    <item><title><![CDATA[Hello &amp; World]]></title><link>https://blog.example.com/new</link><pubDate>Mon, 16 Nov 2026 12:00:00 GMT</pubDate></item>
  </channel></rss>`;
  const parsedRss = parseFeed(rss2, 'application/rss+xml', 'https://blog.example.com/feed.xml', now);
  assert.equal(parsedRss.ok, true);
  assert.equal(parsedRss.latestTitle, 'Hello & World');
  assert.equal(parsedRss.latestUrl, 'https://blog.example.com/new');
  assert.equal(parsedRss.daysSinceUpdate, 3);

  const atom = `<feed xmlns="http://www.w3.org/2005/Atom">
    <entry><title>Atom Entry</title><link rel="alternate" href="/post-1"/><updated>2026-11-18T18:00:00Z</updated></entry>
  </feed>`;
  const parsedAtom = parseFeed(atom, 'application/atom+xml', 'https://blog.example.com/atom.xml', now);
  assert.equal(parsedAtom.ok, true);
  assert.equal(parsedAtom.latestTitle, 'Atom Entry');
  assert.equal(parsedAtom.latestUrl, 'https://blog.example.com/post-1');
  assert.equal(parsedAtom.daysSinceUpdate, 1);

  const jf = JSON.stringify({
    version: 'https://jsonfeed.org/version/1.1',
    items: [{ title: 'JF Post', url: 'https://blog.example.com/jf', date_published: '2026-11-19T10:00:00Z' }],
  });
  const parsedJf = parseFeed(jf, 'application/feed+json', 'https://blog.example.com/feed.json', now);
  assert.equal(parsedJf.ok, true);
  assert.equal(parsedJf.latestTitle, 'JF Post');
  assert.equal(parsedJf.daysSinceUpdate, 0);

  assert.equal(parseFeed('<html><body>not a feed</body></html>', 'text/html', 'https://a.com', now).ok, false);
});

test('HTTP Gateway integration: health, status, CORS, OTP and apply -> PR', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'frk-friends-test-'));
  const sentOtps = [];
  const adminNotices = [];
  let backlinkShouldPass = false;
  let storedEmailHash = hashFriendEmail('integration-secret', 'owner@whohh.cn');
  const editPayloads = [];

  try {
    const config = loadConfig({
      PORT: '0',
      DATA_DIR: tmpDir,
      TRUSTED_DOMAINS: 'https://www.frkovo.uk',
      OTP_SECRET: 'integration-secret',
    });

    await fs.writeFile(
      path.join(tmpDir, 'liveness.json'),
      JSON.stringify({
        checkedAt: '2026-11-19T17:00:00.000Z',
        items: [{ url: 'https://whohh.cn/', status: 'online', latencyMs: 142 }],
      }),
    );

    const gateway = await createGatewayServer({
      config,
      startMonitor: false,
      mailer: {
        configured: true,
        async sendOtp(to, payload) {
          sentOtps.push({ to, ...payload });
        },
        async sendAdminApplyNotice(data) {
          adminNotices.push(data);
        },
      },
      checkBacklinkFn: async () => {
        if (!backlinkShouldPass) {
          throw new GatewayError(422, '未检测到回链', 'BACKLINK_NOT_FOUND');
        }
        return { passed: true, matchedDomain: 'www.frkovo.uk', matchedVia: 'script' };
      },
      createPrFn: async (_cfg, payload) => ({
        prUrl: 'https://github.com/Frkovo/FrkHome/pull/99',
        prNumber: 99,
        branchName: 'friends/apply-example-com',
        entry: { name: payload.name, url: payload.url, avatar: payload.avatar, emailHash: payload.emailHash },
      }),
      createEditPrFn: async (_cfg, payload) => {
        editPayloads.push(payload);
        if (payload.verifyMethod === 'email' && !safeEqualHex(storedEmailHash, payload.emailHash)) {
          throw new GatewayError(422, '预留邮箱不一致', 'EMAIL_MISMATCH');
        }
        return {
          prUrl: 'https://github.com/Frkovo/FrkHome/pull/100',
          prNumber: 100,
          branchName: 'friends/edit-x',
          verifiedByEmail: safeEqualHex(storedEmailHash, payload.emailHash),
        };
      },
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const { port } = gateway.server.address();
    const base = `http://127.0.0.1:${port}`;

    try {
      const health = await fetch(`${base}/health`).then((r) => r.json());
      assert.equal(health.ok, true);
      assert.equal(health.friendCount, 1);

      const subpathHealth = await fetch(`${base}/track/health`).then((r) => r.json());
      assert.equal(subpathHealth.ok, true);

      const assets = [
        ['friend-links.js', 'text/javascript'],
        ['friend-links-element.js', 'text/javascript'],
        ['friend-links.css', 'text/css'],
      ];
      for (const [file, type] of assets) {
        const asset = await fetch(`${base}/track/embed/${file}`, { headers: { Origin: 'https://other.example' } });
        assert.equal(asset.status, 200);
        assert.equal(asset.headers.get('access-control-allow-origin'), '*');
        assert.equal(asset.headers.get('content-type'), `${type}; charset=utf-8`);
        assert.ok((await asset.text()).length > 0);
      }
      const missingAsset = await fetch(`${base}/track/embed/.env`);
      assert.equal(missingAsset.status, 404);

      const statusRes = await fetch(`${base}/api/friends/status`, {
        headers: { Origin: 'https://www.frkovo.uk' },
      });
      assert.equal(statusRes.headers.get('access-control-allow-origin'), 'https://www.frkovo.uk');
      const statusJson = await statusRes.json();
      assert.equal(statusJson.items[0].status, 'online');

      const subpathStatusRes = await fetch(`${base}/track/api/friends/status`, {
        headers: { Origin: 'https://www.frkovo.uk' },
      });
      assert.equal(subpathStatusRes.status, 200);
      assert.equal((await subpathStatusRes.json()).items[0].status, 'online');

      const badOrigin = await fetch(`${base}/api/friends/otp`, {
        method: 'POST',
        headers: { Origin: 'https://evil.example', 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'a@example.com' }),
      });
      assert.equal(badOrigin.status, 403);

      const otpRes = await fetch(`${base}/api/friends/otp`, {
        method: 'POST',
        headers: { Origin: 'https://www.frkovo.uk', 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'friend@example.com' }),
      });
      assert.equal(otpRes.status, 200);
      assert.equal(sentOtps.length, 1);

      // 错误 OTP 拒绝
      const badOtpApply = await fetch(`${base}/api/friends/apply`, {
        method: 'POST',
        headers: { Origin: 'https://www.frkovo.uk', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: '测试博客',
          url: 'https://friend.example.com',
          avatar: 'https://friend.example.com/avatar.png',
          description: '一个测试博客',
          friendsPage: 'https://friend.example.com/friends',
          verifyMethod: 'crawl',
          email: 'friend@example.com',
          emailCode: '000000',
        }),
      });
      assert.equal(badOtpApply.status, 400);

      // 连续 6 次失败提交（如未检测到回链 / 验证码错误）不应消耗 10 分钟成功配额或触发 429 限流
      const retryOtp = gateway.otpStore.issue('retry@example.com');
      for (let i = 0; i < 6; i++) {
        const retryFail = await fetch(`${base}/api/friends/apply`, {
          method: 'POST',
          headers: { Origin: 'https://www.frkovo.uk', 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: '测试博客',
            url: 'https://friend.example.com',
            avatar: 'https://friend.example.com/avatar.png',
            description: '一个测试博客',
            friendsPage: 'https://friend.example.com/friends',
            verifyMethod: 'crawl',
            email: 'retry@example.com',
            emailCode: retryOtp.code,
          }),
        });
        assert.equal(retryFail.status, 422);
      }

      // 抓取未命中回链 -> 422 BACKLINK_NOT_FOUND，且保留同一 OTP 供切换为人工审核重试
      const failedCrawlApply = await fetch(`${base}/api/friends/apply`, {
        method: 'POST',
        headers: { Origin: 'https://www.frkovo.uk', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: '测试博客',
          url: 'https://friend.example.com',
          avatar: 'https://friend.example.com/avatar.png',
          description: '一个测试博客',
          friendsPage: 'https://friend.example.com/friends',
          verifyMethod: 'crawl',
          email: 'friend@example.com',
          emailCode: sentOtps[0].code,
        }),
      });
      assert.equal(failedCrawlApply.status, 422);
      assert.equal((await failedCrawlApply.json()).code, 'BACKLINK_NOT_FOUND');

      // 切换为人工审核后，仍用同一 OTP 提交成功 -> 生成 PR 并发送通知
      const manualApply = await fetch(`${base}/api/friends/apply`, {
        method: 'POST',
        headers: { Origin: 'https://www.frkovo.uk', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: '测试博客',
          url: 'https://friend.example.com',
          avatar: 'https://friend.example.com/avatar.png',
          description: '一个测试博客',
          friendsPage: 'https://friend.example.com/friends',
          verifyMethod: 'manual',
          email: 'friend@example.com',
          emailCode: sentOtps[0].code,
        }),
      });
      assert.equal(manualApply.status, 200);
      assert.equal((await manualApply.json()).prNumber, 99);

      // 新 OTP 下自动抓取回链通过 -> 也成功生成 PR
      const crawlOtp = gateway.otpStore.issue('crawl@example.com');
      backlinkShouldPass = true;
      const okApply = await fetch(`${base}/api/friends/apply`, {
        method: 'POST',
        headers: { Origin: 'https://www.frkovo.uk', 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: '测试博客2',
          url: 'https://friend2.example.com',
          avatar: 'https://friend2.example.com/avatar.png',
          description: '另一个测试博客',
          friendsPage: 'https://friend2.example.com/friends',
          verifyMethod: 'crawl',
          email: 'crawl@example.com',
          emailCode: crawlOtp.code,
        }),
      });
      assert.equal(okApply.status, 200);
      const applyJson = await okApply.json();
      assert.equal(applyJson.ok, true);
      assert.equal(applyJson.prNumber, 99);
      assert.match(applyJson.verification.message, /经由 JS 资源/);
      assert.equal(adminNotices.length, 2);

      const json = { Origin: 'https://www.frkovo.uk', 'Content-Type': 'application/json' };

      // 免费二级域名：查询接口和申请接口都拒绝
      const domainRes = await fetch(`${base}/api/friends/domain?url=${encodeURIComponent('https://me.eu.org/')}`, {
        headers: { Origin: 'https://www.frkovo.uk' },
      }).then((r) => r.json());
      assert.equal(domainRes.allowed, false);
      assert.equal(domainRes.code, 'DOMAIN_FREE_SUFFIX');
      const freeOtp = gateway.otpStore.issue('free@example.com');
      const freeApply = await fetch(`${base}/api/friends/apply`, {
        method: 'POST',
        headers: json,
        body: JSON.stringify({
          name: '免费域名',
          url: 'https://me.eu.org',
          avatar: 'https://me.eu.org/a.png',
          description: '测试',
          verifyMethod: 'manual',
          email: 'free@example.com',
          emailCode: freeOtp.code,
        }),
      });
      assert.equal(freeApply.status, 400);
      assert.equal((await freeApply.json()).code, 'DOMAIN_FREE_SUFFIX');

      // 修改：预留邮箱一致直接通过；不一致时返回 422 EMAIL_MISMATCH 并保留 OTP 供切换人工审核重试
      const otpEditMismatch = await fetch(`${base}/api/friends/otp`, {
        method: 'POST',
        headers: json,
        body: JSON.stringify({ email: 'other@whohh.cn', purpose: 'edit' }),
      });
      assert.equal(otpEditMismatch.status, 200);
      const mismatchCode = sentOtps.at(-1).code;
      const editBody = {
        originalUrl: 'https://whohh.cn/',
        name: 'whohh 新名字',
        url: 'https://whohh.cn/',
        avatar: '/images/friends/whohh.webp',
        banner: 'https://whohh.cn/banner.png',
        description: 'WDF',
        verifyMethod: 'email',
        email: 'other@whohh.cn',
        emailCode: mismatchCode,
      };
      const failedEdit = await fetch(`${base}/api/friends/edit`, { method: 'POST', headers: json, body: JSON.stringify(editBody) });
      assert.equal(failedEdit.status, 422);
      assert.equal((await failedEdit.json()).code, 'EMAIL_MISMATCH');

      // 切到人工审核并用同一 OTP 重试成功
      const manualEdit = await fetch(`${base}/api/friends/edit`, {
        method: 'POST',
        headers: json,
        body: JSON.stringify({ ...editBody, verifyMethod: 'manual' }),
      });
      assert.equal(manualEdit.status, 200);
      assert.equal((await manualEdit.json()).prNumber, 100);

      // 预留邮箱验证直接通过
      const ownerOtp = gateway.otpStore.issue('owner@whohh.cn');
      const okEdit = await fetch(`${base}/api/friends/edit`, {
        method: 'POST',
        headers: json,
        body: JSON.stringify({
          ...editBody,
          verifyMethod: 'email',
          email: 'owner@whohh.cn',
          emailCode: ownerOtp.code,
        }),
      });
      assert.equal(okEdit.status, 200);
      const okEditJson = await okEdit.json();
      assert.equal(okEditJson.prNumber, 100);
      assert.equal(okEditJson.verification.passed, true);
      const sentEdit = editPayloads.at(-1);
      assert.equal(sentEdit.changes.name, 'whohh 新名字');
      assert.equal(sentEdit.changes.avatar, '/images/friends/whohh.webp');
      assert.equal(sentEdit.changes.banner, 'https://whohh.cn/banner.png');
      assert.equal(adminNotices.at(-1).kind, 'edit');

      // 改到免费域名同样拒绝
      const freeEditOtp = gateway.otpStore.issue('owner2@whohh.cn');
      const freeEdit = await fetch(`${base}/api/friends/edit`, {
        method: 'POST',
        headers: json,
        body: JSON.stringify({ ...editBody, url: 'https://whohh.eu.org/', email: 'owner2@whohh.cn', emailCode: freeEditOtp.code }),
      });
      assert.equal(freeEdit.status, 400);
      assert.equal((await freeEdit.json()).code, 'DOMAIN_FREE_SUFFIX');
    } finally {
      await gateway.close();
    }
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
