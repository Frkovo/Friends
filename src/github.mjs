import { GatewayError, normalizeSiteUrl, safeEqualHex } from './security.mjs';

function friendsContentPath(friendsPath, baseBranch) {
  return `/contents/${friendsPath.split('/').map(encodeURIComponent).join('/')}?ref=${encodeURIComponent(baseBranch)}`;
}

export function slugifyHost(siteUrl, usedSlugs = new Set()) {
  let host = 'friend';
  try {
    host = new URL(siteUrl).hostname.replace(/^www\./i, '').toLowerCase();
  } catch {}
  const base = host.replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '') || 'friend';
  if (!usedSlugs.has(base)) return base;
  for (let i = 2; ; i++) {
    const candidate = `${base}-${i}`;
    if (!usedSlugs.has(candidate)) return candidate;
  }
}

async function ghRequest(config, apiPath, options = {}, fetchFn = fetch) {
  const res = await fetchFn(`https://api.github.com${apiPath}`, {
    ...options,
    headers: {
      Authorization: `Bearer ${config.github.token}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'Friends-Gateway/1.0',
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...options.headers,
    },
    signal: AbortSignal.timeout(15_000),
  });

  const text = await res.text();
  let json;
  try {
    json = text ? JSON.parse(text) : {};
  } catch {
    json = { message: text };
  }

  if (!res.ok) {
    throw new GatewayError(
      502,
      `GitHub API 调用失败（${res.status}）：${json?.message || '未知错误'}`,
      'GITHUB_API_ERROR',
    );
  }
  return json;
}

export async function createFriendPr(config, payload, opts = {}) {
  if (!config.github.token || !config.github.owner || !config.github.repo) {
    throw new GatewayError(503, '网关尚未配置 GitHub 仓库或令牌，请联系站长', 'GITHUB_UNCONFIGURED');
  }

  const fetchFn = opts.fetchFn || fetch;
  const { owner, repo, baseBranch, friendsPath = 'src/data/friends.json' } = config.github;
  const repoPrefix = `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
  const normalizedTarget = normalizeSiteUrl(payload.url);

  // 1. 检查是否已有同站点的待审核 PR
  const openPrs = await ghRequest(config, `${repoPrefix}/pulls?state=open&per_page=100`, {}, fetchFn);
  const urlMarker = `<!-- frk-friend-url: ${normalizedTarget} -->`;
  if (
    Array.isArray(openPrs) &&
    openPrs.some(
      (pr) => pr?.head?.ref?.startsWith('friends/apply-') && typeof pr.body === 'string' && pr.body.includes(urlMarker),
    )
  ) {
    throw new GatewayError(409, '该站点已有一条待审核的 PR，请耐心等待站长合并', 'DUPLICATE_PR');
  }

  // 2. 获取主分支提交 SHA 与树 SHA
  const branchInfo = await ghRequest(
    config,
    `${repoPrefix}/branches/${encodeURIComponent(baseBranch)}`,
    {},
    fetchFn,
  );
  const baseCommitSha = branchInfo.commit?.sha;
  const baseTreeSha = branchInfo.commit?.commit?.tree?.sha;
  if (!baseCommitSha || !baseTreeSha) {
    throw new GatewayError(502, '无法读取仓库默认分支提交信息', 'GITHUB_API_ERROR');
  }

  // 3. 读取友链名单并检查重复站点
  const friendsFile = await ghRequest(
    config,
    repoPrefix + friendsContentPath(friendsPath, baseBranch),
    {},
    fetchFn,
  );
  const friendsJson = JSON.parse(Buffer.from(friendsFile.content, 'base64').toString('utf8'));
  const activeList = Array.isArray(friendsJson.active) ? friendsJson.active : [];
  if (activeList.some((item) => normalizeSiteUrl(item.url) === normalizedTarget)) {
    throw new GatewayError(409, '该站点已经在友链列表中啦，如需更新信息请切换到「修改信息」', 'ALREADY_EXISTS');
  }

  const slug = slugifyHost(payload.url);

  const newEntry = {
    name: payload.name,
    url: payload.url,
    description: payload.description,
    avatar: payload.avatar,
    ...(payload.banner ? { banner: payload.banner } : {}),
    ...(payload.friendsPage ? { friendsPage: payload.friendsPage } : {}),
    ...(payload.rss ? { rss: payload.rss } : {}),
    ...(payload.emailHash ? { emailHash: payload.emailHash } : {}),
    addedAt: new Date().toISOString().slice(0, 10),
  };

  const nextFriendsJson = {
    active: [...activeList, newEntry],
    inactive: Array.isArray(friendsJson.inactive) ? friendsJson.inactive : [],
  };

  // 4. 创建 Git Blob -> Tree -> Commit -> Branch -> PR
  const jsonBlob = await ghRequest(
    config,
    `${repoPrefix}/git/blobs`,
    {
      method: 'POST',
      body: JSON.stringify({
        content: `${JSON.stringify(nextFriendsJson, null, 2)}\n`,
        encoding: 'utf-8',
      }),
    },
    fetchFn,
  );

  const treeEntries = [{ path: friendsPath, mode: '100644', type: 'blob', sha: jsonBlob.sha }];

  const tree = await ghRequest(
    config,
    `${repoPrefix}/git/trees`,
    {
      method: 'POST',
      body: JSON.stringify({
        base_tree: baseTreeSha,
        tree: treeEntries,
      }),
    },
    fetchFn,
  );

  const commit = await ghRequest(
    config,
    `${repoPrefix}/git/commits`,
    {
      method: 'POST',
      body: JSON.stringify({
        message: `feat(friends): add ${payload.name}`,
        tree: tree.sha,
        parents: [baseCommitSha],
      }),
    },
    fetchFn,
  );

  const branchName = `friends/apply-${slug}-${Date.now().toString(36)}`;
  await ghRequest(
    config,
    `${repoPrefix}/git/refs`,
    {
      method: 'POST',
      body: JSON.stringify({
        ref: `refs/heads/${branchName}`,
        sha: commit.sha,
      }),
    },
    fetchFn,
  );

  const resourceLine =
    payload.backlinkResult?.matchedSourceUrl &&
    (payload.backlinkResult.matchedSourceUrl !== payload.backlinkResult.checkedUrl ||
      payload.backlinkResult.matchedVia === 'script' ||
      payload.backlinkResult.matchedVia === 'data')
      ? `\n- 命中资源：${payload.backlinkResult.matchedSourceUrl}（${payload.backlinkResult.matchedVia === 'data' ? '数据资源' : 'JS 资源'}）`
      : '';

  const verifyLines =
    payload.verifyMethod === 'crawl'
      ? `- 验证方式：自动抓取回链（已通过）\n- 抓取页面：${payload.friendsPage}\n- 命中域名：\`${payload.backlinkResult?.matchedDomain || ''}\`${resourceLine}`
      : `- 验证方式：人工审核${payload.friendsPage ? `\n- 友链页面：${payload.friendsPage}` : ''}`;

  const prBody = [
    urlMarker,
    `### 友链申请：${payload.name}`,
    '',
    `- **站点地址**：${payload.url}`,
    `- **站点简介**：${payload.description}`,
    ...(payload.rss ? [`- **RSS 地址**：${payload.rss}`] : []),
    '- 联系邮箱已通过一次性验证码校验。',
    verifyLines,
    `- **头像地址**：${newEntry.avatar}`,
    ...(newEntry.banner ? [`- **横幅地址**：${newEntry.banner}`] : []),
    '',
    '确认无误后直接合并即可同步发布到国际站与中国站。',
  ].join('\n');

  const pr = await ghRequest(
    config,
    `${repoPrefix}/pulls`,
    {
      method: 'POST',
      body: JSON.stringify({
        title: `友链申请：${payload.name}`,
        head: branchName,
        base: baseBranch,
        body: prBody,
      }),
    },
    fetchFn,
  );

  return {
    prUrl: pr.html_url,
    prNumber: pr.number,
    branchName,
    entry: newEntry,
  };
}

const EDIT_FIELDS = [
  ['name', '名称'],
  ['url', '地址'],
  ['description', '简介'],
  ['avatar', '头像'],
  ['banner', '横幅'],
  ['friendsPage', '友链页'],
  ['rss', 'RSS'],
];

async function postBlob(config, repoPrefix, content, encoding, fetchFn) {
  const blob = await ghRequest(
    config,
    `${repoPrefix}/git/blobs`,
    { method: 'POST', body: JSON.stringify({ content, encoding }) },
    fetchFn,
  );
  return blob.sha;
}

function cell(value) {
  return String(value).replace(/[\r\n]+/g, ' ').replace(/\|/g, '\\|');
}

function localFriendImage(field) {
  return typeof field === 'string' && /^\/images\/friends\/[^/]+\.webp$/i.test(field) ? `public${field}` : null;
}

/**
 * 修改已在列表中的友链：读取 main 上的 friends.json，校验预留邮箱（或人工审核），
 * 按提交内容改写对应条目；若替换了早期本地托管的 /images/friends/*.webp 则顺便删掉旧文件，最后开一个 PR。
 */
export async function createFriendEditPr(config, payload, opts = {}) {
  if (!config.github.token || !config.github.owner || !config.github.repo) {
    throw new GatewayError(503, '网关尚未配置 GitHub 仓库或令牌，请联系站长', 'GITHUB_UNCONFIGURED');
  }

  const fetchFn = opts.fetchFn || fetch;
  const { owner, repo, baseBranch, friendsPath = 'src/data/friends.json' } = config.github;
  const repoPrefix = `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
  const normalizedOriginal = normalizeSiteUrl(payload.originalUrl);
  const marker = `<!-- frk-friend-edit: ${normalizedOriginal} -->`;

  const openPrs = await ghRequest(config, `${repoPrefix}/pulls?state=open&per_page=100`, {}, fetchFn);
  if (
    Array.isArray(openPrs) &&
    openPrs.some((pr) => pr?.head?.ref?.startsWith('friends/edit-') && typeof pr.body === 'string' && pr.body.includes(marker))
  ) {
    throw new GatewayError(409, '这个站点已有一条待审核的修改 PR，合并后再提交新的修改', 'DUPLICATE_PR');
  }

  const branchInfo = await ghRequest(config, `${repoPrefix}/branches/${encodeURIComponent(baseBranch)}`, {}, fetchFn);
  const baseCommitSha = branchInfo.commit?.sha;
  const baseTreeSha = branchInfo.commit?.commit?.tree?.sha;
  if (!baseCommitSha || !baseTreeSha) {
    throw new GatewayError(502, '无法读取仓库默认分支提交信息', 'GITHUB_API_ERROR');
  }

  const friendsFile = await ghRequest(
    config,
    repoPrefix + friendsContentPath(friendsPath, baseBranch),
    {},
    fetchFn,
  );
  const friendsJson = JSON.parse(Buffer.from(friendsFile.content, 'base64').toString('utf8'));
  const activeList = Array.isArray(friendsJson.active) ? friendsJson.active : [];
  const index = activeList.findIndex((item) => normalizeSiteUrl(item.url) === normalizedOriginal);
  if (index === -1) {
    throw new GatewayError(404, '友链列表里没有这个站点，新站点请切换到「申请友链」', 'NOT_A_FRIEND');
  }

  const current = activeList[index];
  const hasEmailHash = typeof current.emailHash === 'string' && current.emailHash.length > 0;
  const emailMatches = Boolean(payload.emailHash) && hasEmailHash && safeEqualHex(current.emailHash, payload.emailHash);
  if (payload.verifyMethod === 'email') {
    if (!hasEmailHash) {
      throw new GatewayError(
        422,
        '该站点尚未记录预留邮箱，请切换为「人工审核」，合并后会自动绑定本次验证的邮箱',
        'EMAIL_NOT_REGISTERED',
      );
    }
    if (!emailMatches) {
      throw new GatewayError(
        422,
        '该邮箱与申请时预留的邮箱不一致；若原邮箱已停用，请切换为「人工审核」',
        'EMAIL_MISMATCH',
      );
    }
  }

  const next = { ...current };
  for (const [key] of EDIT_FIELDS) {
    const value = payload.changes[key];
    if (value === undefined) continue;
    if (value) next[key] = value;
    else delete next[key];
  }
  if (payload.emailHash) {
    next.emailHash = payload.emailHash;
  }

  if (normalizeSiteUrl(next.url) !== normalizedOriginal) {
    const clash = activeList.some((item, i) => i !== index && normalizeSiteUrl(item.url) === normalizeSiteUrl(next.url));
    if (clash) throw new GatewayError(409, '新地址已被另一条友链使用', 'ALREADY_EXISTS');
  }

  const treeEntries = [];
  const version = Date.now().toString(36);
  const slug = slugifyHost(next.url);

  if (next.avatar !== current.avatar) {
    const old = localFriendImage(current.avatar);
    if (old) treeEntries.push({ path: old, mode: '100644', type: 'blob', sha: null });
  }
  if (next.banner !== current.banner) {
    const old = localFriendImage(current.banner);
    if (old) treeEntries.push({ path: old, mode: '100644', type: 'blob', sha: null });
  }

  const diffLines = [];
  for (const [key, label] of EDIT_FIELDS) {
    if ((current[key] || '') !== (next[key] || '')) {
      diffLines.push(`| ${label} | ${cell(current[key] || '（空）')} | ${cell(next[key] || '（移除）')} |`);
    }
  }
  if ((current.emailHash || '') !== (next.emailHash || '')) {
    diffLines.push(`| 预留邮箱 | ${current.emailHash ? '已绑定旧邮箱' : '（未绑定）'} | 已验证新邮箱 |`);
  }
  if (diffLines.length === 0) {
    throw new GatewayError(400, '提交的内容和现有信息一样，没有需要修改的地方', 'NO_CHANGES');
  }

  const nextFriendsJson = {
    ...friendsJson,
    active: activeList.map((item, i) => (i === index ? next : item)),
    inactive: Array.isArray(friendsJson.inactive) ? friendsJson.inactive : [],
  };
  treeEntries.unshift({
    path: friendsPath,
    mode: '100644',
    type: 'blob',
    sha: await postBlob(config, repoPrefix, `${JSON.stringify(nextFriendsJson, null, 2)}\n`, 'utf-8', fetchFn),
  });

  const tree = await ghRequest(
    config,
    `${repoPrefix}/git/trees`,
    { method: 'POST', body: JSON.stringify({ base_tree: baseTreeSha, tree: treeEntries }) },
    fetchFn,
  );
  const commit = await ghRequest(
    config,
    `${repoPrefix}/git/commits`,
    {
      method: 'POST',
      body: JSON.stringify({ message: `chore(friends): update ${current.name}`, tree: tree.sha, parents: [baseCommitSha] }),
    },
    fetchFn,
  );

  const branchName = `friends/edit-${slug}-${version}`;
  await ghRequest(
    config,
    `${repoPrefix}/git/refs`,
    { method: 'POST', body: JSON.stringify({ ref: `refs/heads/${branchName}`, sha: commit.sha }) },
    fetchFn,
  );

  const verifyLine =
    payload.verifyMethod === 'email'
      ? '- 所有权验证：已通过（与预留邮箱匹配，并通过一次性验证码校验）'
      : emailMatches
        ? '- 所有权验证：预留邮箱已匹配（提交为人工审核）'
        : hasEmailHash
          ? '- 所有权验证：**未验证**（提交邮箱与预留邮箱不一致，合并前请先与对方确认）'
          : '- 所有权验证：**未验证**（该站点尚未记录预留邮箱，合并前请先与对方确认）';

  const prBody = [
    marker,
    `### 友链信息修改：${current.name}`,
    '',
    `- **原站点地址**：${current.url}`,
    '- 联系邮箱已通过一次性验证码校验。',
    verifyLine,
    '',
    '| 字段 | 修改前 | 修改后 |',
    '| --- | --- | --- |',
    ...diffLines,
    '',
    '确认无误后直接合并即可同步发布到国际站与中国站。',
  ].join('\n');

  const pr = await ghRequest(
    config,
    `${repoPrefix}/pulls`,
    {
      method: 'POST',
      body: JSON.stringify({ title: `友链修改：${current.name}`, head: branchName, base: baseBranch, body: prBody }),
    },
    fetchFn,
  );

  return {
    prUrl: pr.html_url,
    prNumber: pr.number,
    branchName,
    entry: next,
    changedFields: diffLines.length,
    verifiedByEmail: payload.verifyMethod === 'email' || emailMatches,
  };
}
