import net from 'node:net';
import { parse } from 'tldts';

// 公共后缀表（Public Suffix List）分 ICANN 和 PRIVATE 两段。PRIVATE 段收录的是「任何人都能免费或自助拿到子域名」的后缀，
// 例如 eu.org、us.kg、dpdns.org、github.io、vercel.app、pages.dev。站点地址的公共后缀落在 PRIVATE 段就视为免费二级域名。
// tldts 打包了 PSL，随依赖升级更新；ICANN 段里少数免费顶级域（Freenom 那批）由 BLOCKED_DOMAIN_SUFFIXES 补充。
// GitHub Pages 的 *.github.io 是例外：它免费但绑在真实仓库上，友链里很常见，所以默认放行。
export const DEFAULT_BLOCKED_SUFFIXES = ['tk', 'ml', 'ga', 'cf', 'gq'];
export const DEFAULT_ALLOWED_SUFFIXES = ['github.io'];

function matchesSuffix(host, suffixes) {
  return suffixes.find((suffix) => host === suffix || host.endsWith(`.${suffix}`)) || null;
}

/**
 * 判断站点域名能否申请友链。
 * @returns {{ allowed: true, host: string, domain: string, suffix: string } | { allowed: false, host: string, code: string, reason: string, suffix?: string }}
 */
export function checkSiteDomain(rawUrl, options = {}) {
  const blocked = (options.blockedSuffixes ?? DEFAULT_BLOCKED_SUFFIXES).map((s) => s.toLowerCase().replace(/^\.+/, ''));
  const allowed = (options.allowedSuffixes ?? DEFAULT_ALLOWED_SUFFIXES).map((s) => s.toLowerCase().replace(/^\.+/, ''));

  let host = '';
  try {
    host = new URL(String(rawUrl).trim()).hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
  } catch {
    return { allowed: false, host, code: 'INVALID_URL', reason: '网站地址格式不合法' };
  }
  if (!host) return { allowed: false, host, code: 'INVALID_URL', reason: '网站地址格式不合法' };
  if (net.isIP(host)) {
    return { allowed: false, host, code: 'DOMAIN_IP', reason: '不接受以 IP 地址访问的站点，请使用域名' };
  }

  const info = parse(host, { allowPrivateDomains: true });
  const whitelisted = matchesSuffix(host, allowed);

  if (info.isPrivate && !whitelisted) {
    return {
      allowed: false,
      host,
      suffix: info.publicSuffix || '',
      code: 'DOMAIN_FREE_SUFFIX',
      reason: `${info.publicSuffix} 属于免费或平台分配的二级域名（公共后缀表 PRIVATE 段），请使用自己注册的独立域名`,
    };
  }

  if (!info.isIcann && !info.isPrivate && !whitelisted) {
    return { allowed: false, host, code: 'DOMAIN_UNKNOWN_SUFFIX', reason: '域名后缀不在公共后缀表中，请确认网站地址' };
  }

  const hit = matchesSuffix(host, blocked);
  if (hit && !whitelisted) {
    return {
      allowed: false,
      host,
      suffix: hit,
      code: 'DOMAIN_BLOCKED_SUFFIX',
      reason: `暂不接受 .${hit} 域名`,
    };
  }

  return { allowed: true, host, domain: info.domain || host, suffix: whitelisted || info.publicSuffix || '' };
}
