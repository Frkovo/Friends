const turnstileScript = 'https://challenges.cloudflare.com/turnstile/v0/api.js';
const states = { online: '在线', warn: '响应异常', offline: '离线', checking: '检查中', unknown: '状态未知' };
const friendFields = ['name', 'url', 'description', 'avatar', 'banner', 'friendsPage', 'rss'];
let turnstileReady;

function webUrl(raw, base) {
  if (typeof raw !== 'string' || !raw.trim()) return '';
  try {
    const url = new URL(raw, base);
    if (['http:', 'https:'].includes(url.protocol) && !url.username && !url.password) return url.href;
  } catch {}
  return '';
}

function siteKey(url) {
  const target = new URL(url);
  return (target.origin + target.pathname.replace(/\/+$/, '')).toLowerCase();
}

function element(tag, part, value) {
  const node = document.createElement(tag);
  if (part) node.setAttribute('part', part);
  if (typeof value === 'string') node.textContent = value;
  return node;
}

async function json(url, signal, body) {
  const response = await fetch(url, {
    signal: AbortSignal.any([signal, AbortSignal.timeout(body ? 45_000 : 12_000)]),
    credentials: 'omit',
    ...(body && {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }),
  });
  const data = await response.json().catch(() => null);
  if (!response.ok || data?.ok === false || !data) {
    const error = new Error(typeof data?.error === 'string' ? data.error : '服务暂时不可用，请稍后重试。');
    error.code = data?.code;
    throw error;
  }
  return data;
}

function loadTurnstile() {
  if (window.turnstile?.render) return Promise.resolve(window.turnstile);
  turnstileReady ??= new Promise((resolve, reject) => {
    let script = document.querySelector(`script[src^="${turnstileScript}"]`);
    const owned = !script;
    const timer = setTimeout(fail, 15_000);
    function cleanup() {
      clearTimeout(timer);
      script.removeEventListener('load', loaded);
      script.removeEventListener('error', fail);
    }
    function fail() {
      cleanup();
      if (owned) script.remove();
      reject(new Error('人机验证加载失败，请稍后重试。'));
    }
    function loaded() {
      if (!window.turnstile?.render) return fail();
      cleanup();
      resolve(window.turnstile);
    }
    if (owned) {
      script = document.createElement('script');
      script.src = `${turnstileScript}?render=explicit`;
      script.async = true;
    }
    script.addEventListener('load', loaded, { once: true });
    script.addEventListener('error', fail, { once: true });
    if (owned) document.head.append(script);
  }).catch(error => {
    turnstileReady = undefined;
    throw error;
  });
  return turnstileReady;
}

async function challenge(host, key, action, signal) {
  if (!key) return undefined;
  const api = await loadTurnstile();
  signal.throwIfAborted();
  const target = element('div');
  target.slot = 'turnstile';
  host.append(target);
  let id;
  let abort;
  let timer;
  try {
    return await new Promise((resolve, reject) => {
      const fail = () => reject(new Error('人机验证未完成，请重试。'));
      abort = () => reject(signal.reason);
      signal.addEventListener('abort', abort, { once: true });
      timer = setTimeout(fail, 120_000);
      id = api.render(target, {
        sitekey: key,
        action,
        size: 'compact',
        'response-field': false,
        callback: resolve,
        'error-callback': fail,
        'expired-callback': fail,
        'timeout-callback': fail,
      });
      if (!id) fail();
    });
  } finally {
    clearTimeout(timer);
    signal.removeEventListener('abort', abort);
    try {
      if (id) api.remove(id);
    } finally {
      target.remove();
    }
  }
}

const template = globalThis.document?.createElement('template');
if (template) template.innerHTML = `
  <section part="directory" aria-label="友链列表">
    <p part="list-message" role="status"></p>
    <ul part="list" aria-label="友链"></ul>
    <button part="button retry-button" type="button" hidden>重新加载</button>
  </section>
  <details part="application">
    <summary part="application-heading">申请或修改友链</summary>
    <form part="form" aria-label="申请或修改友链">
      <fieldset>
        <label part="field">办理事项
          <select part="input select" name="mode"><option value="apply">申请友链</option><option value="edit">修改现有友链</option></select>
        </label>
        <label part="field" hidden>要修改的网站
          <select part="input select" name="originalUrl" disabled></select>
        </label>
        <div part="fields">
          <label part="field">网站名称<input part="input" name="name" required maxlength="60"></label>
          <label part="field">网站地址<input part="input" name="url" type="url" required></label>
          <label part="field">网站头像<input part="input" name="avatar" inputmode="url" required></label>
          <label part="field">背景图（选填）<input part="input" name="banner" inputmode="url"></label>
          <label part="field">验证方式<select part="input select" name="verifyMethod"></select></label>
          <label part="field">友链页面地址<input part="input" name="friendsPage" type="url"></label>
          <label part="field">RSS 地址（选填）<input part="input" name="rss" type="url"></label>
          <label part="field" data-wide>网站简介<textarea part="input" name="description" required maxlength="80" rows="2"></textarea></label>
        </div>
        <div part="fields">
          <label part="field">联系邮箱<input part="input" name="email" type="email" maxlength="120" required autocomplete="email"></label>
          <label part="field">邮箱验证码<input part="input" name="emailCode" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label>
        </div>
        <slot name="turnstile"></slot>
        <div part="actions">
          <button part="button otp-button" type="button">发送验证码</button>
          <button part="button submit-button" type="submit">提交申请</button>
        </div>
      </fieldset>
      <p part="form-message" role="status"></p>
      <a part="review-link" hidden>查看审核 PR</a>
    </form>
  </details>
`;

class FriendLinks extends (globalThis.HTMLElement ?? class {}) {
  static observedAttributes = ['src', 'gateway', 'view', 'turnstile-sitekey'];
  #lifecycle;

  constructor(stylesheet) {
    super();
    this.attachShadow({ mode: 'open' });
    if (stylesheet.href) {
      const link = element('link');
      link.rel = 'stylesheet';
      link.href = stylesheet.href;
      this.shadowRoot.append(link);
    } else {
      this.shadowRoot.append(element('style', undefined, stylesheet.cssText));
    }
  }

  connectedCallback() {
    this.#mount();
  }

  attributeChangedCallback(_name, previous, value) {
    if (this.#lifecycle && previous !== value) this.#mount();
  }

  disconnectedCallback() {
    this.#lifecycle?.abort();
    this.#lifecycle = undefined;
  }

  #mount() {
    this.#lifecycle?.abort();
    this.#lifecycle = new AbortController();
    const { signal } = this.#lifecycle;
    this.shadowRoot.querySelectorAll('section, details').forEach(node => node.remove());
    this.shadowRoot.append(template.content.cloneNode(true));

    const directory = this.shadowRoot.querySelector('section');
    const list = directory.querySelector('ul');
    const listMessage = directory.querySelector('p');
    const retry = directory.querySelector('button');
    const application = this.shadowRoot.querySelector('details');
    const source = webUrl(this.getAttribute('src') ?? '/friends.json', document.baseURI);
    const gateway = webUrl(this.getAttribute('gateway'), document.baseURI).replace(/\/+$/, '');
    const view = this.getAttribute('view');
    directory.hidden = view === 'form';
    application.hidden = !gateway || view === 'list';
    application.open = view === 'form';

    const form = application.hidden ? null : this.#setupForm(application, gateway, signal);
    const cards = new Map();
    let statuses = new Map();

    const updateStatus = () => {
      for (const [key, nodes] of cards) {
        const status = statuses.get(key);
        const label = Object.hasOwn(states, status?.status) ? states[status.status] : states.unknown;
        nodes.badge.textContent = status && Number.isFinite(status.latencyMs)
          ? `${label} · ${Math.round(status.latencyMs)} ms` : label;
        const rss = webUrl(status?.rss?.latestUrl);
        nodes.rss.hidden = !rss || !status?.rss?.latestTitle;
        if (!nodes.rss.hidden) {
          nodes.rss.href = rss;
          nodes.rss.textContent = status.rss.latestTitle;
        }
      }
    };
    const load = async () => {
      retry.hidden = true;
      listMessage.textContent = '正在加载友链…';
      try {
        const { active } = await json(source, signal);
        signal.throwIfAborted();
        if (!Array.isArray(active)) throw new Error('名单格式无效');
        const friends = active.filter(friend => friend && typeof friend.name === 'string' && webUrl(friend.url));
        cards.clear();
        if (!directory.hidden) {
          list.replaceChildren(...friends.map(friend => {
            const url = webUrl(friend.url);
            const nodes = this.#card(friend, url, source, Boolean(gateway));
            cards.set(siteKey(url), nodes);
            return nodes.card;
          }));
          updateStatus();
        }
        form?.setFriends(friends);
        listMessage.textContent = friends.length ? '' : '暂无友链。';
      } catch {
        if (signal.aborted) return;
        listMessage.textContent = '友链名单加载失败。';
        retry.hidden = false;
        form?.listFailed(load);
      }
    };
    retry.addEventListener('click', load, { signal });
    void load();

    if (gateway && !directory.hidden) {
      void json(`${gateway}/api/friends/status`, signal).then(({ items }) => {
        if (signal.aborted || !Array.isArray(items)) return;
        statuses = new Map(items.flatMap(item => {
          const url = webUrl(item?.url);
          return url ? [[siteKey(url), item]] : [];
        }));
        updateStatus();
      }).catch(() => {});
    }
  }

  #card(friend, url, source, showStatus) {
    const card = element('li', 'card');
    const header = element('div', 'card-header');
    const image = webUrl(friend.avatar, source);
    const avatar = element('span', 'avatar', Array.from(friend.name.trim())[0] || '？');
    avatar.setAttribute('aria-hidden', 'true');
    function makeImage(src, part) {
      const img = element('img', part);
      img.src = src;
      img.alt = '';
      img.loading = 'lazy';
      img.referrerPolicy = 'no-referrer';
      return img;
    }
    if (image) {
      const img = makeImage(image, 'avatar-image');
      img.addEventListener('error', () => img.remove(), { once: true });
      avatar.append(img);
    }
    const name = element('a', 'name', friend.name);
    name.href = url;
    header.append(avatar, name);
    const banner = webUrl(friend.banner, source);
    if (banner) {
      const img = makeImage(banner, 'banner');
      img.addEventListener('error', () => img.remove(), { once: true });
      card.append(img);
    }
    card.append(header);
    if (friend.description) card.append(element('p', 'description', friend.description));
    const badge = element('span', 'status');
    const rss = element('a', 'rss-link');
    badge.hidden = !showStatus;
    rss.hidden = true;
    card.append(badge, rss);
    return { card, badge, rss };
  }

  #setupForm(application, gateway, signal) {
    const form = application.querySelector('form');
    const fields = form.elements;
    const fieldset = form.querySelector('fieldset');
    const send = form.querySelector('[type="button"]');
    const submit = form.querySelector('[type="submit"]');
    const message = form.querySelector('p');
    const review = form.querySelector('a');
    const sitekey = this.getAttribute('turnstile-sitekey')?.trim();
    const retry = element('button', 'button retry-button', '重新加载可修改的网站');
    retry.type = 'button';
    retry.hidden = true;
    form.append(retry);
    let friends = [];
    let sentEmail = '';
    let resendTimer;
    let busy = false;
    const editing = () => fields.mode.value === 'edit';
    const email = () => fields.email.value.trim().toLowerCase();
    signal.addEventListener('abort', () => clearTimeout(resendTimer), { once: true });

    function updateButtons() {
      send.disabled = busy || sentEmail === email() && Boolean(sentEmail);
      submit.disabled = busy || editing() && !fields.originalUrl.value;
    }
    function tell(text, state = '') {
      message.textContent = text;
      message.dataset.state = state;
    }
    function updateMethod() {
      fields.friendsPage.required = fields.verifyMethod.value === 'crawl';
      fields.friendsPage.labels[0].firstChild.textContent = fields.friendsPage.required
        ? '友链页面地址' : '友链页面地址（选填）';
    }
    function fillFriend() {
      const selected = editing() && friends.find(friend => friend.url === fields.originalUrl.value);
      for (const key of friendFields) fields[key].value = selected?.[key] ?? '';
      updateButtons();
    }
    function updateMode() {
      fields.originalUrl.parentElement.hidden = !editing();
      fields.originalUrl.disabled = !editing();
      fields.avatar.required = !editing();
      fields.avatar.labels[0].firstChild.textContent = editing() ? '网站头像（选填）' : '网站头像';
      fields.verifyMethod.replaceChildren(
        new Option(editing() ? '预留邮箱验证' : '自动检查回链', editing() ? 'email' : 'crawl'),
        new Option('人工审核', 'manual'),
      );
      submit.textContent = editing() ? '提交修改' : '提交申请';
      updateMethod();
      fillFriend();
    }
    updateMode();

    const request = async (action, body) => {
      if (busy) return;
      busy = true;
      fieldset.disabled = true;
      review.hidden = true;
      tell(sitekey ? '正在进行人机验证…' : action === 'otp' ? '正在发送验证码…' : '正在提交…');
      try {
        const token = await challenge(this, sitekey, action === 'otp' ? 'otp' : 'submit', signal);
        tell(action === 'otp' ? '正在发送验证码…' : '正在提交…');
        const result = await json(`${gateway}/api/friends/${action}`, signal, { ...body, turnstileToken: token });
        signal.throwIfAborted();
        if (action === 'otp') {
          sentEmail = body.email;
          tell('验证码已发送，请查收邮件。如需重发，请稍候。', 'success');
          clearTimeout(resendTimer);
          resendTimer = setTimeout(() => {
            sentEmail = '';
            updateButtons();
          }, 60_000);
        } else {
          const url = webUrl(result.prUrl);
          form.reset();
          clearTimeout(resendTimer);
          sentEmail = '';
          updateMode();
          if (url) {
            review.href = url;
            review.hidden = false;
          }
          tell('已提交，等待站长审核。', 'success');
        }
      } catch (error) {
        if (!signal.aborted) tell(error.message, 'error');
      } finally {
        busy = false;
        fieldset.disabled = false;
        updateButtons();
        if (!signal.aborted) {
          if (!review.hidden) review.focus();
          else if (action === 'otp' && sentEmail === body.email) fields.emailCode.focus();
          else (action === 'otp' ? send : submit).focus();
        }
      }
    };

    fields.mode.addEventListener('change', () => {
      tell('');
      review.hidden = true;
      updateMode();
    }, { signal });
    fields.originalUrl.addEventListener('change', fillFriend, { signal });
    fields.verifyMethod.addEventListener('change', updateMethod, { signal });
    fields.email.addEventListener('input', updateButtons, { signal });
    send.addEventListener('click', () => {
      if (fields.email.reportValidity()) void request('otp', { email: email(), purpose: fields.mode.value });
    }, { signal });
    form.addEventListener('submit', event => {
      event.preventDefault();
      const body = Object.fromEntries(new FormData(form));
      delete body.mode;
      void request(editing() ? 'edit' : 'apply', body);
    }, { signal });

    return {
      setFriends(items) {
        friends = items;
        const selected = fields.originalUrl.value;
        fields.originalUrl.replaceChildren(new Option(items.length ? '请选择网站' : '暂无可修改的网站', ''),
          ...items.map(friend => new Option(friend.name, friend.url)));
        if (items.some(friend => friend.url === selected)) fields.originalUrl.value = selected;
        fields.originalUrl.required = true;
        retry.hidden = true;
        updateButtons();
      },
      listFailed(load) {
        retry.hidden = false;
        retry.onclick = load;
      },
    };
  }
}

export function defineFriendLinks(stylesheet) {
  if (!template || !globalThis.customElements || customElements.get('friend-links')) return;
  customElements.define('friend-links', class extends FriendLinks {
    constructor() {
      super(stylesheet);
    }
  });
}
