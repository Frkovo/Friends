# Friends Gateway

给静态网站用的友链服务。网页里可以直接嵌入友链列表或申请表单。网关探测站点连通性和 RSS 更新，用邮箱验证码及回链检查处理申请和修改，再为站长创建 GitHub 审核 PR。

## 嵌入

```html
<script type="module" src="https://links.example.com/track/embed/friend-links.js"></script>
<friend-links
  src="/friends.json"
  gateway="https://links.example.com/track"
  turnstile-sitekey="your-public-site-key"
>
  <a href="/friends.json">查看友链名单</a>
</friend-links>
```

脚本会从同一目录加载 `friend-links-element.js` 和 `friend-links.css`。也可以把这三个文件复制到自己的静态资源目录。组件适用于纯 HTML、Astro、Hugo、Hexo 等能插入 HTML 和 ES 模块的网站。

使用 npm 的项目可以安装 `@frkovo/friends`，在客户端入口写 `import '@frkovo/friends'`，再使用同一个 `<friend-links>` 元素。npm 入口自带组件样式。[npm 接入示例](embed/README.md)

| 属性 | 用途 |
| --- | --- |
| `src` | 公开名单 URL，默认 `/friends.json` |
| `gateway` | 网关基地址，包含配置的前缀。省略时只展示静态名单 |
| `view` | `list` 只显示列表，`form` 只显示表单。默认两者都显示 |
| `theme` | `light` 或 `dark`，省略时使用浏览器配色 |
| `turnstile-sitekey` | 网关启用 Turnstile 时填写公开 Site Key |

名单的格式是 `{ "active": [...] }`，每项需要 `name` 与 `url`，也可包含 `description`、`avatar`、`banner`、`friendsPage`、`rss`。相对图片链接以名单 URL 为基准。希望访客可以修改已有条目时应提供完整的公开字段，表单会用这些字段预填。跨域读取名单时，名单托管站点也需允许页面来源。

## 自定义样式

组件会继承网页字体，也支持站点自己的明暗主题。用 CSS 变量调整常用样式，用 `::part()` 调整具体区域。

```css
friend-links {
  --friends-accent: #713e24;
  --friends-accent-text: white;
  --friends-radius: 0.5rem;
  --friends-card-min: 14rem;
  --friends-gap: 0.75rem;
}

friend-links::part(card) {
  border-inline-start: 3px solid var(--friends-accent);
}

friend-links::part(submit-button) {
  font-weight: 700;
}

/* 改成单列目录 */
.compact-directory {
  --friends-columns: 1fr;
}
```

| 样式范围 | CSS 变量 |
| --- | --- |
| 配色 | `--friends-text`、`--friends-muted`、`--friends-surface`、`--friends-border`、`--friends-accent`、`--friends-accent-text`、`--friends-error` |
| 布局 | `--friends-columns`、`--friends-card-min`、`--friends-gap`、`--friends-padding`、`--friends-radius`、`--friends-avatar-size`、`--friends-banner-height` |
| 字体 | `--friends-font`，用 CSS `font` 简写 |

主要部件名包括 `list`、`card`、`avatar`、`banner`、`name`、`description`、`status`、`rss-link`、`application`、`form`、`field`、`input`、`otp-button`、`submit-button`、`form-message`、`review-link`。

要跟随自己的主题开关，可同步更新组件的 `theme` 属性，或在宿主页的主题选择器下设置变量。见 [完整 HTML 示例](example/index.html)。

## 部署网关

1. 将 `.env.example` 复制为 `.env`。填写 `SITE_NAME`、`SITE_URL`、`SITE_DOMAINS`、`FRIENDS_JSON_URL` 和 `TRUSTED_DOMAINS`。`TRUSTED_DOMAINS` 填承载组件的网页来源，例如 `https://blog.example.com`。
2. 如果开放申请或修改，配置 SMTP、固定的 `OTP_SECRET`，以及 GitHub 的目标仓库、分支和 `GITHUB_FRIENDS_PATH`。目标分支须已有名单文件，结构为 `{ "active": [], "inactive": [] }`。GitHub Fine-grained PAT 对该仓库需要 **Contents** 和 **Pull requests** 的读写权限。可用 `ADMIN_EMAIL` 接收含联系邮箱的审核通知。公开名单和新 PR 正文只提供公开字段及验证结果。
3. 创建可供容器 UID 1000 写入的 `data/`。运行 `docker compose up -d --build`，网关默认监听宿主机的 `127.0.0.1:23377`。用 HTTPS 反向代理转发 `/track/`，探活路径是 `/track/health`。保持默认容器端口时可直接使用示例 Compose。
4. 按需配置 `TURNSTILE_SECRET_KEY`，把对应的 Site Key 放入组件属性，并在 Turnstile 中添加承载组件的站点域名。[Cloudflare Turnstile 接入文档](https://developers.cloudflare.com/turnstile/get-started/client-side-rendering/)

前端的 `src` 与网关的 `FRIENDS_JSON_URL` 通常指向同一份公开名单。仓库里的名单可含用于核对预留邮箱的 `emailHash`，生成公开名单时请过滤该字段。迁移网关时保留现有 `OTP_SECRET`，以继续验证已绑定邮箱。

只使用静态列表时，托管 `embed/` 和名单 JSON 即可。需要显示查活和 RSS 时设置 `gateway`，并用 `view="list"` 隐藏申请表单。

### 可选的第二探测节点

主网关使用 `/track` 前缀并设置至少 32 字符的 `PROBE_SECRET` 后，可以从另一个网络运行探测进程。把 `.env.probe.example` 复制为 `.env.probe`，配置主网关的 HTTPS 地址、相同的共享密钥和网页来源，运行 `node --env-file=.env.probe src/beijing.mjs`。探测与状态读取由该节点提供，邮箱验证和 PR 仍由主网关处理。部署在同一域名下时，可只把 `/track/api/friends/status` 转发到第二节点。

## 本地验证

网关需要 Node.js 22.12 或以上。运行 `npm ci` 后执行 `npm test`。可以把本目录交给本地静态文件服务器，从 `example/` 打开接入示例。用示例提交表单时，将静态服务器的来源加入网关 `TRUSTED_DOMAINS`。

运行 `npm run build:embed` 生成 npm 包目录 `dist/npm/`，用 `npm pack ./dist/npm --dry-run` 检查将发布的文件。

## 来源与许可

本项目从 Frk://Home 的友链网关整理而来。许可与附加条款见 [LICENSE](LICENSE) 和 [ADDITIONAL_TERMS.md](ADDITIONAL_TERMS.md)。
