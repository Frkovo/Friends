# @frkovo/friends

适用于静态网站的友链目录和申请表单。通过 `<friend-links>` 嵌入，用 CSS 变量和 `::part()` 接入自己的网站样式。

```sh
npm install @frkovo/friends
```

在客户端入口导入组件。

```js
import '@frkovo/friends';
```

例如在 Astro 页面中，将导入放在普通的 `<script>` 标签里。

```astro
<friend-links src="/friends.json" view="list"></friend-links>

<script>
  import '@frkovo/friends';
</script>
```

`src` 指向公开友链名单，例如 `{ "active": [{ "name": "示例博客", "url": "https://example.org/" }] }`。添加 `gateway` 以接入查活、RSS 和表单 API。网关启用 Turnstile 时，在组件上填写 `turnstile-sitekey`。

```css
friend-links {
  --friends-radius: 0.5rem;
  --friends-card-min: 14rem;
}

friend-links::part(name) {
  font-weight: 700;
}
```

[完整接入说明、组件样式和自托管网关](https://github.com/Frkovo/Friends)

许可条款见 [LICENSE](LICENSE) 和 [ADDITIONAL_TERMS.md](ADDITIONAL_TERMS.md)。
