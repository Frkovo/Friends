import fs from 'node:fs/promises';
import path from 'node:path';
import nodemailer from 'nodemailer';
import { GatewayError } from './security.mjs';

function escapeHtml(raw) {
  return String(raw ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderTemplate(template, vars) {
  return template.replace(/\{\{(\w+)\}\}/g, (_, key) => escapeHtml(vars[key] ?? ''));
}

export function createMailer(config) {
  const configured = Boolean(config.smtp.host && config.smtp.user && config.smtp.pass);
  const transporter = configured
    ? nodemailer.createTransport({
        host: config.smtp.host,
        port: config.smtp.port,
        secure: config.smtp.secure,
        auth: {
          user: config.smtp.user,
          pass: config.smtp.pass,
        },
      })
    : null;

  async function loadTpl(filename) {
    return fs.readFile(path.join(config.mailTplDir, filename), 'utf8');
  }

  return {
    configured,
    async sendOtp(to, { code, ttlMinutes }, purpose = 'apply') {
      if (!transporter) {
        throw new GatewayError(503, '网关暂未配置 SMTP 发信服务，请联系站长或使用评论区提交', 'SMTP_UNCONFIGURED');
      }
      const action = purpose === 'edit' ? '修改友链信息' : '提交友链申请';
      const title = purpose === 'edit' ? '友链修改' : '友链申请';
      const tpl = await loadTpl('otp.html');
      const html = renderTemplate(tpl, {
        site_name: config.siteName,
        site_url: config.siteUrl,
        code,
        ttl_minutes: String(ttlMinutes),
        action,
        title,
      });
      await transporter.sendMail({
        from: config.smtp.from,
        to,
        subject: `[${config.siteName}] ${title}邮箱验证码：${code}`,
        text: `你正在向 ${config.siteName} ${action}，验证码为 ${code}（${ttlMinutes} 分钟内有效）。`,
        html,
      });
    },
    async sendAdminApplyNotice(data) {
      if (!transporter || !config.adminEmail) return;
      const tpl = await loadTpl('admin-apply.html');
      const html = renderTemplate(tpl, {
        site_name: config.siteName,
        site_url: config.siteUrl,
        kind_label: data.kind === 'edit' ? '友链修改' : '新的友链申请',
        friend_name: data.name,
        friend_url: data.url,
        friend_desc: data.description,
        friend_email: data.email,
        verify_summary: data.verifySummary,
        pr_url: data.prUrl,
        pr_number: String(data.prNumber ?? ''),
      });
      await transporter.sendMail({
        from: config.smtp.from,
        to: config.adminEmail,
        subject: `[${config.siteName}] ${data.kind === 'edit' ? '友链修改' : '新的友链申请'} PR #${data.prNumber ?? ''}（${data.name}）`,
        text: `收到${data.kind === 'edit' ? '友链修改' : '新友链申请'}：${data.name} (${data.url})\n验证状态：${data.verifySummary}\n审核 PR：${data.prUrl}`,
        html,
      });
    },
  };
}
