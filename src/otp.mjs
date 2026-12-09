import crypto from 'node:crypto';
import { GatewayError } from './security.mjs';

export class OtpStore {
  constructor(secret, options = {}) {
    this.secret = secret;
    this.ttlMs = options.ttlMs ?? 10 * 60 * 1000;
    this.cooldownMs = options.cooldownMs ?? 60 * 1000;
    this.maxAttempts = options.maxAttempts ?? 5;
    this.entries = new Map();
  }

  #digest(email, code) {
    return crypto.createHmac('sha256', this.secret).update(`${email}:${code}`).digest();
  }

  issue(rawEmail, now = Date.now()) {
    const email = String(rawEmail || '').trim().toLowerCase();
    const existing = this.entries.get(email);
    if (existing && now - existing.sentAt < this.cooldownMs) {
      const waitSec = Math.max(1, Math.ceil((this.cooldownMs - (now - existing.sentAt)) / 1000));
      throw new GatewayError(429, `发送过于频繁，请在 ${waitSec} 秒后重试`, 'OTP_COOLDOWN');
    }

    const code = String(crypto.randomInt(100000, 1000000));
    this.entries.set(email, {
      hash: this.#digest(email, code),
      expiresAt: now + this.ttlMs,
      sentAt: now,
      attempts: 0,
    });

    return {
      code,
      ttlMinutes: Math.round(this.ttlMs / 60000),
    };
  }

  verify(rawEmail, rawCode, now = Date.now(), options = {}) {
    const consume = options.consume !== false;
    const email = String(rawEmail || '').trim().toLowerCase();
    const code = String(rawCode || '').trim();
    const entry = this.entries.get(email);

    if (!entry) {
      throw new GatewayError(400, '请先获取邮箱验证码', 'OTP_MISSING');
    }
    if (now > entry.expiresAt) {
      this.entries.delete(email);
      throw new GatewayError(400, '邮箱验证码已过期，请重新发送', 'OTP_EXPIRED');
    }
    if (!/^\d{6}$/.test(code)) {
      entry.attempts += 1;
      if (entry.attempts >= this.maxAttempts) {
        this.entries.delete(email);
        throw new GatewayError(400, '验证码错误次数过多，请重新获取', 'OTP_EXHAUSTED');
      }
      throw new GatewayError(400, '邮箱验证码格式错误（应为 6 位数字）', 'OTP_INVALID');
    }

    const candidate = this.#digest(email, code);
    const matches =
      candidate.length === entry.hash.length && crypto.timingSafeEqual(candidate, entry.hash);

    if (!matches) {
      entry.attempts += 1;
      if (entry.attempts >= this.maxAttempts) {
        this.entries.delete(email);
        throw new GatewayError(400, '验证码错误次数过多，请重新获取', 'OTP_EXHAUSTED');
      }
      throw new GatewayError(400, '邮箱验证码不正确', 'OTP_INVALID');
    }

    if (consume) {
      this.entries.delete(email);
    }
    return true;
  }
}
