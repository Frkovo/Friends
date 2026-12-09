import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DualMonitor, authorized, mergeSnapshot } from '../src/dual.mjs';

const now = Date.parse('2026-12-08T12:00:00Z');
const probe = (status, latencyMs, checkedAt = new Date(now).toISOString()) => ({ url: 'https://example.com/', status, statusCode: status === 'offline' ? null : status === 'warn' ? 403 : 200, latencyMs, checkedAt });
test('merge selects one consistent fresh result and handles missing or expired probes', () => {
  const local = { checkedAt: new Date(now).toISOString(), items: [{ name: 'Example', ...probe('online', 300), rss: { status: 'ok' } }] };
  let result = mergeSnapshot(local, { items: [probe('online', 50)] }, now).items[0];
  assert.equal(result.node, 'beijing'); assert.equal(result.latencyMs, 50); assert.equal(result.rss.status, 'ok');
  result = mergeSnapshot({ ...local, items: [{...local.items[0], ...probe('warn', 5000), statusCode: 200}] }, {items: [probe('warn', 100)]}, now).items[0];
  assert.equal(result.node, 'london'); assert.equal(result.statusCode, 200);
  result = mergeSnapshot({ ...local, items: [{...local.items[0], ...probe('offline', 8000)}] }, {items: [probe('warn', 100)]}, now).items[0];
  assert.equal(result.status, 'warn'); assert.equal(result.statusCode, 403);
  result = mergeSnapshot({ ...local, items: [{...local.items[0], ...probe('offline', 8000)}] }, null, now).items[0];
  assert.equal(result.status, 'unknown'); assert.equal(result.latencyMs, null);
  result = mergeSnapshot({ ...local, items: [{...local.items[0], ...probe('offline', 8000)}] }, {items: [probe('offline', 9000)]}, now).items[0];
  assert.equal(result.status, 'offline'); assert.equal(result.latencyMs, null); assert.equal(result.node, 'london');
  result = mergeSnapshot({ ...local, items: [{...local.items[0], ...probe('offline', 9000)}] }, {items: [probe('offline', 8000)]}, now).items[0];
  assert.equal(result.node, 'london');
  result = mergeSnapshot(local, {items: [probe('online', 10, new Date(now - 151 * 60000).toISOString())]}, now + 151 * 60000).items[0];
  assert.equal(result.status, 'unknown');
});
test('shared secret, list version, validation, persistence and replay protection', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'friends-dual-'));
  try {
    const secret = 'a'.repeat(32);
    assert.equal(authorized(`Bearer ${secret}`, secret), true); assert.equal(authorized('Bearer bad', secret), false); assert.equal(authorized('', ''), false);
    const item = probe('online', 42, new Date().toISOString());
    const monitor = { getSnapshot: () => ({ checkedAt: item.checkedAt, items: [{ name: 'Example', ...item }] }) };
    const dual = new DualMonitor(monitor, { dataDir: dir, probeMaxAgeMs: 150 * 60000 });
    const body = { node: 'beijing', version: dual.list().version, items: [item] };
    await assert.rejects(dual.accept({ ...body, version: 'old' }));
    await assert.rejects(dual.accept({ ...body, items: [{...item, url: 'https://other.example/'}] }));
    await dual.accept(body);
    const loaded = new DualMonitor(monitor, { dataDir: dir, probeMaxAgeMs: 150 * 60000 });
    await loaded.init(); assert.equal(loaded.remote.items[0].url, item.url);
    await assert.rejects(dual.accept({ ...body, items: [{...item, checkedAt: new Date(Date.now() - 60000).toISOString()}] }));
  } finally { await fs.rm(dir, { recursive: true, force: true }); }
});


test('gateway protects internal routes and publishes merged snapshots', async () => {
  const { createGatewayServer } = await import('../src/server.mjs');
  const { loadConfig } = await import('../src/config.mjs');
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'friends-dual-http-'));
  const secret = 'z'.repeat(32), checkedAt = new Date().toISOString();
  const monitor = { init: async () => {}, stop: () => {}, getSnapshot: () => ({ checkedAt, items: [{name: 'Example', ...probe('online', 200, checkedAt)}] }) };
  const config = loadConfig({ DATA_DIR: dir, PROBE_SECRET: secret, TRUSTED_DOMAINS: 'https://www.frkovo.cn' });
  const gateway = await createGatewayServer({ config, monitor, startMonitor: false });
  await new Promise(resolve => gateway.server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${gateway.server.address().port}/track`;
  const headers = { Authorization: `Bearer ${secret}` };
  try {
    assert.equal((await fetch(`${base}/internal/probes/list`)).status, 401);
    const list = await (await fetch(`${base}/internal/probes/list`, {headers})).json();
    const post = body => fetch(`${base}/internal/probes/results`, { method: 'POST', headers: {...headers, 'Content-Type': 'application/json'}, body: JSON.stringify(body) });
    assert.equal((await post({ node: 'beijing', version: 'bad', items: [] })).status, 400);
    assert.equal((await post({ node: 'beijing', version: list.version, items: [probe('online', 80, checkedAt)] })).status, 200);
    const response = await fetch(`${base}/api/friends/status`, {headers: {Origin: 'https://www.frkovo.cn'}});
    assert.equal(response.headers.get('cache-control'), 'no-store');
    assert.equal(response.headers.get('access-control-allow-origin'), 'https://www.frkovo.cn');
    const result = await response.json(); assert.equal(result.items[0].node, 'beijing'); assert.equal(result.items[0].latencyMs, 80);
  } finally { await gateway.close(); await fs.rm(dir, { recursive: true, force: true }); }
});
