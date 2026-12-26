#!/usr/bin/env node
'use strict';

/**
 * 创建 KV 并把 id 写回 wrangler.toml（Windows / macOS / Linux 通用）
 * 用法：npm run setup
 */
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const tomlPath = path.join(root, 'wrangler.toml');

function runWrangler(args) {
  const result = spawnSync('npx', ['wrangler', ...args], {
    cwd: root,
    encoding: 'utf8',
    shell: true
  });
  const out = `${result.stdout || ''}\n${result.stderr || ''}`;
  if (result.status !== 0) {
    console.error(out);
    throw new Error(`wrangler ${args.join(' ')} failed (${result.status})`);
  }
  return out;
}

function extractId(text) {
  const m = text.match(/id\s*=\s*["']([a-f0-9-]{10,})["']/i)
    || text.match(/\b([a-f0-9]{32})\b/i)
    || text.match(/\b([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b/i);
  return m ? m[1] : null;
}

function patchToml(id, previewId) {
  let text = fs.readFileSync(tomlPath, 'utf8');
  if (id) {
    text = text.replace(/id\s*=\s*"[^"]*"/, `id = "${id}"`);
  }
  if (previewId) {
    text = text.replace(/preview_id\s*=\s*"[^"]*"/, `preview_id = "${previewId}"`);
  }
  fs.writeFileSync(tomlPath, text, 'utf8');
}

console.log('→ 创建生产 KV：CLOUD_NOTIFY_DEVICES');
const prodOut = runWrangler(['kv', 'namespace', 'create', 'CLOUD_NOTIFY_DEVICES']);
console.log(prodOut);
const id = extractId(prodOut);
if (!id) throw new Error('未能从输出解析生产 KV id，请手动填 wrangler.toml');

console.log('→ 创建预览 KV：CLOUD_NOTIFY_DEVICES --preview');
const previewOut = runWrangler(['kv', 'namespace', 'create', 'CLOUD_NOTIFY_DEVICES', '--preview']);
console.log(previewOut);
const previewId = extractId(previewOut);
if (!previewId) throw new Error('未能从输出解析 preview KV id，请手动填 wrangler.toml');

patchToml(id, previewId);
console.log('\n✓ 已写入 wrangler.toml');
console.log(`  id = "${id}"`);
console.log(`  preview_id = "${previewId}"`);
console.log('\n下一步：');
console.log('  1) npm run vapid');
console.log('  2) npx wrangler secret put VAPID_PUBLIC_KEY / VAPID_PRIVATE_KEY / VAPID_SUBJECT');
console.log('  3) npx wrangler secret put CLOUD_NOTIFY_TOKEN');
console.log('  4) （可选）npx wrangler secret put PROXY_UPSTREAM_URL / PROXY_API_KEY');
console.log('  5) npm run deploy');
