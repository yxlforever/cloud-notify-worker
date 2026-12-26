/**
 * Cloud Notify Worker — 设备绑定 + Web Push + 任务/上下文 + /proxy 中转
 *
 * 路由：
 *   GET  /health
 *   GET  /vapid-public-key
 *   POST /register
 *   POST /presence   — 本机报活（PWA 在跑时定期打卡）
 *   POST /push
 *   DELETE /device/:id
 *   GET  /data | POST /data | POST /data/delete
 *   POST /proxy/v1/chat/completions   OpenAI 兼容中转（鉴权用 CLOUD_NOTIFY_TOKEN）
 *
 * Header: Authorization: Bearer <CLOUD_NOTIFY_TOKEN>
 * 可选上游：
 *   secret PROXY_UPSTREAM_URL / PROXY_API_KEY / PROXY_MODEL
 *   或请求头 X-Target-Base / X-Target-Key（本机透传）
 * KV 前缀：device: / task: / context:
 */
// 不能用 npm web-push：依赖 Node crypto.createECDH，CF Worker 会报 unenv 未实现
import { buildPushPayload } from '@block65/webcrypto-web-push';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Authorization, Content-Type, X-Target-Base, X-Target-Key',
  'Access-Control-Max-Age': '86400'
};

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...corsHeaders,
      ...extra
    }
  });
}

function unauthorized() {
  return json({ ok: false, error: 'unauthorized' }, 401);
}

function badRequest(message) {
  return json({ ok: false, error: message }, 400);
}

function getToken(request) {
  const header = request.headers.get('Authorization') || '';
  const m = header.match(/^Bearer\s+(.+)$/i);
  if (m) return m[1].trim();
  const url = new URL(request.url);
  return (url.searchParams.get('token') || '').trim();
}

function assertAuth(request, env) {
  const expected = (env.CLOUD_NOTIFY_TOKEN || '').trim();
  if (!expected) return { ok: false, error: 'server_missing_token' };
  const got = getToken(request);
  if (!got || got !== expected) return { ok: false, error: 'unauthorized' };
  return { ok: true };
}

const DATA_TYPES = new Set(['task', 'context']);

function deviceKey(deviceId) {
  return `device:${deviceId}`;
}

function dataKey(type, id) {
  return `${type}:${id}`;
}

function parseDataKey(key) {
  const i = String(key || '').indexOf(':');
  if (i <= 0) return null;
  const type = key.slice(0, i);
  const id = key.slice(i + 1);
  if (!DATA_TYPES.has(type) || !id) return null;
  return { type, id };
}

function normalizeDataItem(raw, fallbackType) {
  if (!raw || typeof raw !== 'object') return null;
  const type = DATA_TYPES.has(raw.type) ? raw.type : fallbackType;
  if (!DATA_TYPES.has(type)) return null;
  const id = String(raw.id || '').trim();
  if (!id) return null;
  const now = Date.now();
  const item = {
    id,
    type,
    title: String(raw.title || (type === 'task' ? '主动任务' : '上下文包')).slice(0, 120),
    chatId: raw.chatId != null ? String(raw.chatId).slice(0, 128) : '',
    chatName: String(raw.chatName || '').slice(0, 64),
    deviceId: raw.deviceId != null ? String(raw.deviceId).slice(0, 128) : '',
    mode: String(raw.mode || '').slice(0, 32),
    schedule: String(raw.schedule || '').slice(0, 64),
    enabled: raw.enabled !== false,
    summary: String(raw.summary || '').slice(0, 500),
    size: Number.isFinite(Number(raw.size)) ? Number(raw.size) : 0,
    // 与本机角色「行动冷却」对齐；主动任务按此间隔，而不是固定每小时一推
    cooldownMinutes: Math.max(1, Math.min(24 * 60, Number(raw.cooldownMinutes) || Number(raw?.payload?.cooldownMinutes) || 60)),
    quietEnabled: !(raw.quietEnabled === false || raw?.payload?.quietEnabled === false),
    quietStart: String(raw.quietStart || raw?.payload?.quietStart || '23:00').slice(0, 8),
    quietEnd: String(raw.quietEnd || raw?.payload?.quietEnd || '06:00').slice(0, 8),
    timeZone: String(raw.timeZone || raw?.payload?.timeZone || 'Asia/Shanghai').slice(0, 64),
    createdAt: Number(raw.createdAt) || now,
    updatedAt: now,
    lastRunAt: Number(raw.lastRunAt) || 0
  };
  if (raw.payload != null) {
    try {
      const encoded = JSON.stringify(raw.payload);
      // 出站提示词包可能较大；KV 远大于此，这里放宽到 ~120KB
      if (encoded.length <= 120000) item.payload = raw.payload;
      else {
        item.summary = item.summary || encoded.slice(0, 500);
        item.payload = {
          note: 'outbound-prompt-pack-overflow',
          truncated: true,
          fullChars: encoded.length,
          systemPrompt: typeof raw.payload.systemPrompt === 'string'
            ? raw.payload.systemPrompt.slice(0, 60000)
            : '',
          messages: typeof raw.payload.messages === 'string'
            ? raw.payload.messages.slice(-20000)
            : ''
        };
      }
      item.size = item.size || encoded.length;
    } catch (_) {}
  }
  return item;
}

function getVapid(env) {
  const publicKey = (env.VAPID_PUBLIC_KEY || '').trim();
  const privateKey = (env.VAPID_PRIVATE_KEY || '').trim();
  let subject = (env.VAPID_SUBJECT || 'mailto:admin@example.com').trim();
  if (subject && !/^mailto:/i.test(subject) && !/^https?:/i.test(subject)) {
    subject = `mailto:${subject}`;
  }
  if (!publicKey || !privateKey) throw new Error('missing_vapid_keys');
  return { subject, publicKey, privateKey };
}

async function listDeviceKeys(env) {
  const listed = await env.DEVICES.list({ prefix: 'device:' });
  return listed.keys.map((k) => k.name);
}

async function countPrefix(env, prefix) {
  try {
    return (await env.DEVICES.list({ prefix })).keys.length;
  } catch (_) {
    return 0;
  }
}

async function shortHash(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(buf))
    .slice(0, 8)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function stripTrailingSlash(url) {
  return String(url || '').trim().replace(/\/+$/, '');
}

function resolveUpstream(request, env) {
  const fromSecretBase = stripTrailingSlash(env.PROXY_UPSTREAM_URL || '');
  const fromHeaderBase = stripTrailingSlash(request.headers.get('X-Target-Base') || '');
  const base = fromSecretBase || fromHeaderBase;
  const fromSecretKey = String(env.PROXY_API_KEY || '').trim();
  const fromHeaderKey = String(request.headers.get('X-Target-Key') || '').trim();
  const key = fromSecretKey || fromHeaderKey;
  return {
    base,
    key,
    source: {
      base: fromSecretBase ? 'secret' : (fromHeaderBase ? 'header' : 'none'),
      key: fromSecretKey ? 'secret' : (fromHeaderKey ? 'header' : 'none')
    }
  };
}

async function handleHealth(request, env) {
  const auth = assertAuth(request, env);
  if (!auth.ok) return unauthorized();
  const [deviceCount, taskCount, contextCount] = await Promise.all([
    countPrefix(env, 'device:'),
    countPrefix(env, 'task:'),
    countPrefix(env, 'context:')
  ]);
  return json({
    ok: true,
    service: 'cloud-notify-worker',
    version: 3,
    deviceCount,
    taskCount,
    contextCount,
    vapidReady: !!(env.VAPID_PUBLIC_KEY && env.VAPID_PRIVATE_KEY),
    proxyReady: !!(env.PROXY_UPSTREAM_URL && env.PROXY_API_KEY),
    time: Date.now()
  });
}

async function handleListData(request, env) {
  const auth = assertAuth(request, env);
  if (!auth.ok) return unauthorized();

  const url = new URL(request.url);
  const typeFilter = String(url.searchParams.get('type') || '').trim();
  const prefixes = DATA_TYPES.has(typeFilter) ? [typeFilter] : ['task', 'context'];
  const items = [];

  for (const type of prefixes) {
    const listed = await env.DEVICES.list({ prefix: `${type}:` });
    for (const entry of listed.keys) {
      const raw = await env.DEVICES.get(entry.name);
      if (!raw) continue;
      try {
        const parsed = JSON.parse(raw);
        const item = normalizeDataItem({ ...parsed, type, id: parsed.id || parseDataKey(entry.name)?.id }, type);
        if (item) {
          const { payload, ...meta } = item;
          items.push({
            ...meta,
            hasPayload: payload != null
          });
        }
      } catch (_) {}
    }
  }

  items.sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
  return json({ ok: true, items, total: items.length });
}

async function handleUpsertData(request, env) {
  const auth = assertAuth(request, env);
  if (!auth.ok) return unauthorized();

  let body;
  try {
    body = await request.json();
  } catch (_) {
    return badRequest('invalid_json');
  }

  const list = Array.isArray(body?.items) ? body.items : (body ? [body] : []);
  if (!list.length) return badRequest('items_required');
  if (list.length > 40) return badRequest('too_many_items');

  const saved = [];
  for (const raw of list) {
    const existingRaw = raw?.id && raw?.type
      ? await env.DEVICES.get(dataKey(raw.type, String(raw.id).trim()))
      : null;
    let keepLastRun = 0;
    if (existingRaw) {
      try { keepLastRun = Number(JSON.parse(existingRaw).lastRunAt) || 0; } catch (_) {}
    }
    const item = normalizeDataItem({ ...raw, lastRunAt: raw.lastRunAt ?? keepLastRun }, raw?.type);
    if (!item) continue;
    await env.DEVICES.put(dataKey(item.type, item.id), JSON.stringify(item));
    const { payload, ...meta } = item;
    saved.push({ ...meta, hasPayload: payload != null });
  }

  if (!saved.length) return badRequest('no_valid_items');
  return json({ ok: true, saved, total: saved.length });
}

async function handleDeleteData(request, env) {
  const auth = assertAuth(request, env);
  if (!auth.ok) return unauthorized();

  let body;
  try {
    body = await request.json();
  } catch (_) {
    return badRequest('invalid_json');
  }

  const ids = Array.isArray(body?.ids) ? body.ids.map((id) => String(id || '').trim()).filter(Boolean) : [];
  if (!ids.length) return badRequest('ids_required');
  if (ids.length > 80) return badRequest('too_many_ids');

  let deleted = 0;
  for (const id of ids) {
    const parsed = parseDataKey(id);
    if (parsed) {
      await env.DEVICES.delete(dataKey(parsed.type, parsed.id));
      deleted += 1;
      continue;
    }
    await env.DEVICES.delete(dataKey('task', id));
    await env.DEVICES.delete(dataKey('context', id));
    deleted += 1;
  }

  return json({ ok: true, deleted });
}

async function handleVapidPublic(env) {
  const pub = (env.VAPID_PUBLIC_KEY || '').trim();
  if (!pub) return json({ ok: false, error: 'vapid_not_configured' }, 503);
  return json({ ok: true, publicKey: pub });
}

async function handleRegister(request, env) {
  const auth = assertAuth(request, env);
  if (!auth.ok) return unauthorized();

  let body;
  try {
    body = await request.json();
  } catch (_) {
    return badRequest('invalid_json');
  }

  const deviceId = String(body.deviceId || '').trim();
  const deviceName = String(body.deviceName || '').trim().slice(0, 64);
  const subscription = body.subscription;
  if (!deviceId) return badRequest('deviceId_required');
  if (!subscription || !subscription.endpoint || !subscription.keys) {
    return badRequest('subscription_required');
  }

  let prev = null;
  try {
    const rawPrev = await env.DEVICES.get(deviceKey(deviceId));
    if (rawPrev) prev = JSON.parse(rawPrev);
  } catch (_) {}

  const now = Date.now();
  const record = {
    deviceId,
    deviceName: deviceName || 'unnamed',
    subscription,
    pushEndpoint: subscription.endpoint,
    pushSubId: await shortHash(subscription.endpoint),
    boundAt: Number(prev?.boundAt) || now,
    lastSeenAt: now,
    updatedAt: now
  };

  await env.DEVICES.put(deviceKey(deviceId), JSON.stringify(record));
  return json({
    ok: true,
    deviceId,
    pushSubId: record.pushSubId,
    boundAt: record.boundAt,
    lastSeenAt: record.lastSeenAt
  });
}

async function handlePresence(request, env) {
  const auth = assertAuth(request, env);
  if (!auth.ok) return unauthorized();

  let body;
  try {
    body = await request.json();
  } catch (_) {
    return badRequest('invalid_json');
  }

  const deviceId = String(body.deviceId || '').trim();
  if (!deviceId) return badRequest('deviceId_required');

  const raw = await env.DEVICES.get(deviceKey(deviceId));
  if (!raw) return json({ ok: false, error: 'device_not_found' }, 404);

  let record;
  try {
    record = JSON.parse(raw);
  } catch (_) {
    return badRequest('device_corrupt');
  }

  const now = Date.now();
  record.lastSeenAt = now;
  record.updatedAt = now;
  if (body.deviceName) record.deviceName = String(body.deviceName).trim().slice(0, 64);
  await env.DEVICES.put(deviceKey(deviceId), JSON.stringify(record));
  return json({ ok: true, deviceId, lastSeenAt: now });
}

function awayMinutesFromEnv(env) {
  const n = Number(env.CLOUD_NOTIFY_AWAY_MINUTES);
  if (Number.isFinite(n) && n >= 5 && n <= 24 * 60) return Math.floor(n);
  return 30;
}

/** 本机还在报活 → 视为人在 PWA；超时未报活才允许云端主动 */
async function isDeviceAway(env, deviceId, now = Date.now()) {
  const id = String(deviceId || '').trim();
  if (!id) return true; // 无设备绑定时不拦
  const raw = await env.DEVICES.get(deviceKey(id));
  if (!raw) return true;
  let record;
  try {
    record = JSON.parse(raw);
  } catch (_) {
    return true;
  }
  const lastSeen = Number(record.lastSeenAt) || 0;
  if (!lastSeen) return true; // 从未报活：保持可推（兼容旧设备）
  const awayMs = awayMinutesFromEnv(env) * 60 * 1000;
  return now - lastSeen >= awayMs;
}

async function sendPushToTargets(env, { title, body, tag, deviceId, data }) {
  const message = String(body || '').slice(0, 500);
  const pushTitle = String(title || '主动消息').slice(0, 120);
  const pushTag = String(tag || `cloud-${Date.now()}`).slice(0, 64);
  const targetId = deviceId ? String(deviceId).trim() : '';

  let targets = [];
  if (targetId) {
    const raw = await env.DEVICES.get(deviceKey(targetId));
    if (!raw) return { ok: false, error: 'device_not_found', status: 404 };
    targets = [JSON.parse(raw)];
  } else {
    const keys = await listDeviceKeys(env);
    for (const key of keys) {
      const raw = await env.DEVICES.get(key);
      if (raw) targets.push(JSON.parse(raw));
    }
  }

  if (!targets.length) return { ok: false, error: 'no_devices', status: 404 };

  let vapid;
  try {
    vapid = getVapid(env);
  } catch (error) {
    return { ok: false, error: error.message || 'vapid_error', status: 503 };
  }

  const extra = data && typeof data === 'object' ? data : {};
  const payloadText = JSON.stringify({
    title: pushTitle,
    body: message,
    tag: pushTag,
    kind: extra.kind || 'push',
    type: 'cloud-notify',
    at: Date.now(),
    chatId: extra.chatId || '',
    data: extra
  });

  const results = [];
  for (const device of targets) {
    try {
      const subscription = device.subscription;
      if (!subscription?.endpoint || !subscription?.keys) {
        throw new Error('invalid_subscription');
      }
      const requestInit = await buildPushPayload(
        {
          data: payloadText,
          options: {
            ttl: 60 * 60 * 12,
            urgency: 'high'
          }
        },
        subscription,
        vapid
      );
      const pushRes = await fetch(subscription.endpoint, requestInit);
      if (!pushRes.ok) {
        const errText = await pushRes.text().catch(() => '');
        if (pushRes.status === 404 || pushRes.status === 410) {
          await env.DEVICES.delete(deviceKey(device.deviceId));
        }
        throw Object.assign(new Error(errText || `push_http_${pushRes.status}`), {
          statusCode: pushRes.status
        });
      }
      results.push({ deviceId: device.deviceId, ok: true, statusCode: pushRes.status });
    } catch (error) {
      const statusCode = error.statusCode || error.status || 0;
      if (statusCode === 404 || statusCode === 410) {
        await env.DEVICES.delete(deviceKey(device.deviceId));
      }
      results.push({
        deviceId: device.deviceId,
        ok: false,
        error: error.message || String(error),
        statusCode
      });
    }
  }

  const sent = results.filter((r) => r.ok).length;
  const firstError = results.find((r) => !r.ok);
  return {
    ok: sent > 0,
    sent,
    total: results.length,
    results,
    error: sent > 0 ? undefined : (firstError?.error || 'push_failed'),
    status: 200
  };
}

async function handlePush(request, env) {
  const auth = assertAuth(request, env);
  if (!auth.ok) return unauthorized();

  let body;
  try {
    body = await request.json();
  } catch (_) {
    return badRequest('invalid_json');
  }

  const mergedData = {
    ...(body.data && typeof body.data === 'object' ? body.data : {}),
    chatId: body.chatId || body.data?.chatId || ''
  };
  const result = await sendPushToTargets(env, {
    title: body.title,
    body: body.body || body.message,
    tag: body.tag,
    deviceId: body.deviceId,
    data: mergedData
  });
  if (result.status && result.status !== 200) {
    return json({ ok: false, error: result.error }, result.status);
  }
  return json({ ok: result.ok, sent: result.sent, total: result.total, results: result.results });
}

async function handleDeleteDevice(request, env, deviceId) {
  const auth = assertAuth(request, env);
  if (!auth.ok) return unauthorized();
  const id = decodeURIComponent(deviceId || '').trim();
  if (!id) return badRequest('deviceId_required');
  await env.DEVICES.delete(deviceKey(id));
  return json({ ok: true, deviceId: id });
}

/**
 * OpenAI 兼容中转：本机 Authorization 用 CLOUD_NOTIFY_TOKEN；
 * 上游 Key 优先 secret PROXY_API_KEY，否则 X-Target-Key。
 */
async function handleProxyChatCompletions(request, env) {
  const auth = assertAuth(request, env);
  if (!auth.ok) return unauthorized();
  if (request.method !== 'POST') return json({ ok: false, error: 'method_not_allowed' }, 405);

  const upstream = resolveUpstream(request, env);
  if (!upstream.base) {
    return json({
      ok: false,
      error: 'missing_upstream',
      hint: '设置 secret PROXY_UPSTREAM_URL，或请求头 X-Target-Base'
    }, 503);
  }
  if (!upstream.key) {
    return json({
      ok: false,
      error: 'missing_upstream_key',
      hint: '设置 secret PROXY_API_KEY，或请求头 X-Target-Key'
    }, 503);
  }

  let bodyText;
  try {
    bodyText = await request.text();
  } catch (_) {
    return badRequest('invalid_body');
  }
  if (!bodyText || bodyText.length > 2_000_000) return badRequest('body_too_large');

  let parsed;
  try {
    parsed = JSON.parse(bodyText);
  } catch (_) {
    return badRequest('invalid_json');
  }

  if (env.PROXY_MODEL && (!parsed.model || parsed.model === 'auto')) {
    parsed.model = String(env.PROXY_MODEL).trim();
    bodyText = JSON.stringify(parsed);
  }

  const targetUrl = `${upstream.base}/v1/chat/completions`;
  let upstreamRes;
  try {
    upstreamRes = await fetch(targetUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${upstream.key}`
      },
      body: bodyText
    });
  } catch (error) {
    return json({ ok: false, error: 'upstream_network', message: error.message || String(error) }, 502);
  }

  const headers = new Headers(corsHeaders);
  const ct = upstreamRes.headers.get('Content-Type') || 'application/json; charset=utf-8';
  headers.set('Content-Type', ct);
  headers.set('X-Cloud-Notify-Upstream-Base', upstream.source.base);
  headers.set('X-Cloud-Notify-Upstream-Key', upstream.source.key);

  return new Response(upstreamRes.body, {
    status: upstreamRes.status,
    headers
  });
}

async function loadTasks(env) {
  const listed = await env.DEVICES.list({ prefix: 'task:' });
  const tasks = [];
  for (const entry of listed.keys) {
    const raw = await env.DEVICES.get(entry.name);
    if (!raw) continue;
    try {
      const parsed = JSON.parse(raw);
      const item = normalizeDataItem({ ...parsed, type: 'task' }, 'task');
      if (item) tasks.push(item);
    } catch (_) {}
  }
  return tasks;
}

async function loadContextForChat(env, chatId) {
  if (!chatId) return null;
  const listed = await env.DEVICES.list({ prefix: 'context:' });
  for (const entry of listed.keys) {
    const raw = await env.DEVICES.get(entry.name);
    if (!raw) continue;
    try {
      const parsed = JSON.parse(raw);
      if (String(parsed.chatId || '') === String(chatId)) return parsed;
    } catch (_) {}
  }
  return null;
}

function hmToMinutes(hm) {
  const m = String(hm || '').trim().match(/^(\d{1,2}):(\d{2})$/);
  if (!m) return null;
  const hh = Math.max(0, Math.min(23, Number(m[1])));
  const mm = Math.max(0, Math.min(59, Number(m[2])));
  return hh * 60 + mm;
}

function localMinutesNow(timeZone = 'Asia/Shanghai', now = new Date()) {
  try {
    const parts = new Intl.DateTimeFormat('en-GB', {
      timeZone: timeZone || 'Asia/Shanghai',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false
    }).formatToParts(now);
    const hour = Number(parts.find((p) => p.type === 'hour')?.value);
    const minute = Number(parts.find((p) => p.type === 'minute')?.value);
    if (!Number.isFinite(hour) || !Number.isFinite(minute)) return null;
    return hour * 60 + minute;
  } catch (_) {
    return null;
  }
}

/** 是否处于勿扰窗（支持跨午夜，如 23:00–06:00） */
function isInQuietHours(task, now = new Date()) {
  const enabled = !(task?.quietEnabled === false || task?.payload?.quietEnabled === false);
  if (!enabled) return false;
  const start = hmToMinutes(task.quietStart || task?.payload?.quietStart || '23:00');
  const end = hmToMinutes(task.quietEnd || task?.payload?.quietEnd || '06:00');
  if (start == null || end == null) return false;
  const cur = localMinutesNow(task.timeZone || task?.payload?.timeZone || 'Asia/Shanghai', now);
  if (cur == null) return false;
  if (start === end) return true; // 全天勿扰
  if (start < end) return cur >= start && cur < end;
  return cur >= start || cur < end;
}

function shouldRunTask(task, now = Date.now()) {
  if (!task || task.enabled === false) return false;
  const mode = String(task.mode || '');
  if (mode !== 'wake' && mode !== 'cloud-generate') return false;
  // 间隔跟本机角色行动冷却走；cron 只是巡检，不会固定每小时硬推
  const cooldownMin = Math.max(
    1,
    Number(task.cooldownMinutes) || Number(task?.payload?.cooldownMinutes) || 60
  );
  const minGapMs = cooldownMin * 60 * 1000;
  if (task.lastRunAt && now - Number(task.lastRunAt) < minGapMs) return false;
  if (isInQuietHours(task, new Date(now))) return false;
  return true;
}

function formatNowForPrompt(timeZone = 'Asia/Shanghai', now = new Date()) {
  const tz = String(timeZone || 'Asia/Shanghai').trim() || 'Asia/Shanghai';
  let formatted = '';
  try {
    formatted = new Intl.DateTimeFormat('zh-CN', {
      timeZone: tz,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      weekday: 'long',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false
    }).format(now);
  } catch (_) {
    formatted = now.toISOString();
  }
  const hour = Number(
    new Intl.DateTimeFormat('en-US', { timeZone: tz, hour: 'numeric', hour12: false }).format(now)
  );
  let period = '夜里';
  if (hour >= 5 && hour < 9) period = '清晨';
  else if (hour >= 9 && hour < 12) period = '上午';
  else if (hour >= 12 && hour < 14) period = '中午';
  else if (hour >= 14 && hour < 18) period = '下午';
  else if (hour >= 18 && hour < 22) period = '晚上';
  return {
    tz,
    iso: now.toISOString(),
    local: formatted,
    hour,
    period,
    block: [
      '# 【当前时间 · 云端生成时注入】',
      `- 本地时间（${tz}）：${formatted}`,
      `- 时段：${period}`,
      `- UTC：${now.toISOString()}`,
      '请按「现在」这一刻来写主动消息，不要沿用上下文包里可能过期的旧时钟。'
    ].join('\n')
  };
}

async function generateProactiveText(env, task, contextItem) {
  const base = stripTrailingSlash(env.PROXY_UPSTREAM_URL || '');
  const key = String(env.PROXY_API_KEY || '').trim();
  const model = String(env.PROXY_MODEL || 'gpt-4o-mini').trim();
  if (!base || !key) {
    return {
      ok: false,
      text: `${task.chatName || '角色'} 想找你聊聊（云端未配置 PROXY_UPSTREAM_URL / PROXY_API_KEY，仅叫醒）`
    };
  }

  const payload = contextItem?.payload && typeof contextItem.payload === 'object'
    ? contextItem.payload
    : null;
  const systemPrompt = typeof payload?.systemPrompt === 'string' ? payload.systemPrompt.trim() : '';
  const historyText = typeof payload?.messages === 'string' ? payload.messages.trim() : '';
  const nowInfo = formatNowForPrompt(payload?.timeZone || env.CLOUD_NOTIFY_TIMEZONE || 'Asia/Shanghai');
  const nudge = [
    nowInfo.block,
    '',
    '请写一条简短主动消息（40～120字），像真人发来的推送正文。',
    '口吻自然，可点到现在的时段/时间感，但不要生硬报时。',
    '不要输出 JSON，不要解释，只输出正文。'
  ].join('\n');

  let apiMessages;
  if (systemPrompt) {
    // 优先：整套出站 system + 生成时实时时钟 + 近史 + 主动指令
    apiMessages = [
      { role: 'system', content: `${systemPrompt.slice(0, 90000)}\n\n${nowInfo.block}` },
      ...(historyText ? [{ role: 'user', content: `【近期对话】\n${historyText.slice(-24000)}` }] : []),
      { role: 'user', content: nudge }
    ];
  } else {
    const ctxParts = [];
    if (payload?.persona) ctxParts.push(`人设：${String(payload.persona).slice(0, 500)}`);
    if (payload?.memory) ctxParts.push(`记忆：${String(payload.memory).slice(0, 700)}`);
    if (payload?.recent) ctxParts.push(`近聊：${String(payload.recent).slice(0, 500)}`);
    if (payload?.todos) ctxParts.push(`待办：${String(payload.todos).slice(0, 300)}`);
    if (payload?.myPersona) ctxParts.push(`对方：${String(payload.myPersona).slice(0, 160)}`);
    const ctxNote = ctxParts.length
      ? ctxParts.join('\n')
      : (contextItem?.summary
        || (payload ? JSON.stringify(payload).slice(0, 800) : '无额外上下文'));
    apiMessages = [
      { role: 'system', content: `你写短推送正文，口语自然。\n\n${nowInfo.block}` },
      {
        role: 'user',
        content: [
          `你是「${task.chatName || payload?.chatName || '角色'}」。`,
          `上下文：\n${ctxNote}`,
          nudge
        ].join('\n')
      }
    ];
  }

  try {
    const res = await fetch(`${base}/v1/chat/completions`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${key}`
      },
      body: JSON.stringify({
        model,
        temperature: 0.85,
        max_tokens: 200,
        messages: apiMessages
      })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      return { ok: false, text: `${task.chatName || '角色'} 发来一条消息（云端生成失败）` };
    }
    const text = data?.choices?.[0]?.message?.content;
    if (typeof text === 'string' && text.trim()) return { ok: true, text: text.trim().slice(0, 500) };
    return { ok: false, text: `${task.chatName || '角色'} 想你了` };
  } catch (_) {
    return { ok: false, text: `${task.chatName || '角色'} 想找你（网络异常）` };
  }
}

async function runScheduledProactive(env) {
  const tasks = await loadTasks(env);
  const now = Date.now();
  const ran = [];
  const skippedPresent = [];
  const awayMin = awayMinutesFromEnv(env);

  for (const task of tasks) {
    if (!shouldRunTask(task, now)) continue;

    // 人还在 PWA（近期有报活）→ 跳过，等离开后再按冷却推
    const away = await isDeviceAway(env, task.deviceId, now);
    if (!away) {
      skippedPresent.push(task.id);
      continue;
    }

    let title = `${task.chatName || '主动消息'}`;
    let body = '点开 App 查看';
    let kind = 'wake';

    if (task.mode === 'cloud-generate') {
      const ctx = await loadContextForChat(env, task.chatId);
      const gen = await generateProactiveText(env, task, ctx);
      body = gen.text;
      kind = 'cloud-generate';
      title = task.chatName ? `${task.chatName}` : '主动消息';
    } else {
      body = `${task.chatName || '有人'}想找你聊聊，点开写入消息。`;
    }

    const push = await sendPushToTargets(env, {
      title,
      body,
      tag: `proactive-${task.id}-${now}`,
      deviceId: task.deviceId || '',
      data: { chatId: task.chatId || '', mode: task.mode, kind }
    });

    task.lastRunAt = now;
    task.updatedAt = now;
    await env.DEVICES.put(dataKey('task', task.id), JSON.stringify(task));
    ran.push({
      taskId: task.id,
      mode: task.mode,
      pushOk: !!push.ok,
      sent: push.sent || 0
    });
  }

  return {
    ok: true,
    ran,
    count: ran.length,
    skippedPresent,
    awayMinutes: awayMin,
    at: now
  };
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';

    try {
      if (request.method === 'GET' && (path === '/' || path === '/health')) {
        return handleHealth(request, env);
      }
      if (request.method === 'GET' && path === '/vapid-public-key') {
        return handleVapidPublic(env);
      }
      if (request.method === 'POST' && path === '/register') {
        return handleRegister(request, env);
      }
      if (request.method === 'POST' && path === '/presence') {
        return handlePresence(request, env);
      }
      if (request.method === 'POST' && path === '/push') {
        return handlePush(request, env);
      }
      if (request.method === 'GET' && path === '/data') {
        return handleListData(request, env);
      }
      if (request.method === 'POST' && path === '/data') {
        return handleUpsertData(request, env);
      }
      if (request.method === 'POST' && path === '/data/delete') {
        return handleDeleteData(request, env);
      }
      if (path === '/proxy/v1/chat/completions') {
        return handleProxyChatCompletions(request, env);
      }
      const del = path.match(/^\/device\/([^/]+)$/);
      if (request.method === 'DELETE' && del) {
        return handleDeleteDevice(request, env, del[1]);
      }
      return json({ ok: false, error: 'not_found', path }, 404);
    } catch (error) {
      return json({ ok: false, error: error.message || String(error) }, 500);
    }
  },

  async scheduled(_event, env, ctx) {
    ctx.waitUntil(runScheduledProactive(env));
  }
};
