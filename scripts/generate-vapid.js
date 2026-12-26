#!/usr/bin/env node
'use strict';

const webpush = require('web-push');
const keys = webpush.generateVAPIDKeys();

console.log(`
# 把下面三行分别写入 Cloudflare secrets：
#   npx wrangler secret put VAPID_PUBLIC_KEY
#   npx wrangler secret put VAPID_PRIVATE_KEY
#   npx wrangler secret put VAPID_SUBJECT

VAPID_PUBLIC_KEY=${keys.publicKey}
VAPID_PRIVATE_KEY=${keys.privateKey}
VAPID_SUBJECT=mailto:you@example.com

# 另设访问 Token（与本机 App 一致）：
#   npx wrangler secret put CLOUD_NOTIFY_TOKEN
`);
