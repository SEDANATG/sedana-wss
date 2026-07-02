#!/usr/bin/env node
/**
 * End-to-end security tests for sedana-wss.
 *
 * Run: node sedana-wss/test-security.mjs
 *
 * This script spawns the WSS server with test secrets, exercises the main
 * hardening controls, and exits with a non-zero code if any test fails.
 */
import crypto from 'node:crypto';
import http from 'node:http';
import { spawn } from 'node:child_process';
import WebSocket from 'ws';

const SECRET = 'testsecret';
const PUBLISH_SECRET = 'pubsecret';
const PORT = 13044;
const ALLOWED_ORIGIN = 'http://allowed.local';

function hmac(message, key) {
  return crypto.createHmac('sha256', key).update(message).digest('hex');
}

function makeToken(channel) {
  const expires = Math.floor(Date.now() / 1000) + 3600;
  return `${channel}.${expires}.${hmac(`${channel}|${expires}`, SECRET)}`;
}

function makePublishSignature(channel, event, timestamp, data) {
  return hmac(`${channel}|${event}|${timestamp}|${JSON.stringify(data ?? {})}`, PUBLISH_SECRET);
}

function request(method, path, headers = {}, body) {
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port: PORT, method, path, headers }, (res) => {
      let data = '';
      res.on('data', (chunk) => (data += chunk));
      res.on('end', () => resolve({ status: res.statusCode, body: data }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

function wsConnect(path, origin, protocols, extraHeaders = {}) {
  return new Promise((resolve) => {
    const ws = new WebSocket(`ws://127.0.0.1:${PORT}${path}`, protocols, { origin, headers: extraHeaders });
    let resolved = false;
    ws.on('open', () => {
      resolved = true;
      ws.close();
      resolve({ status: 101 });
    });
    ws.on('error', (err) => {
      if (!resolved) {
        resolved = true;
        resolve({ error: err.message });
      }
    });
    setTimeout(() => {
      if (!resolved) {
        resolved = true;
        ws.terminate();
        resolve({ error: 'timeout' });
      }
    }, 1500);
  });
}

async function run() {
  const proc = spawn('node', ['src/server.js'], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      SEDANA_WSS_PORT: String(PORT),
      SEDANA_WSS_SECRET: SECRET,
      SEDANA_WSS_PUBLISH_SECRET: PUBLISH_SECRET,
      SEDANA_WSS_ALLOWED_ORIGINS: ALLOWED_ORIGIN,
    },
    stdio: 'pipe',
  });

  // Wait for server to be ready.
  await new Promise((r) => setTimeout(r, 1500));

  const results = [];
  const channel = 'sedana:user:1:test';
  const token = makeToken(channel);
  const encodedToken = Buffer.from(token).toString('base64url');

  function check(name, condition) {
    results.push({ name, ok: condition });
    console.log(`${condition ? '✓' : '✗'} ${name}`);
  }

  try {
    // Health
    const health = await request('GET', '/health');
    check('health returns 200', health.status === 200);

    // /publish without auth
    const pubNoAuth = await request('POST', '/publish', { 'Content-Type': 'application/json' }, JSON.stringify({ channel, event: 'test' }));
    check('/publish without auth returns 401', pubNoAuth.status === 401);

    // /publish with bad signature
    const now = Date.now();
    const pubBadSig = await request('POST', '/publish', {
      'Content-Type': 'application/json',
      'X-Sedana-Wss-Timestamp': String(now),
      'X-Sedana-Wss-Signature': 'bad',
    }, JSON.stringify({ channel, event: 'test' }));
    check('/publish with bad signature returns 401', pubBadSig.status === 401);

    // /publish with valid HMAC
    const pubOk = await request('POST', '/publish', {
      'Content-Type': 'application/json',
      'X-Sedana-Wss-Timestamp': String(now),
      'X-Sedana-Wss-Signature': makePublishSignature(channel, 'test', now, {}),
    }, JSON.stringify({ channel, event: 'test', data: {} }));
    check('/publish with valid HMAC returns 200', pubOk.status === 200);

    // H8 — replay: the exact same signed request must be refused on retry.
    const pubReplay = await request('POST', '/publish', {
      'Content-Type': 'application/json',
      'X-Sedana-Wss-Timestamp': String(now),
      'X-Sedana-Wss-Signature': makePublishSignature(channel, 'test', now, {}),
    }, JSON.stringify({ channel, event: 'test', data: {} }));
    check('/publish replay with same signature is rejected', pubReplay.status === 401);

    // WebSocket: wrong origin
    const wsWrongOrigin = await wsConnect(`/ws?token=${encodeURIComponent(token)}`, 'http://evil.local');
    check('WS with wrong origin is rejected', wsWrongOrigin.status !== 101);

    // WebSocket: allowed origin + query token
    const wsQuery = await wsConnect(`/ws?token=${encodeURIComponent(token)}`, ALLOWED_ORIGIN);
    check('WS with allowed origin + query token is accepted', wsQuery.status === 101);

    // WebSocket: allowed origin + protocol token
    const wsProto = await wsConnect('/ws', ALLOWED_ORIGIN, ['sedana-token', encodedToken]);
    check('WS with allowed origin + Sec-WebSocket-Protocol token is accepted', wsProto.status === 101);

    // WebSocket: bad token
    const wsBad = await wsConnect('/ws?token=bad', ALLOWED_ORIGIN);
    check('WS with bad token is rejected', wsBad.status !== 101);

    // WebSocket: CF-Connecting-IP trusted
    const wsCF = await wsConnect(`/ws?token=${encodeURIComponent(token)}`, ALLOWED_ORIGIN, undefined, { 'CF-Connecting-IP': '1.2.3.4' });
    check('WS accepts CF-Connecting-IP header', wsCF.status === 101);

    // Rate limit: exhaust upgrade budget quickly.
    let rateLimited = false;
    for (let i = 0; i < 35; i++) {
      const r = await wsConnect(`/ws?token=${encodeURIComponent(token)}`, ALLOWED_ORIGIN, undefined, { 'X-Forwarded-For': '10.0.0.99' });
      if (r.status !== 101 && r.error && r.error.includes('429')) {
        rateLimited = true;
        break;
      }
    }
    check('WS upgrade rate-limit triggers after threshold', rateLimited);

    // Max clients per channel: open 6 sockets with the same token.
    const sockets = [];
    let maxExceeded = false;
    for (let i = 0; i < 6; i++) {
      const ws = new WebSocket(`ws://127.0.0.1:${PORT}/ws`, ['sedana-token', encodedToken], { origin: ALLOWED_ORIGIN });
      const ok = await new Promise((resolve) => {
        ws.on('open', () => resolve(true));
        ws.on('error', () => resolve(false));
        setTimeout(() => resolve(false), 1000);
      });
      if (ok) {
        sockets.push(ws);
      } else {
        maxExceeded = true;
      }
    }
    sockets.forEach((s) => s.close());
    check('WS max clients per channel is enforced', maxExceeded);

  } finally {
    proc.kill();
  }

  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} tests passed`);
  if (failed.length > 0) {
    console.error('Failed tests:', failed.map((f) => f.name));
    process.exit(1);
  }
}

run().catch((e) => {
  console.error(e);
  process.exit(1);
});
