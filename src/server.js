import crypto from 'node:crypto';
import net from 'node:net';
import http from 'node:http';
import express from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import P from 'pino';
import { WebSocketServer } from 'ws';

const logger = P({ level: process.env.LOG_LEVEL || 'info' });
const app = express();
const server = http.createServer(app);
const wss = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 });

const port = Number(process.env.SEDANA_WSS_PORT || 3040);
const secret = process.env.SEDANA_WSS_SECRET || '';
const publishSecret = process.env.SEDANA_WSS_PUBLISH_SECRET || '';
const allowedOrigins = new Set(
  (process.env.SEDANA_WSS_ALLOWED_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
);
const publishAllowedIPs = new Set(
  (process.env.SEDANA_WSS_PUBLISH_ALLOWED_IPS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
);

const channels = new Map();
const upgradeAttempts = new Map();

// ─── /publish anti-replay cache (H8) ───────────────────────────────────
// A captured valid /publish request is replayable within the clock-skew
// window because the signature is deterministic. The signature already binds
// channel|event|timestamp|data, so an identical signature == a literal replay
// (same payload at the same ms). We refuse the second occurrence and keep the
// entry for the full skew window + buffer so a late retransmit is also caught.
const publishSeen = new Map(); // signature -> expiresAt (ms)

// ─── Trusted-proxy model ───────────────────────────────────────────────
// Forwarded headers (CF-Connecting-IP, X-Forwarded-For) are only trustworthy
// when the immediate TCP peer is one of our own proxies (cloudflared on a
// docker private network, or loopback). A public-internet peer is NOT trusted:
// its forwarded headers are client-controlled and spoofable, so we use the
// peer address directly. This prevents the rate-limit / IP-allowlist bypass
// where an attacker sets CF-Connecting-IP / X-Forwarded-For to rotate keys.
const trustedProxies = new net.BlockList();
trustedProxies.addSubnet('127.0.0.0', 8, 'IPv4');      // loopback
trustedProxies.addSubnet('10.0.0.0', 8, 'IPv4');       // private (RFC1918)
trustedProxies.addSubnet('172.16.0.0', 12, 'IPv4');    // private (RFC1918)
trustedProxies.addSubnet('192.168.0.0', 16, 'IPv4');   // private (RFC1918)
trustedProxies.addSubnet('169.254.0.0', 16, 'IPv4');   // link-local
trustedProxies.addSubnet('::1', 128, 'IPv6');          // loopback
trustedProxies.addSubnet('fc00::', 7, 'IPv6');          // private (ULA)
trustedProxies.addSubnet('fe80::', 10, 'IPv6');         // link-local
// Optional extra trusted proxy CIDRs/IPs (e.g. a public reverse-proxy egress
// not on a private network): SEDANA_WSS_TRUSTED_PROXIES=1.2.3.0/24,5.6.7.8
for (const entry of (process.env.SEDANA_WSS_TRUSTED_PROXIES || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean)) {
  const slash = entry.indexOf('/');
  if (slash !== -1) {
    const addr = entry.slice(0, slash);
    const fam = net.isIP(addr) === 6 ? 'IPv6' : 'IPv4';
    if (net.isIP(addr)) trustedProxies.addSubnet(addr, Number(entry.slice(slash + 1)), fam);
  } else if (net.isIP(entry)) {
    trustedProxies.addAddress(entry, net.isIP(entry) === 6 ? 'IPv6' : 'IPv4');
  }
}

function normalizeIP(ip) {
  if (!ip) return '';
  // Strip IPv4-mapped IPv6 prefix so private IPv4 subnets match.
  return String(ip).replace(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i, '$1');
}

function isTrustedProxy(ip) {
  if (!ip) return false;
  const fam = net.isIP(ip);
  if (fam === 4) return trustedProxies.check(ip, 'IPv4');
  if (fam === 6) return trustedProxies.check(ip, 'IPv6');
  return false;
}

const MAX_CLIENTS_PER_CHANNEL = 5;
const HEARTBEAT_INTERVAL_MS = 30000;
const PUBLISH_CLOCK_SKEW_MS = 60000;
const PUBLISH_REPLAY_TTL_MS = PUBLISH_CLOCK_SKEW_MS + 5000;
const UPGRADE_RATE_LIMIT_WINDOW_MS = 60000;
const UPGRADE_RATE_LIMIT_MAX = 30;

let warnedMissingPublishSecret = false;
let warnedMissingOriginAllowlist = false;

app.use(helmet());
app.use(express.json({ limit: '2mb' }));

function hmac(message, key = secret) {
  if (!key) return '';
  return crypto.createHmac('sha256', key).update(message).digest('hex');
}

function safeEqual(a, b) {
  const left = Buffer.from(String(a || ''), 'hex');
  const right = Buffer.from(String(b || ''), 'hex');
  if (left.length !== right.length) return false;
  return crypto.timingSafeEqual(left, right);
}

function verifyToken(token) {
  if (!secret || !token) return null;

  const parts = String(token).split('.');
  if (parts.length !== 3) return null;

  const [channel, expires, signature] = parts;
  if (!channel || !expires) return null;

  // B5 — strict expiry. Number('abc') is NaN, and NaN < anything is false, so a
  // malformed expiry used to bypass the check. Reject non-finite values.
  const exp = Number(expires);
  if (!Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) {
    return null;
  }

  const expected = hmac(`${channel}|${expires}`);
  if (!safeEqual(signature, expected)) return null;

  return channel;
}

function getClientIP(req) {
  const peer = normalizeIP(req.socket.remoteAddress || '');

  // Only honor forwarded headers when the immediate peer is one of our own
  // proxies. Cloudflare overwrites CF-Connecting-IP with the real client, and
  // the closest trusted proxy appends the real client as the last XFF entry.
  if (isTrustedProxy(peer)) {
    const cf = req.headers['cf-connecting-ip'];
    if (cf) {
      const ip = String(cf).split(',')[0].trim();
      if (net.isIP(ip)) return ip;
    }
    const forwarded = req.headers['x-forwarded-for'];
    if (forwarded) {
      const ips = forwarded.split(',').map((s) => s.trim()).filter(Boolean);
      const last = ips[ips.length - 1];
      if (last && net.isIP(last)) return last;
    }
  }

  // Direct (non-proxied) access: use the actual connection peer and ignore
  // client-supplied forwarded headers, which would be spoofable.
  return peer || 'unknown';
}

// H9 — origin allowlist fails CLOSED by default. A missing allowlist must not
// mean "accept any origin" in production. Set SEDANA_WSS_ORIGIN_FAIL_OPEN=1 to
// opt back into the old dev-only behavior (e.g. local testing without origins).
const ORIGIN_FAIL_OPEN = process.env.SEDANA_WSS_ORIGIN_FAIL_OPEN === '1';

function isOriginAllowed(req) {
  if (allowedOrigins.size === 0) {
    if (ORIGIN_FAIL_OPEN) {
      if (!warnedMissingOriginAllowlist) {
        logger.warn('SEDANA_WSS_ALLOWED_ORIGINS is not configured; failing open (dev only)');
        warnedMissingOriginAllowlist = true;
      }
      return true;
    }
    if (!warnedMissingOriginAllowlist) {
      logger.warn('SEDANA_WSS_ALLOWED_ORIGINS is not configured; rejecting all upgrades (fail-closed)');
      warnedMissingOriginAllowlist = true;
    }
    return false;
  }
  const origin = req.headers.origin;
  if (!origin) return false;
  return allowedOrigins.has(origin);
}

function checkUpgradeRateLimit(ip) {
  const now = Date.now();
  const entry = upgradeAttempts.get(ip);
  if (!entry || entry.resetAt < now) {
    upgradeAttempts.set(ip, { count: 1, resetAt: now + UPGRADE_RATE_LIMIT_WINDOW_MS });
    return true;
  }
  entry.count += 1;
  return entry.count <= UPGRADE_RATE_LIMIT_MAX;
}

function extractTokenFromRequest(req, url) {
  const protocols = req.headers['sec-websocket-protocol'];
  if (protocols) {
    const parts = protocols.split(',').map((s) => s.trim());
    const idx = parts.indexOf('sedana-token');
    if (idx !== -1 && parts[idx + 1]) {
      try {
        // The actual token is base64url-encoded because the raw token may
        // contain characters (e.g. ':') that are not valid in a subprotocol
        // token per RFC 6455.
        return Buffer.from(parts[idx + 1], 'base64url').toString('utf8');
      } catch {
        return null;
      }
    }
  }
  // Fallback to query string for backward compatibility
  return url.searchParams.get('token');
}

function isPublishIPAllowed(req) {
  if (publishAllowedIPs.size === 0) return true;
  return publishAllowedIPs.has(getClientIP(req));
}

function requirePublishAuth(req, res, next) {
  if (!secret && !publishSecret) {
    logger.warn('publish rejected: no secret configured');
    return res.status(503).json({ ok: false, error: 'secret_not_configured' });
  }

  if (!isPublishIPAllowed(req)) {
    logger.warn({ ip: getClientIP(req) }, 'publish rejected: ip not allowed');
    return res.status(403).json({ ok: false, error: 'ip_not_allowed' });
  }

  // Prefer HMAC signed requests when a publish secret is configured.
  if (publishSecret) {
    const timestamp = parseInt(req.get('x-sedana-wss-timestamp') || '0', 10);
    const signature = req.get('x-sedana-wss-signature') || '';
    const channel = String(req.body?.channel || '');
    const event = String(req.body?.event || 'message');
    const now = Date.now();

    if (!timestamp || Math.abs(now - timestamp) > PUBLISH_CLOCK_SKEW_MS) {
      return res.status(401).json({ ok: false, error: 'invalid_timestamp' });
    }

    // The `data` field is the actual broadcast payload — it MUST be covered by
    // the signature. Signing only channel|event|timestamp would let an attacker
    // who captures one valid request tamper with `data` and replay it within
    // the skew window. Canonical JSON here must match the publisher's encoder.
    let dataJson;
    try {
      dataJson = JSON.stringify(req.body?.data ?? {});
    } catch {
      return res.status(400).json({ ok: false, error: 'invalid_data' });
    }

    const expected = hmac(`${channel}|${event}|${timestamp}|${dataJson}`, publishSecret);
    if (!safeEqual(signature, expected)) {
      return res.status(401).json({ ok: false, error: 'invalid_signature' });
    }

    // H8 — anti-replay. An identical signature means the exact same payload at
    // the exact same millisecond, i.e. a captured request being replayed within
    // the skew window. Refuse the duplicate and keep the entry for the full TTL.
    const nowMs = Date.now();
    const seen = publishSeen.get(signature);
    if (seen && seen > nowMs) {
      logger.warn({ channel, event }, 'publish rejected: replay detected');
      return res.status(401).json({ ok: false, error: 'replay_detected' });
    }
    publishSeen.set(signature, nowMs + PUBLISH_REPLAY_TTL_MS);

    return next();
  }

  // Backward compatibility: accept the legacy shared-secret header.
  if (!warnedMissingPublishSecret) {
    logger.warn('SEDANA_WSS_PUBLISH_SECRET is not configured; falling back to legacy shared-secret header');
    warnedMissingPublishSecret = true;
  }

  const provided = req.get('x-sedana-wss-secret') || '';
  const left = Buffer.from(provided);
  const right = Buffer.from(secret);
  if (provided && left.length === right.length && crypto.timingSafeEqual(left, right)) {
    return next();
  }

  return res.status(401).json({ ok: false, error: 'unauthorized' });
}

const publishRateLimiter = rateLimit({
  windowMs: 60000,
  max: 100,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => getClientIP(req),
  handler: (_req, res) => {
    res.status(429).json({ ok: false, error: 'rate_limited' });
  },
});

function addClient(channel, socket) {
  if (!channels.has(channel)) {
    channels.set(channel, new Set());
  }
  const clients = channels.get(channel);
  clients.add(socket);
  socket.isAlive = true;
  socket.on('pong', () => {
    socket.isAlive = true;
  });
  socket.on('close', () => {
    clients.delete(socket);
    if (clients.size === 0) {
      channels.delete(channel);
    }
  });
}

function publish(channel, payload) {
  const clients = channels.get(channel);
  if (!clients || clients.size === 0) return 0;

  const message = JSON.stringify(payload);
  let sent = 0;
  for (const client of clients) {
    if (client.readyState === client.OPEN) {
      client.send(message);
      sent += 1;
    }
  }
  return sent;
}

const heartbeatInterval = setInterval(() => {
  for (const [channel, clients] of channels) {
    for (const client of clients) {
      if (!client.isAlive) {
        logger.debug({ channel }, 'terminating idle websocket');
        client.terminate();
        continue;
      }
      client.isAlive = false;
      client.ping();
    }
  }
}, HEARTBEAT_INTERVAL_MS);

// Cleanup expired upgrade-rate-limit + publish-replay entries every 5 minutes.
const cleanupInterval = setInterval(() => {
  const now = Date.now();
  for (const [ip, entry] of upgradeAttempts) {
    if (entry.resetAt < now) {
      upgradeAttempts.delete(ip);
    }
  }
  for (const [sig, expiresAt] of publishSeen) {
    if (expiresAt <= now) {
      publishSeen.delete(sig);
    }
  }
}, 300000);

app.get('/health', (_req, res) => {
  res.json({ ok: true });
});

app.post('/publish', publishRateLimiter, requirePublishAuth, (req, res) => {
  const channel = String(req.body?.channel || '');
  const event = String(req.body?.event || 'message');
  const data = req.body?.data ?? {};

  if (!channel || !/^sedana:[a-z0-9:_-]+$/i.test(channel)) {
    return res.status(400).json({ ok: false, error: 'invalid_channel' });
  }

  const sent = publish(channel, {
    event,
    data,
    at: new Date().toISOString(),
  });

  logger.info({ channel, event, sent }, 'published');
  return res.json({ ok: true, sent });
});

server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url || '/', 'http://localhost');
  if (url.pathname !== '/ws') {
    socket.destroy();
    return;
  }

  const clientIP = getClientIP(req);

  if (!isOriginAllowed(req)) {
    logger.warn({ origin: req.headers.origin, ip: clientIP }, 'websocket upgrade rejected: origin not allowed');
    socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }

  if (!checkUpgradeRateLimit(clientIP)) {
    logger.warn({ ip: clientIP }, 'websocket upgrade rejected: rate limited');
    socket.write('HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }

  const token = extractTokenFromRequest(req, url);
  const channel = verifyToken(token);
  if (!channel) {
    logger.warn({ ip: clientIP }, 'websocket upgrade rejected: invalid token');
    socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }

  const clients = channels.get(channel);
  if (clients && clients.size >= MAX_CLIENTS_PER_CHANNEL) {
    logger.warn({ channel, ip: clientIP }, 'websocket upgrade rejected: channel full');
    socket.write('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }

  wss.handleUpgrade(req, socket, head, (ws) => {
    addClient(channel, ws);
    logger.info({ channel, ip: clientIP }, 'websocket client connected');
    ws.send(JSON.stringify({
      event: 'connected',
      data: { channel },
      at: new Date().toISOString(),
    }));
  });
});

server.listen(port, () => {
  logger.info({ port }, 'Sedana secure WSS bridge listening');
});

// Ensure intervals are cleaned up on exit for cleaner test runs.
process.on('SIGTERM', () => {
  clearInterval(heartbeatInterval);
  clearInterval(cleanupInterval);
  server.close();
});
