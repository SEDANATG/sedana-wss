import crypto from 'node:crypto';
import http from 'node:http';
import express from 'express';
import P from 'pino';
import { WebSocketServer } from 'ws';

const logger = P({ level: process.env.LOG_LEVEL || 'info' });
const app = express();
const server = http.createServer(app);
const wss = new WebSocketServer({ noServer: true });

const port = Number(process.env.SEDANA_WSS_PORT || 3040);
const secret = process.env.SEDANA_WSS_SECRET || '';
const channels = new Map();

app.use(express.json({ limit: '2mb' }));

function hmac(message) {
  return crypto.createHmac('sha256', secret).update(message).digest('hex');
}

function safeEqual(a, b) {
  const left = Buffer.from(String(a || ''), 'hex');
  const right = Buffer.from(String(b || ''), 'hex');
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

function verifyToken(token) {
  if (!secret || !token) {
    return null;
  }

  const parts = String(token).split('.');
  if (parts.length !== 3) {
    return null;
  }

  const [channel, expires, signature] = parts;
  if (!channel || !expires || Number(expires) < Math.floor(Date.now() / 1000)) {
    return null;
  }

  const expected = hmac(`${channel}|${expires}`);
  if (!safeEqual(signature, expected)) {
    return null;
  }

  return channel;
}

function requirePublishAuth(req, res, next) {
  if (!secret) {
    return res.status(503).json({ ok: false, error: 'secret_not_configured' });
  }

  const provided = req.get('x-sedana-wss-secret') || '';
  const left = Buffer.from(provided);
  const right = Buffer.from(secret);
  if (provided && left.length === right.length && crypto.timingSafeEqual(left, right)) {
    return next();
  }

  return res.status(401).json({ ok: false, error: 'unauthorized' });
}

function addClient(channel, socket) {
  if (!channels.has(channel)) {
    channels.set(channel, new Set());
  }
  channels.get(channel).add(socket);
  socket.on('close', () => {
    const clients = channels.get(channel);
    if (!clients) return;
    clients.delete(socket);
    if (clients.size === 0) {
      channels.delete(channel);
    }
  });
}

function publish(channel, payload) {
  const clients = channels.get(channel);
  if (!clients || clients.size === 0) {
    return 0;
  }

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

app.get('/health', (_req, res) => {
  res.json({ ok: true, channels: channels.size });
});

app.post('/publish', requirePublishAuth, (req, res) => {
  const channel = String(req.body?.channel || '');
  const event = String(req.body?.event || 'message');
  const data = req.body?.data || {};

  if (!channel || !/^sedana:[a-z0-9:_-]+$/i.test(channel)) {
    return res.status(400).json({ ok: false, error: 'invalid_channel' });
  }

  const sent = publish(channel, {
    event,
    data,
    at: new Date().toISOString()
  });

  return res.json({ ok: true, sent });
});

server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url || '/', 'http://localhost');
  if (url.pathname !== '/ws') {
    socket.destroy();
    return;
  }

  const channel = verifyToken(url.searchParams.get('token'));
  if (!channel) {
    socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }

  wss.handleUpgrade(req, socket, head, (ws) => {
    addClient(channel, ws);
    ws.send(JSON.stringify({
      event: 'connected',
      data: { channel },
      at: new Date().toISOString()
    }));
  });
});

server.listen(port, () => {
  logger.info({ port }, 'Sedana secure WSS bridge listening');
});
