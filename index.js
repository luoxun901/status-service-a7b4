// Small Node.js status service with a WebSocket endpoint.
// Configuration comes from environment variables: PORT, UUID, WS_PATH.
'use strict';
const http = require('http');
const net = require('net');
const dgram = require('dgram');
const crypto = require('crypto');

const PORT = parseInt(process.env.PORT || '3000', 10);
const UUID = (process.env.UUID || '').toLowerCase();
const WS_PATH = process.env.WS_PATH || '/ws';
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function uuidBytes(u) {
  const hex = u.replace(/-/g, '');
  if (!/^[0-9a-f]{32}$/.test(hex)) return null;
  return Buffer.from(hex, 'hex');
}
const UUID_BUF = uuidBytes(UUID);

function log(...a) { console.log('[app]', ...a); }

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/health') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
    return;
  }
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end('<!doctype html><title>Status</title><h1>Status</h1><p>Node.js app is running.</p>');
});

// ---- WebSocket framing (server side, no dependencies) ----
function encodeFrame(opcode, payload) {
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  header[0] = 0x80 | opcode;
  return Buffer.concat([header, payload]);
}

// Incremental frame parser. Calls onMessage(Buffer) for complete
// data messages, onPing(payload), onClose().
class FrameParser {
  constructor(onMessage, onPing, onClose) {
    this.buf = Buffer.alloc(0);
    this.fragments = [];
    this.fragmentOpcode = 0;
    this.onMessage = onMessage;
    this.onPing = onPing;
    this.onClose = onClose;
  }
  push(chunk) {
    this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
    for (;;) {
      const frame = this.tryParse();
      if (!frame) return;
      const { fin, opcode, payload } = frame;
      if (opcode === 0x8) { this.onClose(); return; }
      if (opcode === 0x9) { this.onPing(payload); continue; }
      if (opcode === 0xa) { continue; } // pong
      if (opcode === 0x0) {
        this.fragments.push(payload);
        if (fin) {
          const msg = Buffer.concat(this.fragments);
          this.fragments = [];
          this.onMessage(msg);
        }
        continue;
      }
      // text (0x1) or binary (0x2)
      if (fin) {
        this.onMessage(payload);
      } else {
        this.fragmentOpcode = opcode;
        this.fragments = [payload];
      }
    }
  }
  tryParse() {
    const b = this.buf;
    if (b.length < 2) return null;
    const fin = (b[0] & 0x80) !== 0;
    const opcode = b[0] & 0x0f;
    const masked = (b[1] & 0x80) !== 0;
    let len = b[1] & 0x7f;
    let offset = 2;
    if (len === 126) {
      if (b.length < offset + 2) return null;
      len = b.readUInt16BE(offset);
      offset += 2;
    } else if (len === 127) {
      if (b.length < offset + 8) return null;
      const big = b.readBigUInt64BE(offset);
      if (big > BigInt(64 * 1024 * 1024)) throw new Error('frame too large');
      len = Number(big);
      offset += 8;
    }
    let maskKey = null;
    if (masked) {
      if (b.length < offset + 4) return null;
      maskKey = b.subarray(offset, offset + 4);
      offset += 4;
    }
    if (b.length < offset + len) return null;
    let payload = b.subarray(offset, offset + len);
    if (masked) {
      payload = Buffer.from(payload);
      for (let i = 0; i < payload.length; i++) payload[i] ^= maskKey[i & 3];
    } else {
      payload = Buffer.from(payload);
    }
    this.buf = b.subarray(offset + len);
    return { fin, opcode, payload };
  }
}

// ---- VLESS header ----
// Returns { version, command, host, port, headerLen } or null if more
// bytes are needed. Throws on an invalid header.
function parseVlessHeader(buf) {
  if (buf.length < 18) return null;
  const version = buf[0];
  const id = buf.subarray(1, 17);
  if (!UUID_BUF || !crypto.timingSafeEqual(Buffer.from(id), UUID_BUF)) {
    throw new Error('unauthorized');
  }
  const addonLen = buf[17];
  let offset = 18 + addonLen;
  if (buf.length < offset + 4) return null;
  const command = buf[offset]; offset += 1;
  const port = buf.readUInt16BE(offset); offset += 2;
  const addrType = buf[offset]; offset += 1;
  let host;
  if (addrType === 1) {
    if (buf.length < offset + 4) return null;
    host = Array.from(buf.subarray(offset, offset + 4)).join('.');
    offset += 4;
  } else if (addrType === 2) {
    if (buf.length < offset + 1) return null;
    const domainLen = buf[offset]; offset += 1;
    if (buf.length < offset + domainLen) return null;
    host = buf.subarray(offset, offset + domainLen).toString('utf8');
    offset += domainLen;
  } else if (addrType === 3) {
    if (buf.length < offset + 16) return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(offset + i).toString(16));
    host = parts.join(':');
    offset += 16;
  } else {
    throw new Error('bad address type');
  }
  if (command !== 1 && command !== 2) throw new Error('bad command');
  return { version, command, host, port, headerLen: offset };
}

server.on('upgrade', (req, socket) => {
  const url = new URL(req.url, 'http://localhost');
  const key = req.headers['sec-websocket-key'];
  if (url.pathname !== WS_PATH || !key || !UUID_BUF) {
    socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }
  const accept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    'Sec-WebSocket-Accept: ' + accept + '\r\n\r\n'
  );
  socket.setNoDelay(true);

  let closed = false;
  let headerBuf = Buffer.alloc(0);
  let session = null; // { write(buf), close() }

  const pingTimer = setInterval(() => {
    if (!closed) socket.write(encodeFrame(0x9, Buffer.alloc(0)));
  }, 25000);
  if (pingTimer.unref) pingTimer.unref();

  function sendBinary(buf) {
    if (closed || buf.length === 0) return;
    // Split very large writes into bounded frames.
    for (let i = 0; i < buf.length; i += 128 * 1024) {
      socket.write(encodeFrame(0x2, buf.subarray(i, i + 128 * 1024)));
    }
  }
  function cleanup() {
    if (closed) return;
    closed = true;
    clearInterval(pingTimer);
    if (session) session.close();
    try { socket.destroy(); } catch (_) {}
  }

  function startTcpSession(info, firstPayload) {
    const dest = net.connect(info.port, info.host);
    dest.setNoDelay(true);
    let destReady = false;
    const pending = [];
    if (firstPayload.length) pending.push(firstPayload);
    dest.on('connect', () => {
      destReady = true;
      for (const p of pending) dest.write(p);
      pending.length = 0;
    });
    dest.on('data', (chunk) => {
      sendBinary(chunk);
      if (socket.writableLength > 1024 * 1024) {
        dest.pause();
        socket.once('drain', () => dest.resume());
      }
    });
    dest.on('error', cleanup);
    dest.on('close', cleanup);
    return {
      write(buf) {
        if (!destReady) { pending.push(buf); return; }
        if (!dest.write(buf)) {
          socket.pause();
          dest.once('drain', () => socket.resume());
        }
      },
      close() { try { dest.destroy(); } catch (_) {} },
    };
  }

  function startUdpSession(info, firstPayload) {
    const udp = dgram.createSocket(net.isIPv6(info.host) ? 'udp6' : 'udp4');
    let recvBuf = Buffer.alloc(0);
    udp.on('message', (msg) => {
      const head = Buffer.alloc(2);
      head.writeUInt16BE(msg.length, 0);
      sendBinary(Buffer.concat([head, msg]));
    });
    udp.on('error', cleanup);
    function feed(buf) {
      recvBuf = recvBuf.length ? Buffer.concat([recvBuf, buf]) : buf;
      for (;;) {
        if (recvBuf.length < 2) return;
        const len = recvBuf.readUInt16BE(0);
        if (recvBuf.length < 2 + len) return;
        const packet = recvBuf.subarray(2, 2 + len);
        recvBuf = recvBuf.subarray(2 + len);
        udp.send(packet, info.port, info.host, () => {});
      }
    }
    if (firstPayload.length) feed(firstPayload);
    return {
      write: feed,
      close() { try { udp.close(); } catch (_) {} },
    };
  }

  const parser = new FrameParser(
    (msg) => {
      try {
        if (session) { session.write(msg); return; }
        headerBuf = headerBuf.length ? Buffer.concat([headerBuf, msg]) : msg;
        const info = parseVlessHeader(headerBuf);
        if (!info) return; // wait for the rest of the header
        const firstPayload = headerBuf.subarray(info.headerLen);
        headerBuf = Buffer.alloc(0);
        // VLESS response header: version + zero addon length.
        sendBinary(Buffer.from([info.version, 0]));
        session = info.command === 2
          ? startUdpSession(info, firstPayload)
          : startTcpSession(info, firstPayload);
      } catch (_) {
        cleanup();
      }
    },
    (payload) => { if (!closed) socket.write(encodeFrame(0xa, payload)); },
    cleanup
  );

  socket.on('data', (chunk) => {
    try { parser.push(chunk); } catch (_) { cleanup(); }
  });
  socket.on('error', cleanup);
  socket.on('close', cleanup);
});

server.listen(PORT, () => log('listening on', PORT));
