// Node.js VLESS server - Node port of the cfnew Cloudflare Worker logic.
// Env: U = UUID (node password), PORT = listen port (set by the platform).
// Only Node built-ins are used, no dependencies.
'use strict';
const http = require('http');
const net = require('net');
const crypto = require('crypto');

const UUID_HEX = (process.env.U || process.env.u || '703cf9f5-1c33-4a75-afdd-8103d0e0cd54').toLowerCase().replace(/-/g, '');
const UUID_DASHED = UUID_HEX.replace(/(.{8})(.{4})(.{4})(.{4})(.{12})/, '$1-$2-$3-$4-$5');
const UUID_BYTES = Buffer.from(UUID_HEX, 'hex');
const PORT = parseInt(process.env.PORT || '3000', 10);

function vlessLink(host) {
  return 'vless://' + UUID_DASHED + '@' + host + ':443?encryption=none&security=tls&sni=' + host + '&fp=chrome&type=ws&host=' + host + '&path=%2F' + UUID_DASHED + '#cfnew-vless';
}

function formatIPv6(buf) {
  const parts = [];
  for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(i).toString(16));
  return parts.join(':');
}

class WSConnection {
  constructor(socket) {
    this.socket = socket;
    this.buf = Buffer.alloc(0);
    this.fragments = [];
    this.remote = null;
    this.headerParsed = false;
    this.closed = false;
    socket.on('error', () => this.close());
    socket.on('close', () => this.close());
  }
  feed(data) {
    this.buf = Buffer.concat([this.buf, data]);
    for (;;) {
      const frame = this.parseFrame();
      if (!frame) break;
      this.handleFrame(frame);
      if (this.closed) break;
    }
  }
  parseFrame() {
    if (this.buf.length < 2) return null;
    const b0 = this.buf[0], b1 = this.buf[1];
    const fin = !!(b0 & 0x80);
    const opcode = b0 & 0x0f;
    const masked = !!(b1 & 0x80);
    let len = b1 & 0x7f;
    let off = 2;
    if (len === 126) { if (this.buf.length < 4) return null; len = this.buf.readUInt16BE(2); off = 4; }
    else if (len === 127) { if (this.buf.length < 10) return null; len = Number(this.buf.readBigUInt64BE(2)); off = 10; }
    let mask = null;
    if (masked) { if (this.buf.length < off + 4) return null; mask = this.buf.slice(off, off + 4); off += 4; }
    if (this.buf.length < off + len) return null;
    let payload = this.buf.slice(off, off + len);
    this.buf = this.buf.slice(off + len);
    if (masked) { payload = Buffer.from(payload); for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4]; }
    return { fin, opcode, payload };
  }
  handleFrame(f) {
    if (f.opcode === 0x9) { this.sendFrame(0xA, f.payload); return; }
    if (f.opcode === 0xA) return;
    if (f.opcode === 0x8) { try { this.sendFrame(0x8, Buffer.alloc(0)); } catch (e) {} this.close(); return; }
    if (f.opcode === 0x0) {
      this.fragments.push(f.payload);
      if (f.fin) { const data = Buffer.concat(this.fragments); this.fragments = []; this.onMessage(data); }
      return;
    }
    if (f.opcode === 0x1 || f.opcode === 0x2) {
      if (!f.fin) { this.fragments = [f.payload]; return; }
      this.onMessage(f.payload);
    }
  }
  onMessage(data) {
    if (!this.headerParsed) { this.headerParsed = true; this.handleVlessHeader(data); return; }
    if (this.remote && !this.remote.destroyed) this.remote.write(data);
  }
  handleVlessHeader(data) {
    try {
      if (data.length < 18) throw new Error('short header');
      if (!data.slice(1, 17).equals(UUID_BYTES)) throw new Error('bad uuid');
      const optLen = data[17];
      let p = 18 + optLen;
      const cmd = data[p++];
      if (cmd !== 1) throw new Error('only tcp supported');
      const port = data.readUInt16BE(p); p += 2;
      const atype = data[p++];
      let host;
      if (atype === 1) { host = data.slice(p, p + 4).join('.'); p += 4; }
      else if (atype === 2) { const l = data[p++]; host = data.slice(p, p + l).toString(); p += l; }
      else if (atype === 3) { host = '[' + formatIPv6(data.slice(p, p + 16)) + ']'; p += 16; }
      else throw new Error('bad address type');
      const payload = data.slice(p);
      console.log('VLESS connect ' + host + ':' + port);
      const remote = net.connect(port, host, () => {
        console.log('VLESS connected ' + host + ':' + port);
        this.sendFrame(0x2, Buffer.from([0, 0]));
        if (payload.length) remote.write(payload);
      });
      this.remote = remote;
      remote.on('data', (chunk) => { if (!this.closed) this.sendFrame(0x2, chunk); });
      remote.on('error', (e) => { console.log('REMOTE error ' + e.message); this.close(); });
      remote.on('close', () => { this.close(); });
    } catch (e) { console.log('VLESS header error ' + e.message); this.close(); }
  }
  sendFrame(opcode, payload) {
    if (this.closed) return;
    let header;
    const len = payload.length;
    if (len < 126) header = Buffer.from([0x80 | opcode, len]);
    else if (len < 65536) { header = Buffer.alloc(4); header[0] = 0x80 | opcode; header[1] = 126; header.writeUInt16BE(len, 2); }
    else { header = Buffer.alloc(10); header[0] = 0x80 | opcode; header[1] = 127; header.writeBigUInt64BE(BigInt(len), 2); }
    try { this.socket.write(Buffer.concat([header, payload])); } catch (e) {}
  }
  close() {
    if (this.closed) return;
    this.closed = true;
    try { this.socket.destroy(); } catch (e) {}
    if (this.remote) try { this.remote.destroy(); } catch (e) {}
  }
}

const server = http.createServer((req, res) => {
  const u = new URL(req.url || '/', 'http://localhost');
  const host = (req.headers.host || 'localhost').split(':')[0];
  if (u.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('hello\n');
    return;
  }
  if (u.pathname === '/' + UUID_DASHED) {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(vlessLink(host) + '\n');
    return;
  }
  if (u.pathname === '/' + UUID_DASHED + '/sub') {
    const sub = Buffer.from(vlessLink(host) + '\n').toString('base64');
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(sub + '\n');
    return;
  }
  if (u.pathname === '/test') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><meta charset=utf-8><pre id=o>testing...</pre><script>' +
      "const U='703cf9f51c334a75afdd8103d0e0cd54';" +
      "const ub=new Uint8Array(16);for(let i=0;i<16;i++)ub[i]=parseInt(U.slice(i*2,i*2+2),16);" +
      "const ws=new WebSocket('wss://'+location.host+'/703cf9f5-1c33-4a75-afdd-8103d0e0cd54');" +
      "ws.binaryType='arraybuffer';let out='';" +
      "ws.onopen=()=>{const h=new TextEncoder().encode('example.com');const hdr=new Uint8Array(23+h.length);hdr[0]=0;hdr.set(ub,1);hdr[17]=0;hdr[18]=1;hdr[19]=0;hdr[20]=80;hdr[21]=2;hdr[22]=h.length;hdr.set(h,23);const req=new TextEncoder().encode('GET / HTTP/1.1\\r\\nHost: example.com\\r\\nConnection: close\\r\\n\\r\\n');const p=new Uint8Array(hdr.length+req.length);p.set(hdr);p.set(req,hdr.length);ws.send(p);};" +
      "ws.onmessage=e=>{out+=new TextDecoder().decode(new Uint8Array(e.data));document.getElementById('o').textContent=out.slice(0,2000);};" +
      "ws.onerror=()=>{document.getElementById('o').textContent='WS ERROR '+out;};" +
      "ws.onclose=()=>{document.getElementById('o').textContent+='\\n[CLOSED]';};" +
      '</scr' + 'ipt>');
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Not Found\n');
});

server.on('upgrade', (req, socket, head) => {
  console.log('UPGRADE ' + req.url + ' upgrade=' + req.headers.upgrade);
  try {
    const u = new URL(req.url || '/', 'http://localhost');
    const key = req.headers['sec-websocket-key'];
    if (u.pathname !== '/' + UUID_DASHED || !key || (req.headers.upgrade || '').toLowerCase() !== 'websocket') {
      socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }
    const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n\r\n');
    console.log('WS 101 ' + req.url);
    const conn = new WSConnection(socket);
    if (head && head.length) conn.feed(head);
    socket.on('data', (d) => conn.feed(d));
  } catch (e) { console.log('UPGRADE error ' + e.message); try { socket.destroy(); } catch (e2) {} }
});

server.listen(PORT, '0.0.0.0', () => {
  console.log('VLESS node listening on port ' + PORT + ' uuid ' + UUID_DASHED);
});
