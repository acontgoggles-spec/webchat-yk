'use strict';
const test   = require('node:test');
const assert = require('node:assert/strict');
const nodeCrypto = require('node:crypto');
const P2P = require('../public/p2p-files.js');

const MiB = 1024 * 1024;
const tick = (ms = 0) => new Promise((r) => setTimeout(r, ms));

// ── a small fake WebRTC network: data channels with queueing, bufferedAmount and events ─────────
function makeNet() {
  const pcs = new Map();
  const log = [];                       // every binary message that crossed the "wire"
  let seq = 0;

  class DC {
    constructor(label) {
      this.label = label; this.readyState = 'connecting'; this.bufferedAmount = 0;
      this.bufferedAmountLowThreshold = 0; this._l = {}; this.peer = null; this.maxBuffered = 0;
    }
    addEventListener(ev, fn) { (this._l[ev] = this._l[ev] || []).push(fn); }
    removeEventListener(ev, fn) { this._l[ev] = (this._l[ev] || []).filter((f) => f !== fn); }
    _fire(ev, arg) { const h = this['on' + ev]; if (h) h(arg); for (const f of (this._l[ev] || []).slice()) f(arg); }
    send(data) {
      if (this.readyState !== 'open') throw new Error('InvalidStateError: channel is not open');
      const size = typeof data === 'string' ? data.length : data.byteLength;
      this.bufferedAmount += size;
      this.maxBuffered = Math.max(this.maxBuffered, this.bufferedAmount);
      if (typeof data !== 'string') log.push(Buffer.from(data));
      const peer = this.peer;
      setTimeout(() => {
        const before = this.bufferedAmount;
        this.bufferedAmount -= size;
        if (peer.readyState === 'open') peer._fire('message', { data: typeof data === 'string' ? data : data.slice(0) });
        if (before > this.bufferedAmountLowThreshold && this.bufferedAmount <= this.bufferedAmountLowThreshold) this._fire('bufferedamountlow');
      }, 0);
    }
    close() {
      if (this.readyState === 'closed') return;
      this.readyState = 'closed';
      this._fire('close');
      const p = this.peer;
      if (p && p.readyState !== 'closed') setTimeout(() => { p.readyState = 'closed'; p._fire('close'); }, 0);
    }
  }

  class PC {
    constructor() { this.id = ++seq; pcs.set(this.id, this); this.connectionState = 'new'; this.remoteSet = false; this.channels = []; }
    createDataChannel(label) { const dc = new DC(label); this.offerDC = dc; this.channels.push(dc); return dc; }
    async createOffer() { return { type: 'offer', sdp: 'offer:' + this.id }; }
    async createAnswer() { return { type: 'answer', sdp: 'answer:' + this.id + ':' + this.remote.id }; }
    async setLocalDescription(d) {
      this.localDescription = d;
      setTimeout(() => { if (this.onicecandidate) this.onicecandidate({ candidate: { c: 'cand-' + this.id } }); }, 0);
    }
    async setRemoteDescription(d) {
      this.remoteSet = true;
      if (d.type === 'offer') { this.remote = pcs.get(Number(d.sdp.split(':')[1])); return; }
      this.remote = pcs.get(Number(d.sdp.split(':')[1]));        // answer -> connect both sides
      const offerer = this, answerer = this.remote;
      const odc = offerer.offerDC, adc = new DC(odc.label);
      odc.peer = adc; adc.peer = odc;
      answerer.channels.push(adc);
      setTimeout(() => {
        if (answerer.ondatachannel) answerer.ondatachannel({ channel: adc });
        odc.readyState = adc.readyState = 'open';
        adc._fire('open'); odc._fire('open');
      }, 0);
    }
    async addIceCandidate() { if (!this.remoteSet) throw new Error('InvalidStateError: remote description is not set yet'); }
    close() { this.connectionState = 'closed'; this.channels.forEach((c) => c.close()); }
  }
  return { PC, log, pcs };
}

async function makeCryptoApi(keyBytes) {
  const key = await nodeCrypto.subtle.importKey('raw', keyBytes || nodeCrypto.randomBytes(32), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  return {
    enabled: () => true,
    encrypt: async (buf) => {
      const iv = nodeCrypto.getRandomValues(new Uint8Array(12));
      const c = new Uint8Array(await nodeCrypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, buf));
      const out = new Uint8Array(12 + c.length); out.set(iv); out.set(c, 12);
      return out.buffer;
    },
    decrypt: async (buf) => {
      try { const d = new Uint8Array(buf); return await nodeCrypto.subtle.decrypt({ name: 'AES-GCM', iv: d.slice(0, 12) }, key, d.slice(12)); }
      catch (e) { return null; }
    },
  };
}
const plainCrypto = { enabled: () => false, encrypt: async (b) => b, decrypt: async (b) => b };

// peers talk through a fake "chat server": set-up messages are JSON-copied and delivered asynchronously
function makeRoom(names, { cryptoFor = {}, timers } = {}) {
  const net = makeNet();
  const peers = {};
  const sent = [];
  for (const name of names) {
    peers[name] = P2P.create({
      RTC: net.PC, iceServers: () => [], crypto: cryptoFor[name] || plainCrypto, timers,
      send: (to, data) => { sent.push({ from: name, to, data }); setTimeout(() => peers[to] && peers[to].handleSignal(name, JSON.parse(JSON.stringify(data))), 0); },
    });
  }
  return { net, peers, sent };
}

const bytesSource = (buf, piece = 10000, delay = 0) => async function* () {
  for (let off = 0; off < buf.length; off += piece) { if (delay) await tick(delay); yield new Uint8Array(buf.subarray(off, off + piece)); }
};
const blobBytes = async (blob) => Buffer.from(await blob.arrayBuffer());

// ───────────────────────────────── tests ─────────────────────────────────

test('plain transfer: multi-chunk file arrives byte-exact, with progress', async () => {
  const { peers } = makeRoom(['A', 'B']);
  const data = nodeCrypto.randomBytes(300_123);
  peers.A.offer('f1', { source: bytesSource(data, 7777) });
  const seen = [];
  const dl = peers.B.download({ fileId: 'f1', from: 'A', expectedSize: data.length, sink: P2P.memorySink({ cap: 1e9, type: 'image/png' }), onProgress: (n) => seen.push(n) });
  const { bytes, result } = await dl.promise;
  assert.equal(bytes, data.length);
  assert.ok((await blobBytes(result)).equals(data));
  assert.equal(result.type, 'image/png');
  assert.ok(seen.length >= 5 && seen.every((n, i) => i === 0 || n > seen[i - 1]) && seen[seen.length - 1] === data.length);
  await tick(20);
  assert.equal(peers.A.activeSends('f1'), 0);
});

test('encrypted transfer: the wire carries ciphertext, the receiver gets the original', async () => {
  const key = nodeCrypto.randomBytes(32);
  const cx = await makeCrypto(key);
  const { peers, net } = makeRoom(['A', 'B'], { cryptoFor: { A: cx, B: await makeCrypto(key) } });
  const secret = Buffer.from('TOP-SECRET-CONTENT-'.repeat(8000));
  peers.A.offer('f', { source: bytesSource(secret, 50000) });
  const { result } = await peers.B.download({ fileId: 'f', from: 'A', expectedSize: secret.length, sink: P2P.memorySink({ cap: 1e9 }) }).promise;
  assert.ok((await blobBytes(result)).equals(secret));
  assert.ok(net.log.length > 1);
  assert.ok(net.log.every((m) => !m.includes('TOP-SECRET')), 'plaintext leaked onto the data channel');

  async function makeCrypto(k) { return makeCryptoApi(k); }
});

test('flow control: the sender never queues much more than the high-water mark', async () => {
  const { peers, net } = makeRoom(['A', 'B']);
  const data = nodeCrypto.randomBytes(24 * MiB);
  peers.A.offer('big', { source: bytesSource(data, 1 * MiB) });
  const { result } = await peers.B.download({ fileId: 'big', from: 'A', expectedSize: data.length, sink: P2P.memorySink({ cap: 1e9 }) }).promise;
  assert.ok((await blobBytes(result)).equals(data));
  const dcs = [...net.pcs.values()].flatMap((p) => p.channels);
  const worst = Math.max(...dcs.map((d) => d.maxBuffered));
  assert.ok(worst <= 4 * MiB + 70 * 1024, `queued ${worst} bytes`);
  assert.ok(worst >= 1 * MiB, 'the test should have exercised back-pressure');
});

test('several people can download the same file at the same time', async () => {
  const { peers } = makeRoom(['A', 'B', 'C', 'D']);
  const data = nodeCrypto.randomBytes(1 * MiB + 5);
  peers.A.offer('f', { source: bytesSource(data, 30000) });
  const run = (name) => peers[name].download({ fileId: 'f', from: 'A', expectedSize: data.length, sink: P2P.memorySink({ cap: 1e9 }) }).promise;
  const results = await Promise.all(['B', 'C', 'D'].map(run));
  for (const r of results) assert.ok((await blobBytes(r.result)).equals(data));
});

test('asking for a file the sender no longer has gives a clear error', async () => {
  const { peers } = makeRoom(['A', 'B']);
  await assert.rejects(peers.B.download({ fileId: 'missing', from: 'A', expectedSize: 1, sink: P2P.memorySink({ cap: 10 }) }).promise, /no longer has this file/);
});

test('a sender that is already serving too many people answers "busy"', async () => {
  const { peers } = makeRoom(['A', 'B']);
  peers.A.offer('f', { source: bytesSource(Buffer.alloc(200_000), 1000, 2) });          // slow source keeps sessions alive
  const all = Array.from({ length: 10 }, () => peers.B.download({ fileId: 'f', from: 'A', expectedSize: 200_000, sink: P2P.memorySink({ cap: 1e9 }) }).promise.then(() => 'ok', (e) => e.message));
  const out = await Promise.all(all);
  assert.equal(out.filter((x) => /busy/.test(x)).length, 2, JSON.stringify(out));       // 8 allowed, 2 refused
  assert.equal(out.filter((x) => x === 'ok').length, 8);
});

test('cancelling stops the sender too', async () => {
  const { peers } = makeRoom(['A', 'B']);
  let closed = false;
  peers.A.offer('f', { source: async function* () { try { for (let i = 0; i < 1000; i++) { await tick(1); yield new Uint8Array(20000); } } finally { closed = true; } } });
  const dl = peers.B.download({ fileId: 'f', from: 'A', expectedSize: null, sink: P2P.memorySink({ cap: 1e9 }) });
  await tick(40);
  dl.cancel();
  await assert.rejects(dl.promise, (e) => e.name === 'AbortError');
  await tick(60);
  assert.equal(peers.A.activeSends('f'), 0);
  assert.ok(closed, 'the sender should stop reading the file');
});

test('if the sender stops sharing mid-transfer the receiver is told', async () => {
  const { peers } = makeRoom(['A', 'B']);
  peers.A.offer('f', { source: bytesSource(Buffer.alloc(2 * MiB), 20000, 1) });
  const dl = peers.B.download({ fileId: 'f', from: 'A', expectedSize: 2 * MiB, sink: P2P.memorySink({ cap: 1e9 }) });
  await tick(30);
  peers.A.withdraw('f');
  await assert.rejects(dl.promise, /disconnected|stopped/);
});

test('no answer at all -> a helpful "could not connect" message after the timeout', async () => {
  const { peers } = makeRoom(['B'], { timers: { connect: 60, stall: 1000 } });             // sender "A" does not exist
  await assert.rejects(peers.B.download({ fileId: 'f', from: 'A', expectedSize: 1, sink: P2P.memorySink({ cap: 10 }) }).promise, /Couldn't connect to the sender/);
});

test('wrong room key -> clear error, nothing half-written is reported as success', async () => {
  const { peers } = makeRoom(['A', 'B'], { cryptoFor: { A: await makeCryptoApi(), B: await makeCryptoApi() } });   // different keys
  peers.A.offer('f', { source: bytesSource(Buffer.alloc(100000, 1), 30000) });
  await assert.rejects(peers.B.download({ fileId: 'f', from: 'A', expectedSize: 100000, sink: P2P.memorySink({ cap: 1e9 }) }).promise, /Could not decrypt/);
});

test('receiver without the room key is told to use the invite link', async () => {
  const { peers } = makeRoom(['A', 'B'], { cryptoFor: { A: await makeCryptoApi() } });      // B has no key
  peers.A.offer('f', { source: bytesSource(Buffer.alloc(1000, 1)) });
  await assert.rejects(peers.B.download({ fileId: 'f', from: 'A', expectedSize: 1000, sink: P2P.memorySink({ cap: 1e9 }) }).promise, /invite link/);
});

test('wrong announced size is detected', async () => {
  const { peers } = makeRoom(['A', 'B']);
  peers.A.offer('f', { source: bytesSource(Buffer.alloc(5000, 2)) });
  await assert.rejects(peers.B.download({ fileId: 'f', from: 'A', expectedSize: 4999, sink: P2P.memorySink({ cap: 1e9 }) }).promise, /wrong size/);
});

test('in-memory sink refuses files above its cap and is aborted', async () => {
  const { peers } = makeRoom(['A', 'B']);
  peers.A.offer('f', { source: bytesSource(Buffer.alloc(300_000, 3), 50000) });
  let aborted = false;
  const sink = P2P.memorySink({ cap: 100_000 });
  const realAbort = sink.abort; sink.abort = async () => { aborted = true; return realAbort(); };
  await assert.rejects(peers.B.download({ fileId: 'f', from: 'A', expectedSize: 300_000, sink }).promise, /too big for this browser/);
  assert.ok(aborted);
});

test('connection set-up messages from someone else cannot steer a transfer', async () => {
  const { peers, sent } = makeRoom(['A', 'B', 'X']);
  const data = nodeCrypto.randomBytes(400_000);
  peers.A.offer('f', { source: bytesSource(data, 20000, 1) });
  const dl = peers.B.download({ fileId: 'f', from: 'A', expectedSize: data.length, sink: P2P.memorySink({ cap: 1e9 }) });
  await tick(5);
  const tid = sent.find((m) => m.data.k === 'offer').data.t;
  peers.B.handleSignal('X', { t: tid, k: 'reject', why: 'gone' });                           // forged
  peers.B.handleSignal('X', { t: tid, k: 'answer', sdp: 'answer:1:1' });                      // forged
  peers.A.handleSignal('X', { t: tid, k: 'ice', c: {} });                                     // forged
  const { result } = await dl.promise;
  assert.ok((await blobBytes(result)).equals(data));
});

test('folderSource zips on the fly for every downloader', async () => {
  const { peers } = makeRoom(['A', 'B', 'C']);
  const pieces = [nodeCrypto.randomBytes(100_000), Buffer.alloc(0), nodeCrypto.randomBytes(250_000)];
  const files = pieces.map((p, i) => { const f = new File([p], `f${i}.bin`); Object.defineProperty(f, 'webkitRelativePath', { value: `dir/f${i}.bin` }); return f; });
  const fflate = {                                  // pass-through stand-in with a 4-byte trailer
    Zip: class { constructor(cb) { this.cb = cb; } add(e) { e.zip = this; } end() { this.cb(null, Uint8Array.from([80, 75, 5, 6]), true); } },
    ZipDeflate: class { constructor(n) { this.name = n; } push(c) { this.zip.cb(null, c, false); } },
  };
  peers.A.offer('dir', { source: P2P.folderSource(files, fflate) });
  const expected = Buffer.concat([...pieces, Buffer.from([80, 75, 5, 6])]);
  for (const who of ['B', 'C']) {
    const { bytes, result } = await peers[who].download({ fileId: 'dir', from: 'A', expectedSize: null, sink: P2P.memorySink({ cap: 1e9 }) }).promise;
    assert.equal(bytes, expected.length);
    assert.ok((await blobBytes(result)).equals(expected));
  }
});

test('fileSource reads lazily in 1 MB steps', async () => {
  const f = new File([nodeCrypto.randomBytes(2 * MiB + 10)], 'x.bin');
  const sizes = [];
  for await (const piece of P2P.fileSource(f)()) sizes.push(piece.length);
  assert.deepEqual(sizes, [MiB, MiB, 10]);
});

test('closeAll cancels running downloads and sends', async () => {
  const { peers } = makeRoom(['A', 'B']);
  peers.A.offer('f', { source: bytesSource(Buffer.alloc(3 * MiB), 20000, 1) });
  const dl = peers.B.download({ fileId: 'f', from: 'A', expectedSize: 3 * MiB, sink: P2P.memorySink({ cap: 1e9 }) });
  await tick(30);
  peers.B.closeAll();
  await assert.rejects(dl.promise, (e) => e.name === 'AbortError');
});
