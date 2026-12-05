'use strict';
const test   = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const DirectUpload = require('../public/direct-upload.js');

const FRAME = 1024 * 1024;
const FPP   = 8;                                   // frames per part -> 8 MiB parts
const MiB   = 1024 * 1024;

// Same wire format as app.js E2EE.encryptFramedChunk: [u32 LE length][12-byte IV][ciphertext+tag]
async function makeCrypto() {
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const encryptFrame = async (buf) => {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const c  = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, buf));
    const body = new Uint8Array(12 + c.length);
    body.set(iv); body.set(c, 12);
    const out = new Uint8Array(4 + body.length);
    new DataView(out.buffer).setUint32(0, body.length, true);
    out.set(body, 4);
    return out.buffer;
  };
  const decryptFrames = async (bytes) => {                 // mirrors decryptFramedStream in app.js
    const out = [];
    let p = 0;
    while (p < bytes.length) {
      const len = new DataView(bytes.buffer, bytes.byteOffset + p, 4).getUint32(0, true);
      const body = bytes.slice(p + 4, p + 4 + len);
      out.push(new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: body.slice(0, 12) }, key, body.slice(12))));
      p += 4 + len;
    }
    return Buffer.concat(out);
  };
  return { encryptFrame, decryptFrames };
}

// Fake bucket: records each part, completes them in random order, tracks concurrency
function makeBucket({ failFirstAttemptsOf = {}, delay = true } = {}) {
  const parts = new Map();
  const attempts = new Map();
  let live = 0, maxLive = 0;
  const putPart = async (url, blob, onProgress, setAbort) => {
    const n = Number(url.split('/').pop());
    attempts.set(n, (attempts.get(n) || 0) + 1);
    live++; maxLive = Math.max(maxLive, live);
    try {
      let cancelled = false;
      setAbort(() => { cancelled = true; });
      await new Promise((r) => setTimeout(r, delay ? Math.random() * 15 : 0));
      if (cancelled) { const e = new Error('xhr aborted'); e.name = 'AbortError'; throw e; }
      onProgress(Math.floor(blob.size / 2));
      if ((failFirstAttemptsOf[n] || 0) >= attempts.get(n)) throw new Error('HTTP 500');
      parts.set(n, Buffer.from(await blob.arrayBuffer()));
    } finally { live--; }
  };
  return { parts, attempts, putPart, get maxLive() { return maxLive; } };
}

function run(bucket, extra = {}) {
  let uploaded = 0;
  const up = DirectUpload.create({
    frameBytes: FRAME, framesPerPart: FPP,
    encryptFrame: async (b) => b,
    getPartUrl: async (n) => `https://bucket.test/obj/${n}`,
    putPart: bucket.putPart,
    onBytes: (d) => { uploaded += d; },
    retryDelayMs: 1,
    ...extra,
  });
  return { up, uploaded: () => uploaded };
}

const joinParts = (parts) => Buffer.concat([...parts.keys()].sort((a, b) => a - b).map((k) => parts.get(k)));

test('plain upload: equal-size parts, correct order, byte-exact, bounded concurrency', async () => {
  const data = crypto.randomBytes(20 * MiB + 12345);
  const bucket = makeBucket();
  const { up, uploaded } = run(bucket);
  // push in awkward slice sizes to exercise frame boundaries
  for (let off = 0; off < data.length; off += 777777) await up.push(new Uint8Array(data.subarray(off, off + 777777)));
  const count = await up.finish();

  assert.equal(count, 3);                                              // 8 + 8 + 4.01 MiB
  assert.deepEqual([...bucket.parts.keys()].sort(), [1, 2, 3]);
  assert.equal(bucket.parts.get(1).length, 8 * MiB);
  assert.equal(bucket.parts.get(2).length, 8 * MiB);                   // every non-trailing part identical
  assert.ok(bucket.parts.get(3).length < 8 * MiB);
  assert.ok(joinParts(bucket.parts).equals(data));
  assert.ok(bucket.maxLive <= 3, `max in flight was ${bucket.maxLive}`);
  assert.equal(uploaded(), data.length);                               // progress counter is exact
});

test('encrypted upload: framing matches decryptFramedStream and parts stay equal-size', async () => {
  const { encryptFrame, decryptFrames } = await makeCrypto();
  const data = crypto.randomBytes(17 * MiB + 5);
  const bucket = makeBucket();
  const { up } = run(bucket, { encryptFrame });
  await up.push(new Uint8Array(data));
  const count = await up.finish();

  assert.equal(count, 3);
  assert.equal(bucket.parts.get(1).length, bucket.parts.get(2).length);   // 8 x (1 MiB + 32) each
  assert.equal(bucket.parts.get(1).length, 8 * (MiB + 32));
  const plain = await decryptFrames(new Uint8Array(joinParts(bucket.parts)));
  assert.ok(plain.equals(data), 'decrypted bytes differ from the original');
});

test('small file becomes a single part (the last part may be any size)', async () => {
  const bucket = makeBucket();
  const { up } = run(bucket);
  await up.push(new Uint8Array([1, 2, 3, 4, 5]));
  assert.equal(await up.finish(), 1);
  assert.deepEqual([...bucket.parts.get(1)], [1, 2, 3, 4, 5]);
});

test('size that is an exact multiple of the part size produces no empty trailing part', async () => {
  const bucket = makeBucket({ delay: false });
  const { up } = run(bucket);
  await up.push(new Uint8Array(16 * MiB));
  assert.equal(await up.finish(), 2);
  assert.equal(bucket.parts.size, 2);
});

test('a part that fails twice is retried, and progress is not double counted', async () => {
  const data = crypto.randomBytes(10 * MiB);
  const bucket = makeBucket({ failFirstAttemptsOf: { 2: 2 } });
  const { up, uploaded } = run(bucket);
  await up.push(new Uint8Array(data));
  await up.finish();
  assert.equal(bucket.attempts.get(2), 3);
  assert.ok(joinParts(bucket.parts).equals(data));
  assert.equal(uploaded(), data.length);
});

test('a part that keeps failing aborts the whole upload with the real error', async () => {
  const bucket = makeBucket({ failFirstAttemptsOf: { 1: 99 } });
  const { up } = run(bucket);
  await assert.rejects(async () => { await up.push(new Uint8Array(9 * MiB)); await up.finish(); }, /HTTP 500/);
  assert.equal(bucket.attempts.get(1), 4);                              // maxAttempts
});

test('abort() cancels in-flight parts and rejects with AbortError', async () => {
  const bucket = makeBucket();
  const { up } = run(bucket);
  const work = (async () => { await up.push(new Uint8Array(30 * MiB)); await up.finish(); })();
  setTimeout(() => up.abort(), 5);
  await assert.rejects(work, (e) => e.name === 'AbortError');
});

test('isCancelled() stops the upload between steps', async () => {
  const bucket = makeBucket({ delay: false });
  let stop = false;
  const { up } = run(bucket, { isCancelled: () => stop });
  await up.push(new Uint8Array(2 * MiB));
  stop = true;
  await assert.rejects(() => up.push(new Uint8Array(MiB)), (e) => e.name === 'AbortError');
});

test('nothing pushed -> clear error instead of an empty multipart upload', async () => {
  const { up } = run(makeBucket());
  await assert.rejects(() => up.finish(), /Nothing to upload/);
});

test('refuses part sizes below the 5 MiB storage minimum', () => {
  assert.throws(() => DirectUpload.create({ frameBytes: MiB, framesPerPart: 2 }), /5 MiB/);
});
