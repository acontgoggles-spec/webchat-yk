'use strict';
const test   = require('node:test');
const assert = require('node:assert/strict');
const zlib   = require('node:zlib');
const fs     = require('node:fs');
const path   = require('node:path');
const { precompressedStatic } = require('../lib/static');

const dir = path.join(__dirname, '..', 'public');
const serve = precompressedStatic(dir);

function call(url, headers = {}, method = 'GET') {
  const out = { headers: {}, statusCode: 0, body: null, nexted: false };
  const res = {
    setHeader(k, v) { out.headers[k.toLowerCase()] = v; },
    set statusCode(v) { out.statusCode = v; }, get statusCode() { return out.statusCode; },
    end(b) { out.body = b || null; },
  };
  serve({ method, path: url, url, headers }, res, () => { out.nexted = true; });
  return out;
}

test('brotli is preferred and decodes to the original file', () => {
  const r = call('/app.js', { 'accept-encoding': 'gzip, deflate, br' });
  assert.equal(r.headers['content-encoding'], 'br');
  assert.ok(r.body.length < fs.statSync(path.join(dir, 'app.js')).size / 2);
  assert.ok(zlib.brotliDecompressSync(r.body).equals(fs.readFileSync(path.join(dir, 'app.js'))));
  assert.equal(r.headers['content-length'], r.body.length);
  assert.equal(r.headers.vary, 'Accept-Encoding');
});

test('gzip fallback, and identity when the browser accepts nothing', () => {
  const g = call('/style.css', { 'accept-encoding': 'gzip' });
  assert.equal(g.headers['content-encoding'], 'gzip');
  assert.ok(zlib.gunzipSync(g.body).equals(fs.readFileSync(path.join(dir, 'style.css'))));
  const p = call('/style.css');
  assert.equal(p.headers['content-encoding'], undefined);
  assert.ok(p.body.equals(fs.readFileSync(path.join(dir, 'style.css'))));
});

test('"/" serves index.html; content types are right', () => {
  const r = call('/', { 'accept-encoding': 'br' });
  assert.match(r.headers['content-type'], /text\/html/);
  assert.ok(zlib.brotliDecompressSync(r.body).toString().includes('<title>'));
  assert.match(call('/app.js').headers['content-type'], /javascript/);
});

test('conditional requests get a tiny 304 (validators differ per encoding)', () => {
  const first = call('/app.js', { 'accept-encoding': 'br' });
  const again = call('/app.js', { 'accept-encoding': 'br', 'if-none-match': first.headers.etag });
  assert.equal(again.statusCode, 304);
  assert.equal(again.body, null);
  const other = call('/app.js', { 'accept-encoding': 'gzip', 'if-none-match': first.headers.etag });
  assert.equal(other.statusCode, 200);
  assert.notEqual(other.headers.etag, first.headers.etag);
});

test('HEAD has no body; unknown paths and other methods fall through', () => {
  const h = call('/app.js', { 'accept-encoding': 'br' }, 'HEAD');
  assert.equal(h.statusCode, 200); assert.equal(h.body, null);
  assert.ok(call('/nope.js').nexted);
  assert.ok(call('/app.js', {}, 'POST').nexted);
  assert.ok(call('/../server.js').nexted);
});
