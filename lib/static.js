'use strict';
/**
 * Serves the page's own files (html / js / css) pre-compressed.
 *
 * Why: every new visitor downloads index.html + app.js + style.css (~170 KB uncompressed) and Render's
 * free plan only includes a small outbound allowance. Compressed (brotli / gzip) that is ~40 KB, and
 * because the files are compressed once at start-up, it costs no CPU per request.
 *
 * Behaviour: "no-cache" + ETag, so a returning visitor gets a tiny 304 and a new deploy is picked up at once.
 * Anything this does not know about falls through to express.static.
 */
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'application/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };

function precompressedStatic(dir) {
  const files = new Map();   // url path -> { type, etag, raw, gzip, br }
  for (const name of fs.readdirSync(dir)) {
    const type = TYPES[path.extname(name)];
    if (!type) continue;
    const raw = fs.readFileSync(path.join(dir, name));
    const entry = {
      type, raw,
      etag: '"' + crypto.createHash('sha1').update(raw).digest('base64url').slice(0, 22) + '"',
      gzip: zlib.gzipSync(raw, { level: 9 }),
      br:   zlib.brotliCompressSync(raw, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 11 } }),
    };
    files.set('/' + name, entry);
    if (name === 'index.html') files.set('/', entry);
  }

  return function serveStatic(req, res, next) {
    if (req.method !== 'GET' && req.method !== 'HEAD') return next();
    const f = files.get((req.path || String(req.url || '/').split('?')[0]));
    if (!f) return next();

    const accept = String(req.headers['accept-encoding'] || '');
    const enc  = /\bbr\b/.test(accept) ? 'br' : /\bgzip\b/.test(accept) ? 'gzip' : null;
    const body = enc ? f[enc] : f.raw;
    const etag = enc ? f.etag.slice(0, -1) + '-' + enc + '"' : f.etag;     // one validator per encoding

    res.setHeader('Content-Type', f.type);
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Vary', 'Accept-Encoding');
    res.setHeader('ETag', etag);
    if (enc) res.setHeader('Content-Encoding', enc);

    const inm = String(req.headers['if-none-match'] || '').split(',').map((v) => v.trim().replace(/^W\//, ''));
    if (inm.includes(etag)) { res.statusCode = 304; return res.end(); }

    res.statusCode = 200;
    res.setHeader('Content-Length', body.length);
    if (req.method === 'HEAD') return res.end();
    return res.end(body);
  };
}

module.exports = { precompressedStatic };
