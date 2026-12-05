'use strict';
/**
 * Tiny, dependency-free S3-compatible client (Cloudflare R2, Backblaze B2, MinIO, AWS S3).
 *
 * Why hand-rolled: it keeps the project at its three original dependencies (so the
 * lockfile stays valid) and only implements what the chat needs — AWS Signature V4 for
 *   • presigned URLs      -> the BROWSER uploads / downloads straight to the bucket
 *   • header-signed calls -> the SERVER creates / lists / completes / aborts multipart
 *                            uploads and deletes objects.
 * The signer is checked against AWS's published test vectors (see test/r2.test.js).
 */
const crypto = require('crypto');

const sha256 = (data) => crypto.createHash('sha256').update(data).digest('hex');
const hmac   = (key, data) => crypto.createHmac('sha256', key).update(data).digest();
const EMPTY_SHA256 = sha256('');

// RFC 3986 percent-encoding, as SigV4 requires (encodeURIComponent leaves !'()* alone).
const enc     = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
const encPath = (p) => p.split('/').map(enc).join('/');

function canonicalQuery(params) {
  return Object.entries(params || {})
    .map(([k, v]) => [enc(k), enc(String(v))])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
    .join('&');
}

function stamps(now) {
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, ''); // 20130524T000000Z
  return { amzDate, dateStamp: amzDate.slice(0, 8) };
}

function sign(secretAccessKey, dateStamp, region, stringToSign) {
  const kDate    = hmac('AWS4' + secretAccessKey, dateStamp);
  const kRegion  = hmac(kDate, region);
  const kService = hmac(kRegion, 's3');
  const kSigning = hmac(kService, 'aws4_request');
  return crypto.createHmac('sha256', kSigning).update(stringToSign).digest('hex');
}

/** Presigned URL (query-string auth). Anyone holding the URL can perform ONE kind of request on ONE key until it expires. */
function presign({ method, host, path, query, accessKeyId, secretAccessKey, region, expires = 3600, now = new Date() }) {
  const { amzDate, dateStamp } = stamps(now);
  const scope  = `${dateStamp}/${region}/s3/aws4_request`;
  const params = Object.assign({}, query, {
    'X-Amz-Algorithm':     'AWS4-HMAC-SHA256',
    'X-Amz-Credential':    `${accessKeyId}/${scope}`,
    'X-Amz-Date':          amzDate,
    'X-Amz-Expires':       String(expires),
    'X-Amz-SignedHeaders': 'host',
  });
  const cq = canonicalQuery(params);
  const cp = encPath(path);
  const canonicalRequest = [method, cp, cq, `host:${host}\n`, 'host', 'UNSIGNED-PAYLOAD'].join('\n');
  const stringToSign     = ['AWS4-HMAC-SHA256', amzDate, scope, sha256(canonicalRequest)].join('\n');
  const signature        = sign(secretAccessKey, dateStamp, region, stringToSign);
  return `https://${host}${cp}?${cq}&X-Amz-Signature=${signature}`;
}

/** Header auth for server-side calls. Returns every header to send (lower-case names, incl. host). */
function authHeaders({ method, host, path, query, headers, payloadHash = EMPTY_SHA256, accessKeyId, secretAccessKey, region, now = new Date() }) {
  const { amzDate, dateStamp } = stamps(now);
  const scope = `${dateStamp}/${region}/s3/aws4_request`;
  const all = { host, 'x-amz-content-sha256': payloadHash, 'x-amz-date': amzDate };
  for (const [k, v] of Object.entries(headers || {})) all[k.toLowerCase()] = String(v).trim().replace(/\s+/g, ' ');
  const names            = Object.keys(all).sort();
  const canonicalHeaders = names.map((n) => `${n}:${all[n]}\n`).join('');
  const signedHeaders    = names.join(';');
  const canonicalRequest = [method, encPath(path), canonicalQuery(query), canonicalHeaders, signedHeaders, payloadHash].join('\n');
  const stringToSign     = ['AWS4-HMAC-SHA256', amzDate, scope, sha256(canonicalRequest)].join('\n');
  const signature        = sign(secretAccessKey, dateStamp, region, stringToSign);
  all.authorization = `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return all;
}

function createS3({ endpoint, bucket, accessKeyId, secretAccessKey, region = 'auto' }) {
  const { host } = new URL(endpoint);
  const creds = { accessKeyId, secretAccessKey, region };
  const objectPath = (key) => `/${bucket}/${key}`;           // path-style addressing
  const presignUrl = (method, key, query, expires) =>
    presign({ method, host, path: objectPath(key), query, expires, ...creds });

  async function call(method, key, { query, body, headers } = {}) {
    const path    = objectPath(key);
    const payload = body == null ? '' : body;
    const signed  = authHeaders({ method, host, path, query, headers, payloadHash: sha256(payload), ...creds });
    delete signed.host;                                       // fetch sets Host itself
    const qs  = canonicalQuery(query);
    const res = await fetch(`https://${host}${encPath(path)}${qs ? '?' + qs : ''}`, {
      method, headers: signed, body: body == null ? undefined : body,
    });
    const text = await res.text();
    if (!res.ok) {
      const code = (text.match(/<Code>([^<]+)<\/Code>/) || [])[1] || text.slice(0, 120);
      throw new Error(`Storage ${method} failed (${res.status}): ${code}`);
    }
    return text;
  }

  return {
    host, bucket,

    /** URL the browser can GET (valid `expires` seconds). */
    presignGet: (key, expires = 3600) => presignUrl('GET', key, {}, expires),
    /** URL the browser can PUT one multipart part to. */
    presignPart: (key, uploadId, partNumber, expires = 3600) =>
      presignUrl('PUT', key, { partNumber, uploadId }, expires),

    async createMultipart(key, contentType) {
      const xml = await call('POST', key, {
        query: { uploads: '' },
        headers: contentType ? { 'content-type': contentType } : {},
      });
      const id = (xml.match(/<UploadId>([^<]+)<\/UploadId>/) || [])[1];
      if (!id) throw new Error('Storage did not return an upload id.');
      return id;
    },

    /** [{ partNumber, etag, size }] for every part the browser managed to upload. */
    async listParts(key, uploadId) {
      const parts = [];
      let marker = 0;
      for (let page = 0; page < 20; page++) {                 // 20 x 1000 parts is far beyond any allowed upload
        const query = { uploadId, 'max-parts': 1000 };
        if (marker) query['part-number-marker'] = marker;
        const xml = await call('GET', key, { query });
        for (const m of xml.matchAll(/<Part>([\s\S]*?)<\/Part>/g)) {
          const partNumber = Number((m[1].match(/<PartNumber>(\d+)<\/PartNumber>/) || [])[1]);
          const etag       = (m[1].match(/<ETag>([\s\S]*?)<\/ETag>/) || [])[1];
          const size       = Number((m[1].match(/<Size>(\d+)<\/Size>/) || [])[1]);
          if (partNumber && etag) parts.push({ partNumber, etag, size });
        }
        if (!/<IsTruncated>true<\/IsTruncated>/.test(xml)) break;
        marker = Number((xml.match(/<NextPartNumberMarker>(\d+)<\/NextPartNumberMarker>/) || [])[1]) || 0;
        if (!marker) break;
      }
      return parts;
    },

    async completeMultipart(key, uploadId, parts) {
      const body = '<CompleteMultipartUpload>' + parts.map((p) =>
        `<Part><PartNumber>${p.partNumber}</PartNumber><ETag>${p.etag}</ETag></Part>`).join('') + '</CompleteMultipartUpload>';
      const xml = await call('POST', key, { query: { uploadId }, body, headers: { 'content-type': 'application/xml' } });
      if (/<Error>/.test(xml)) throw new Error('Storage could not complete the upload.');   // S3 can answer 200 with an error body
    },

    abortMultipart: (key, uploadId) => call('DELETE', key, { query: { uploadId } }),
    deleteObject:   (key)           => call('DELETE', key),
  };
}

module.exports = { createS3, presign, authHeaders, canonicalQuery };
