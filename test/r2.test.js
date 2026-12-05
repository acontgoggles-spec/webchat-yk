'use strict';
const test   = require('node:test');
const assert = require('node:assert/strict');
const { createS3, presign, authHeaders } = require('../lib/r2');

// Example credentials from the AWS Signature V4 documentation
const creds = {
  accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
  secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
  region: 'us-east-1',
  now: new Date('2013-05-24T00:00:00Z'),
};
const HOST = 'examplebucket.s3.amazonaws.com';
const sigOf = (headers) => headers.authorization.split('Signature=')[1];

test('presigned URL matches the AWS documentation example', () => {
  const url = presign({ method: 'GET', host: HOST, path: '/test.txt', query: {}, expires: 86400, ...creds });
  assert.ok(url.endsWith('X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404'), url);
  assert.ok(url.includes('X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request'));
});

test('header auth: GET object with Range matches AWS example', () => {
  const h = authHeaders({
    method: 'GET', host: HOST, path: '/test.txt', headers: { range: 'bytes=0-9' }, ...creds,
  });
  assert.equal(sigOf(h), 'f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41');
});

test('header auth: PUT object (special characters in the key) matches AWS example', () => {
  const h = authHeaders({
    method: 'PUT', host: HOST, path: '/test$file.text',
    headers: { date: 'Fri, 24 May 2013 00:00:00 GMT', 'x-amz-storage-class': 'REDUCED_REDUNDANCY' },
    payloadHash: '44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072', ...creds,
  });
  assert.equal(sigOf(h), '98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd');
});

test('header auth: sub-resource query (?lifecycle) matches AWS example', () => {
  const h = authHeaders({ method: 'GET', host: HOST, path: '/', query: { lifecycle: '' }, ...creds });
  assert.equal(sigOf(h), 'fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543');
});

test('header auth: multiple query parameters are sorted (list objects example)', () => {
  const h = authHeaders({ method: 'GET', host: HOST, path: '/', query: { 'max-keys': 2, prefix: 'J' }, ...creds });
  assert.equal(sigOf(h), '34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7');
});

// ── Multipart flow against a fake bucket ────────────────────────────────────
test('multipart flow: create -> presign part -> list -> complete -> delete', async () => {
  const calls = [];
  const realFetch = global.fetch;
  global.fetch = async (url, init) => {
    const u = new URL(url);
    calls.push({ method: init.method, path: u.pathname, search: u.search, headers: init.headers, body: init.body });
    let body = '';
    if (init.method === 'POST' && u.search === '?uploads=') {
      body = '<InitiateMultipartUploadResult><UploadId>abc+/123=</UploadId></InitiateMultipartUploadResult>';
    } else if (init.method === 'GET') {
      body = '<ListPartsResult><IsTruncated>false</IsTruncated>' +
        '<Part><PartNumber>1</PartNumber><ETag>&quot;e1&quot;</ETag><Size>8388864</Size></Part>' +
        '<Part><PartNumber>2</PartNumber><ETag>"e2"</ETag><Size>100</Size></Part></ListPartsResult>';
    } else if (init.method === 'POST') {
      body = '<CompleteMultipartUploadResult><Key>x</Key></CompleteMultipartUploadResult>';
    }
    return { ok: true, status: 200, text: async () => body };
  };
  try {
    const s3 = createS3({ endpoint: 'https://acct.r2.cloudflarestorage.com', bucket: 'bkt', accessKeyId: 'AK', secretAccessKey: 'SK' });

    const id = await s3.createMultipart('f/key1', 'image/png');
    assert.equal(id, 'abc+/123=');
    assert.equal(calls[0].path, '/bkt/f/key1');
    assert.equal(calls[0].headers['content-type'], 'image/png');
    assert.match(calls[0].headers.authorization, /SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date,/);
    assert.equal(calls[0].headers.host, undefined);

    const url = new URL(s3.presignPart('f/key1', id, 3));
    assert.equal(url.host, 'acct.r2.cloudflarestorage.com');
    assert.equal(url.pathname, '/bkt/f/key1');
    assert.equal(url.searchParams.get('partNumber'), '3');
    assert.equal(url.searchParams.get('uploadId'), 'abc+/123=');
    assert.equal(url.searchParams.get('X-Amz-SignedHeaders'), 'host');
    assert.match(url.searchParams.get('X-Amz-Signature'), /^[0-9a-f]{64}$/);

    const parts = await s3.listParts('f/key1', id);
    assert.deepEqual(parts.map((p) => [p.partNumber, p.size]), [[1, 8388864], [2, 100]]);

    await s3.completeMultipart('f/key1', id, parts);
    const done = calls[calls.length - 1];
    assert.equal(done.method, 'POST');
    assert.match(done.body, /<Part><PartNumber>1<\/PartNumber><ETag>&quot;e1&quot;<\/ETag><\/Part>/);
    assert.match(done.body, /<Part><PartNumber>2<\/PartNumber><ETag>"e2"<\/ETag><\/Part>/);

    await s3.deleteObject('f/key1');
    assert.equal(calls[calls.length - 1].method, 'DELETE');
  } finally {
    global.fetch = realFetch;
  }
});

test('storage errors surface the S3 error code', async () => {
  const realFetch = global.fetch;
  global.fetch = async () => ({ ok: false, status: 403, text: async () => '<Error><Code>SignatureDoesNotMatch</Code></Error>' });
  try {
    const s3 = createS3({ endpoint: 'https://acct.r2.cloudflarestorage.com', bucket: 'bkt', accessKeyId: 'AK', secretAccessKey: 'SK' });
    await assert.rejects(() => s3.deleteObject('k'), /403.*SignatureDoesNotMatch/);
  } finally {
    global.fetch = realFetch;
  }
});

test('a 200 response that carries an <Error> body fails CompleteMultipartUpload', async () => {
  const realFetch = global.fetch;
  global.fetch = async () => ({ ok: true, status: 200, text: async () => '<Error><Code>InvalidPart</Code></Error>' });
  try {
    const s3 = createS3({ endpoint: 'https://acct.r2.cloudflarestorage.com', bucket: 'bkt', accessKeyId: 'AK', secretAccessKey: 'SK' });
    await assert.rejects(() => s3.completeMultipart('k', 'u', [{ partNumber: 1, etag: '"x"' }]), /could not complete/);
  } finally {
    global.fetch = realFetch;
  }
});
