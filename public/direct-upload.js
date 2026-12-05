/* =========================================================
   Direct-to-storage uploader (browser -> R2 / S3 presigned URLs)

   Cuts a byte stream into 1 MiB "frames" (optionally encrypted — the very same
   [4-byte length][12-byte IV][ciphertext+tag] framing the chat already uses), groups
   frames into FIXED-SIZE parts (R2 requires every part except the last to be the same
   size) and PUTs a few parts at a time. File bytes never pass through the chat server.

   UMD: window.DirectUpload in the browser, module.exports under Node (unit tests).
   ========================================================= */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.DirectUpload = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  const MIN_PART_BYTES = 5 * 1024 * 1024;   // S3/R2 minimum for every part except the last

  function abortError() {
    const e = new Error('Upload cancelled.');
    e.name = 'AbortError';
    return e;
  }
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  /**
   * opts:
   *  frameBytes, framesPerPart  - sizes announced by the server
   *  encryptFrame(ArrayBuffer) -> Promise<ArrayBuffer>   (identity when E2EE is off)
   *  getPartUrl(partNumber)    -> Promise<string>         (presigned PUT url)
   *  putPart(url, blob, onProgress(loadedBytes), setAbort(fn)) -> Promise
   *  onBytes(delta)            - uploaded-byte counter (negative = a failed attempt rolled back)
   *  isCancelled()             - polled between steps
   */
  function create(opts) {
    const {
      frameBytes, framesPerPart, encryptFrame, getPartUrl, putPart,
      onBytes = () => {}, isCancelled = () => false,
      maxInflight = 3, maxAttempts = 4, retryDelayMs = 800,
    } = opts;
    if (!(frameBytes > 0) || !(framesPerPart > 0)) throw new Error('Storage did not describe its part size.');
    if (frameBytes * framesPerPart < MIN_PART_BYTES) throw new Error('Part size is below the 5 MiB storage minimum.');

    let frame = new Uint8Array(frameBytes);       // plaintext accumulator for the frame being filled
    let frameLen = 0;
    let partChunks = [];                          // encrypted frames of the part being built
    let partNo = 1;
    const inflight = new Set();
    const aborters = new Set();
    let failure = null;
    let aborted = false;

    function check() {
      if (failure) throw failure;
      if (aborted || isCancelled()) throw abortError();
    }

    async function uploadPart(n, blob) {
      let lastErr;
      for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        if (aborted || isCancelled()) throw abortError();
        let sent = 0;
        let abortFn = null;
        try {
          const url = await getPartUrl(n);        // fresh URL every attempt (they expire)
          await putPart(url, blob, (loaded) => { onBytes(loaded - sent); sent = loaded; },
            (fn) => { abortFn = fn; aborters.add(fn); });
          onBytes(blob.size - sent);              // count the whole part even if no progress events fired
          return;
        } catch (err) {
          onBytes(-sent);                         // roll back this attempt's progress
          lastErr = err;
          if (aborted || isCancelled() || err.name === 'AbortError') throw abortError();
          if (attempt < maxAttempts) await sleep(retryDelayMs * attempt);
        } finally {
          if (abortFn) aborters.delete(abortFn);
        }
      }
      throw lastErr;
    }

    async function submitPart(n, chunks) {
      const blob = new Blob(chunks);
      while (inflight.size >= maxInflight) { await Promise.race(inflight); check(); }   // back-pressure
      check();
      const p = uploadPart(n, blob)
        .catch((e) => { if (!failure) failure = e; })        // never rejects -> Promise.race stays safe
        .finally(() => inflight.delete(p));
      inflight.add(p);
    }

    async function addFrame(bytes) {                         // bytes: Uint8Array that owns an exact-size buffer
      const buf = bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength
        ? bytes.buffer : bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
      partChunks.push(await encryptFrame(buf));
      if (partChunks.length === framesPerPart) {
        const chunks = partChunks;
        partChunks = [];
        await submitPart(partNo++, chunks);
      }
    }

    /** Feed plaintext bytes (any size). Resolves when it is fine to push more. */
    async function push(bytes) {
      let off = 0;
      while (off < bytes.length) {
        check();
        const n = Math.min(frameBytes - frameLen, bytes.length - off);
        frame.set(bytes.subarray(off, off + n), frameLen);
        frameLen += n;
        off += n;
        if (frameLen === frameBytes) {
          const full = frame;
          frame = new Uint8Array(frameBytes);
          frameLen = 0;
          await addFrame(full);
        }
      }
    }

    /** Flush the tail, wait for every part. Resolves with the number of parts uploaded. */
    async function finish() {
      check();
      if (frameLen > 0) {
        const tail = frame.slice(0, frameLen);               // copy -> exact-size buffer
        frameLen = 0;
        await addFrame(tail);
      }
      if (partChunks.length) {
        const chunks = partChunks;
        partChunks = [];
        await submitPart(partNo++, chunks);
      }
      if (partNo === 1) throw new Error('Nothing to upload.');
      while (inflight.size) { await Promise.all([...inflight]); }
      check();
      return partNo - 1;
    }

    function abort() {
      aborted = true;
      aborters.forEach((fn) => { try { fn(); } catch (e) { /* already finished */ } });
    }

    return { push, finish, abort };
  }

  return { create };
});
