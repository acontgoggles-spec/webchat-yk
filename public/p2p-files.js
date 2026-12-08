/* =========================================================
   Device-to-device file transfer over WebRTC data channels

   The chat server only relays the tiny connection set-up messages (offer / answer / ICE).
   The file itself flows browser -> browser, in 64 KB messages, each one encrypted with the
   room key (AES-GCM, same key as the chat) — so Render never carries the bytes.

   One transfer = one RTCPeerConnection + one reliable, ordered data channel.
     receiver (downloader) is the OFFERER, sender is the ANSWERER, so there is never an offer collision.

   Wire protocol on the data channel (JSON text messages + binary file chunks):
     receiver -> sender : {t:'go'}                      ready, start sending
     sender   -> receiver: {t:'meta', enc:bool}          are the chunks encrypted?
     sender   -> receiver: <binary chunks…>
     sender   -> receiver: {t:'end', bytes, chunks}      all sent
     receiver -> sender : {t:'done'} | {t:'cancel'}
     sender   -> receiver: {t:'error', m}

   UMD: window.P2PFiles in the browser, module.exports under Node (unit tests).
   ========================================================= */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.P2PFiles = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  const CHUNK            = 64 * 1024;          // file bytes per data-channel message (before encryption)
  const HIGH_WATER       = 4 * 1024 * 1024;    // stop feeding the channel above this many queued bytes…
  const LOW_WATER        = 1 * 1024 * 1024;    // …and carry on once it has drained below this
  const CONNECT_TIMEOUT  = 25000;              // ms allowed to bring the direct connection up
  const STALL_TIMEOUT    = 30000;              // ms without progress before a transfer is abandoned
  const MAX_ACTIVE_SENDS = 8;                  // simultaneous downloads one sender will serve

  const CONNECT_MSG = "Couldn't connect to the sender. They may be offline, or one of your networks blocks direct connections.";

  function rand() {
    const a = new Uint32Array(3);
    if (typeof crypto !== 'undefined' && crypto.getRandomValues) crypto.getRandomValues(a);
    else for (let i = 0; i < a.length; i++) a[i] = Math.floor(Math.random() * 4294967296);
    return Array.from(a, (n) => n.toString(36)).join('');
  }
  const trySend = (dc, obj) => { try { if (dc && dc.readyState === 'open') dc.send(JSON.stringify(obj)); } catch (e) { /* closing */ } };

  /**
   * opts:
   *   RTC          RTCPeerConnection constructor
   *   iceServers() -> array
   *   send(toSocketId, data)   deliver a set-up message to that person (through the chat server)
   *   crypto       { enabled(), encrypt(ArrayBuffer)->Promise<ArrayBuffer>, decrypt(ArrayBuffer)->Promise<ArrayBuffer|null> }
   *   onSends(fileId, activeCount)   optional: how many people are downloading one of our files right now
   *   timers       optional overrides { connect, stall } (tests)
   */
  function create(opts) {
    const { RTC, iceServers, send, crypto: cx } = opts;
    const timers   = Object.assign({ connect: CONNECT_TIMEOUT, stall: STALL_TIMEOUT }, opts.timers || {});
    const offers   = new Map();   // fileId -> { source(), size }   files we are sharing
    const serving  = new Map();   // tid    -> session              (we are the sender)
    const fetching = new Map();   // tid    -> session              (we are the receiver)

    const notifySends = (fileId) => {
      if (!opts.onSends) return;
      let n = 0;
      for (const s of serving.values()) if (s.fileId === fileId) n++;
      opts.onSends(fileId, n);
    };

    // ───────────────────────── sender ─────────────────────────
    function closeServing(s) {
      if (s.closed) return;
      s.closed = true;
      clearTimeout(s.timer);
      try { if (s.channel) s.channel.close(); } catch (e) { /* already closed */ }
      try { s.pc.close(); } catch (e) { /* already closed */ }
      serving.delete(s.tid);
      notifySends(s.fileId);
    }

    function waitDrain(dc) {
      if (dc.bufferedAmount <= HIGH_WATER) return Promise.resolve();
      return new Promise((resolve, reject) => {
        const stall = setTimeout(() => end(new Error('The connection stalled.')), timers.stall);
        function end(err) {
          clearTimeout(stall);
          dc.removeEventListener('bufferedamountlow', onLow);
          dc.removeEventListener('close', onClose);
          if (err) reject(err); else resolve();
        }
        const onLow   = () => end();
        const onClose = () => end(new Error('The other device disconnected.'));
        dc.bufferedAmountLowThreshold = LOW_WATER;
        dc.addEventListener('bufferedamountlow', onLow);
        dc.addEventListener('close', onClose);
      });
    }

    async function pump(s, dc, item) {
      const enc = cx.enabled();
      trySend(dc, { t: 'meta', enc });
      const acc = new Uint8Array(CHUNK);
      let accLen = 0, total = 0, chunks = 0;
      const flush = async (len) => {
        const plain = acc.slice(0, len);                         // copy: `acc` is reused
        const buf = enc ? await cx.encrypt(plain.buffer) : plain.buffer;
        await waitDrain(dc);
        if (s.closed) throw new Error('cancelled');
        dc.send(buf);
        total += len; chunks++;
      };
      for await (const piece of item.source()) {
        let off = 0;
        while (off < piece.length) {
          if (s.closed) throw new Error('cancelled');
          const n = Math.min(CHUNK - accLen, piece.length - off);
          acc.set(piece.subarray(off, off + n), accLen);
          accLen += n; off += n;
          if (accLen === CHUNK) { await flush(CHUNK); accLen = 0; }
        }
      }
      if (accLen) await flush(accLen);
      if (s.closed) throw new Error('cancelled');
      dc.send(JSON.stringify({ t: 'end', bytes: total, chunks }));
      s.timer = setTimeout(() => closeServing(s), 20000);        // receiver normally answers {t:'done'} well before this
    }

    function serve(s, dc, item) {
      s.channel = dc;
      dc.binaryType = 'arraybuffer';
      let started = false;
      dc.onmessage = (e) => {
        if (typeof e.data !== 'string') return;
        let m;
        try { m = JSON.parse(e.data); } catch (err) { return; }
        if (m.t === 'go' && !started) {
          started = true;
          clearTimeout(s.timer);
          pump(s, dc, item).catch((err) => {
            if (!s.closed) trySend(dc, { t: 'error', m: err && err.message === 'cancelled' ? 'cancelled' : 'The sender could not read the file.' });
            closeServing(s);
          });
        } else if (m.t === 'done' || m.t === 'cancel') {
          closeServing(s);
        }
      };
      dc.onclose = () => closeServing(s);
    }

    function onOffer(from, d) {
      const item = offers.get(d.fileId);
      if (!item) return send(from, { t: d.t, k: 'reject', why: 'gone' });
      if (serving.size >= MAX_ACTIVE_SENDS) return send(from, { t: d.t, k: 'reject', why: 'busy' });
      if (serving.has(d.t) || typeof d.sdp !== 'string') return;
      const s = { tid: d.t, from, fileId: d.fileId, pc: new RTC({ iceServers: iceServers() }), ready: false, queued: [], closed: false };
      serving.set(d.t, s);
      notifySends(d.fileId);
      s.pc.onicecandidate = (e) => { if (e.candidate && !s.closed) send(from, { t: s.tid, k: 'ice', c: e.candidate }); };
      s.pc.ondatachannel = (e) => serve(s, e.channel, item);
      s.pc.onconnectionstatechange = () => { if (s.pc.connectionState === 'failed' || s.pc.connectionState === 'closed') closeServing(s); };
      s.timer = setTimeout(() => closeServing(s), timers.connect + 10000);
      (async () => {
        try {
          await s.pc.setRemoteDescription({ type: 'offer', sdp: d.sdp });
          s.ready = true;
          for (const c of s.queued.splice(0)) await s.pc.addIceCandidate(c).catch(() => {});
          const answer = await s.pc.createAnswer();
          await s.pc.setLocalDescription(answer);
          send(from, { t: s.tid, k: 'answer', sdp: s.pc.localDescription.sdp });
        } catch (e) { closeServing(s); }
      })();
    }

    // ───────────────────────── receiver ─────────────────────────
    /**
     * o: { fileId, from (socket id of the sender), expectedSize (number | null), sink, onProgress(bytesSoFar) }
     * returns { promise: Promise<{bytes, result}>, cancel() }
     */
    function download(o) {
      const tid = rand();
      const s = { tid, from: o.from, pc: new RTC({ iceServers: iceServers() }), ready: false, queued: [], done: false, received: 0, enc: false };
      fetching.set(tid, s);
      let cancel = () => {};
      const promise = new Promise((resolve, reject) => {
        let chain = Promise.resolve();
        let stallTimer = null;
        const armStall = () => { clearTimeout(stallTimer); stallTimer = setTimeout(() => fail(new Error('The transfer stalled — the sender may have lost their connection.')), timers.stall); };

        function finish(err, value) {
          if (s.done) return;
          s.done = true;
          clearTimeout(s.connectTimer);
          clearTimeout(stallTimer);
          fetching.delete(tid);
          setTimeout(() => { try { s.pc.close(); } catch (e) { /* closed */ } }, err ? 0 : 1500);   // let {t:'done'} flush
          if (err) { try { if (o.sink.abort) o.sink.abort(); } catch (e) { /* ignore */ } reject(err); }
          else resolve(value);
        }
        function fail(err) { trySend(s.dc, { t: 'cancel' }); finish(err); }
        s.fail = fail;
        cancel = () => fail(Object.assign(new Error('Download cancelled.'), { name: 'AbortError' }));

        async function handle(data) {
          if (typeof data === 'string') {
            let m;
            try { m = JSON.parse(data); } catch (e) { return; }
            if (m.t === 'meta') { s.enc = !!m.enc; if (s.enc && !cx.enabled()) throw new Error('This file is encrypted with the room key, which you don\'t have. Open the room with the invite link.'); }
            else if (m.t === 'end') {
              if (m.bytes !== s.received) throw new Error('The file arrived incomplete. Please try again.');
              if (o.expectedSize != null && s.received !== o.expectedSize) throw new Error('The file arrived with the wrong size. Please try again.');
              const result = await o.sink.close();
              trySend(s.dc, { t: 'done' });
              finish(null, { bytes: s.received, result });
            } else if (m.t === 'error') {
              throw new Error(m.m === 'cancelled' ? 'The sender stopped sharing this file.' : (m.m || 'The sender stopped the transfer.'));
            }
            return;
          }
          armStall();
          let bytes = new Uint8Array(data);
          if (s.enc) {
            const plain = await cx.decrypt(data);
            if (plain === null || plain === undefined) throw new Error('Could not decrypt the file (wrong room key?).');
            bytes = new Uint8Array(plain);
          }
          await o.sink.write(bytes);
          s.received += bytes.length;
          if (o.onProgress) o.onProgress(s.received);
        }
        const enqueue = (data) => { chain = chain.then(() => (s.done ? null : handle(data))).catch((e) => fail(e)); };

        const dc = s.pc.createDataChannel('file', { ordered: true });
        s.dc = dc;
        dc.binaryType = 'arraybuffer';
        dc.onopen    = () => { clearTimeout(s.connectTimer); armStall(); trySend(dc, { t: 'go' }); };
        dc.onmessage = (e) => enqueue(e.data);
        dc.onclose   = () => { chain.then(() => { if (!s.done) fail(new Error('The sender disconnected before the file finished.')); }); };

        s.pc.onicecandidate = (e) => { if (e.candidate && !s.done) send(o.from, { t: tid, k: 'ice', c: e.candidate }); };
        s.pc.onconnectionstatechange = () => { if (s.pc.connectionState === 'failed') fail(new Error(CONNECT_MSG)); };
        s.connectTimer = setTimeout(() => fail(new Error(CONNECT_MSG)), timers.connect);

        (async () => {
          try {
            const offer = await s.pc.createOffer();
            await s.pc.setLocalDescription(offer);
            send(o.from, { t: tid, k: 'offer', fileId: o.fileId, sdp: s.pc.localDescription.sdp });
          } catch (e) { fail(e); }
        })();
      });
      return { promise, cancel: () => cancel() };
    }

    // ───────────────────────── set-up messages from the server ─────────────────────────
    function handleSignal(from, d) {
      if (!d || typeof d !== 'object' || typeof d.t !== 'string') return;
      if (d.k === 'offer') return onOffer(from, d);
      const s = d.k === 'ice' ? (fetching.get(d.t) || serving.get(d.t)) : fetching.get(d.t);
      if (!s || s.from !== from) return;                            // only the person we are talking to may steer this transfer
      if (d.k === 'answer') {
        s.pc.setRemoteDescription({ type: 'answer', sdp: d.sdp })
          .then(async () => { s.ready = true; for (const c of s.queued.splice(0)) await s.pc.addIceCandidate(c).catch(() => {}); })
          .catch((e) => s.fail(e));
      } else if (d.k === 'ice' && d.c) {
        if (!s.ready) s.queued.push(d.c); else s.pc.addIceCandidate(d.c).catch(() => {});
      } else if (d.k === 'reject') {
        s.fail(new Error(d.why === 'busy' ? 'The sender is busy sending to others. Try again in a minute.'
          : 'The sender no longer has this file (they closed or reloaded the page).'));
      }
    }

    return {
      /** Start sharing a file: source() returns an async iterable of Uint8Array pieces (a fresh one per downloader). */
      offer(fileId, item) { offers.set(fileId, item); },
      withdraw(fileId) {
        offers.delete(fileId);
        for (const s of [...serving.values()]) if (s.fileId === fileId) closeServing(s);
      },
      isOffered: (fileId) => offers.has(fileId),
      clearOffers() { for (const id of [...offers.keys()]) this.withdraw(id); },
      activeSends(fileId) { let n = 0; for (const s of serving.values()) if (s.fileId === fileId) n++; return n; },
      handleSignal,
      download,
      closeAll() {
        for (const s of [...serving.values()]) closeServing(s);
        for (const s of [...fetching.values()]) s.fail(Object.assign(new Error('Cancelled.'), { name: 'AbortError' }));
      },
    };
  }

  // ───────────────────────── where the bytes come from ─────────────────────────
  /** A File, read lazily 1 MB at a time (never loaded whole). */
  function fileSource(file) {
    return async function* () {
      const STEP = 1024 * 1024;
      for (let off = 0; off < file.size; off += STEP) {
        yield new Uint8Array(await file.slice(off, Math.min(off + STEP, file.size)).arrayBuffer());
      }
    };
  }

  /** A folder, zipped on the fly (store only) for each downloader — nothing is kept in memory. */
  function folderSource(files, fflate) {
    return async function* () {
      const { Zip, ZipDeflate } = fflate;
      const out = [];
      let zipError = null;
      const zip = new Zip((err, data) => { if (err) zipError = err; else out.push(data.slice()); });
      for (const file of files) {
        const entry = new ZipDeflate(file.webkitRelativePath || file.name, { level: 0 });
        zip.add(entry);
        const reader = file.stream().getReader();
        for (;;) {
          const { done, value } = await reader.read();
          if (done) { entry.push(new Uint8Array(0), true); break; }
          entry.push(value, false);
          while (out.length) yield out.shift();
          if (zipError) throw zipError;
        }
        while (out.length) yield out.shift();
        if (zipError) throw zipError;
      }
      zip.end();
      while (out.length) yield out.shift();
      if (zipError) throw zipError;
    };
  }

  // ───────────────────────── where the bytes go ─────────────────────────
  /** Keep everything in memory (browsers that cannot write to disk while downloading). */
  function memorySink({ cap, type }) {
    const parts = [];
    let n = 0;
    return {
      async write(b) {
        n += b.length;
        if (n > cap) throw new Error('This file is too big for this browser to hold in memory. Open the room in Chrome or Edge on a computer to save it straight to disk.');
        parts.push(b);
      },
      async close() { return new Blob(parts, { type: type || 'application/octet-stream' }); },
      async abort() { parts.length = 0; },
    };
  }

  /** Write straight into a FileSystemWritableFileStream (Chrome / Edge): any size, no memory use. */
  function writableSink(writable) {
    return {
      async write(b) { await writable.write(b); },
      async close() { await writable.close(); return null; },
      async abort() { try { await writable.abort(); } catch (e) { /* ignore */ } },
    };
  }

  return { create, fileSource, folderSource, memorySink, writableSink, CHUNK };
});
