/* =========================================================
   WebChat-YK — Client logic
   ========================================================= */
(function () {
  const socket = io();

  // ---------- State ----------
  let myId = null;
  let myName = '';
  let myIsHost = false;
  let currentCode = null;
  let currentMode = 'public';
  let currentRoomName = '';
  let currentParticipants = [];   // full list — needed to look up names for seen avatars
  let currentSeenMap = {};        // participantId -> highest seen timestamp
  let html5QrScanner = null;
  let mediaRecorder = null;
  let recordedChunks = [];
  let recordTimer = null;
  let recordSeconds = 0;
  let typingTimeout = null;
  const joinRequests = new Map(); // requesterId -> { id, name, status }

  // Reply / edit composer state
  let replyContext = null;      // { id, senderName, preview }
  let editingMessageId = null;  // id of the message currently being edited

  let pendingE2EEKey = null;    // key generated before room code is known

  const FILE_LIMIT      = Infinity;                 // No limit — disk space is the only constraint
  const CHUNK_SIZE      = 1 * 1024 * 1024;          // 1 MB per chunk (was 512KB — fewer round-trips)
  // E2EE now encrypts files of ANY size with constant memory, since content
  // is encrypted one chunk at a time during upload rather than all at once.
  const SESSION_KEY     = 'webchat-yk-session';
  const E2EE_STORE_PFX  = 'e2ek_';

  // =========================================================
  //  E2EE — AES-256-GCM with Perfect Forward Secrecy
  //
  //  Each "epoch" is a separate 256-bit key. When the server
  //  signals a rotation the host generates a new key (epoch N+1)
  //  and the server distributes it to all live participants.
  //  Each encrypted payload carries the epoch it was encrypted
  //  with so the receiver knows which key to use.
  //  Clients keep all epoch keys for the current session.
  //  On rejoin you only get the CURRENT epoch key — past epoch
  //  messages are permanently unreadable. That IS PFS.
  // =========================================================
  const E2EE = (() => {
    let _key = null;
    const PFX = 'E2E:';

    // Fast binary→base64: process in 32KB chunks via String.fromCharCode.apply
    // instead of one character at a time with += (which is dramatically
    // slower for large data — each += can trigger a full string reallocation).
    // This was the main cause of slow encryption for voice notes / large text.
    function ab2b64(buf) {
      const bytes = new Uint8Array(buf);
      const CHUNK = 0x8000; // 32KB — safe size for fromCharCode.apply
      let binary = '';
      for (let i = 0; i < bytes.length; i += CHUNK) {
        binary += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
      }
      return btoa(binary);
    }
    function b64toAb(b64) {
      const s = atob(b64); const b = new Uint8Array(s.length);
      for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i);
      return b.buffer;
    }

    async function _enc(plainBuf) {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const c  = await crypto.subtle.encrypt({ name:'AES-GCM', iv }, _key, plainBuf);
      const o  = new Uint8Array(12 + c.byteLength);
      o.set(iv); o.set(new Uint8Array(c), 12);
      return o.buffer;
    }
    async function _dec(encBuf) {
      const d = new Uint8Array(encBuf);
      return crypto.subtle.decrypt({ name:'AES-GCM', iv: d.slice(0,12) }, _key, d.slice(12));
    }

    return {
      get enabled() { return !!_key; },
      isEncrypted(v) { return typeof v === 'string' && v.startsWith(PFX); },

      async generate() {
        _key = await crypto.subtle.generateKey(
          { name:'AES-GCM', length:256 }, true, ['encrypt','decrypt']
        );
        return this.exportKey();
      },

      async exportKey() {
        if (!_key) return null;
        return ab2b64(await crypto.subtle.exportKey('raw', _key));
      },

      async loadKey(b64) {
        try {
          const raw = b64toAb(b64);
          _key = await crypto.subtle.importKey(
            'raw', raw, { name:'AES-GCM' }, true, ['encrypt','decrypt']
          );
          return true;
        } catch { _key = null; return false; }
      },

      clear() { _key = null; },

      async fingerprint() {
        if (!_key) return null;
        try {
          const raw  = await crypto.subtle.exportKey('raw', _key);
          const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', raw));
          const hex  = Array.from(hash.slice(0,10))
            .map(b => b.toString(16).padStart(2,'0')).join('').toUpperCase();
          return hex.match(/.{4}/g).join(' · ');
        } catch { return null; }
      },

      async encryptText(plain) {
        if (!_key) return plain;
        return PFX + ab2b64(await _enc(new TextEncoder().encode(plain).buffer));
      },

      async decryptText(val) {
        if (!val || !val.startsWith(PFX)) return val;
        if (!_key) return null;
        try {
          return new TextDecoder().decode(await _dec(b64toAb(val.slice(PFX.length))));
        } catch { return null; }
      },

      async encryptBuffer(buf) {
        if (!_key) return buf;
        return _enc(buf);
      },

      async decryptBuffer(buf) {
        if (!_key) return buf;
        try { return await _dec(buf); } catch { return null; }
      },

      // Encrypt one piece of a larger file and wrap it with a 4-byte
      // length-prefix frame: [4-byte LE length][12-byte IV][ciphertext+tag].
      // This lets the receiver decrypt incrementally as bytes arrive over
      // the network instead of waiting for the whole file to download —
      // each frame is self-describing so frame boundaries survive network
      // chunking regardless of how the data happens to be split in transit.
      async encryptFramedChunk(buf) {
        if (!_key) return buf;
        const ivPlusCipher = await _enc(buf);          // [12-byte IV][cipher+tag]
        const body  = new Uint8Array(ivPlusCipher);
        const frame = new Uint8Array(4 + body.length);
        new DataView(frame.buffer).setUint32(0, body.length, true);  // little-endian length
        frame.set(body, 4);
        return frame.buffer;
      },
    };
  })();

  // ── Key helpers ───────────────────────────────────────────
  function storeRoomKey(code, b64) { sessionStorage.setItem(E2EE_STORE_PFX + code, b64); }
  function loadRoomKey(code)       { return sessionStorage.getItem(E2EE_STORE_PFX + code); }
  function clearRoomKey(code)      { if (code) sessionStorage.removeItem(E2EE_STORE_PFX + code); }

  function getInviteUrl(code) {
    const key = loadRoomKey(code);
    const base = `${location.origin}${location.pathname}?code=${code}`;
    return key ? `${base}#k=${encodeURIComponent(key)}` : base;
  }

  // Extract E2EE key from URL fragment at page load
  (function extractKeyFromURL() {
    const hash = window.location.hash;
    if (!hash.startsWith('#k=')) return;
    const b64  = decodeURIComponent(hash.slice(3));
    const code = new URLSearchParams(window.location.search).get('code');
    if (code && b64) storeRoomKey(code.toUpperCase(), b64);
    // Clean the fragment from the address bar (no reload)
    history.replaceState(null, '', window.location.pathname + window.location.search);
  })();

  function updateE2EEBadge() {
    const badge = $('e2eeBadge');
    if (!badge) return;
    if (E2EE.enabled) {
      badge.innerHTML    = '<i data-lucide="shield-check" class="ic"></i><span class="e2ee-label">End-to-end encrypted</span>';
      badge.className    = 'e2ee-badge on';
      badge.title        = 'All messages are encrypted. Only people with the invite link can read them.';
    } else {
      badge.innerHTML    = '<i data-lucide="shield-alert" class="ic"></i><span class="e2ee-label">No encryption key</span>';
      badge.className    = 'e2ee-badge off';
      badge.title        = 'You joined via room code only. Ask the host to share the invite link to enable encryption.';
    }
  }

  function getClientId() {
    let id = localStorage.getItem('webchat-yk-clientid');
    if (!id) {
      id = 'c_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 10);
      localStorage.setItem('webchat-yk-clientid', id);
    }
    return id;
  }
  const clientId = getClientId();

  function saveSession() {
    sessionStorage.setItem(SESSION_KEY, JSON.stringify({ code: currentCode, name: myName }));
  }
  function getSavedSession() {
    try {
      const raw = sessionStorage.getItem(SESSION_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch (e) { return null; }
  }
  function clearSavedSession() { sessionStorage.removeItem(SESSION_KEY); }

  function genTempId() {
    return 't_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 9);
  }

  // ---------- Helpers: DOM ----------
  const $ = (id) => document.getElementById(id);
  const qs = (sel, root = document) => root.querySelector(sel);
  const qsa = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  // ---------- Icon system (Lucide line icons) ----------
  function icon(name, cls) {
    return `<i data-lucide="${name}" class="ic ${cls || ''}"></i>`;
  }
  let iconRAF = null;
  function scheduleIconRender() {
    if (iconRAF) return;
    iconRAF = requestAnimationFrame(() => {
      iconRAF = null;
      if (window.lucide) lucide.createIcons();
    });
  }
  if (window.lucide) lucide.createIcons();
  new MutationObserver(scheduleIconRender).observe(document.body, { childList: true, subtree: true });

  function show(el) { el.classList.remove('hidden'); }
  function hide(el) { el.classList.add('hidden'); }

  function toast(message, duration = 3500) {
    const el = document.createElement('div');
    el.className = 'toast';
    el.textContent = message;
    $('toastContainer').appendChild(el);
    setTimeout(() => el.remove(), duration);
  }

  function escapeHtml(str) {
    const d = document.createElement('div');
    d.textContent = str == null ? '' : str;
    return d.innerHTML;
  }

  function initials(name) { return (name || '?').trim().slice(0, 2).toUpperCase(); }

  function formatTime(ts) {
    return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }

  function formatCallDuration(sec) {
    const m = Math.floor(sec / 60), s = sec % 60;
    return `${m}:${s.toString().padStart(2, '0')}`;
  }

  function formatBytes(bytes) {
    if (!bytes && bytes !== 0) return '';
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
  }

  // Browsers (especially on Android/Windows) often leave file.type blank
  // for formats like HEIC, so we also check the file extension as a
  // fallback — this is what makes images/videos reliably preview.
  const IMAGE_EXTS = ['jpg','jpeg','png','gif','webp','bmp','svg','avif','tiff','tif','ico','heic','heif'];
  const VIDEO_EXTS = ['mp4','mov','m4v','webm','mkv','avi','wmv','flv','3gp','3g2','ogv','ts','mts','m2ts','mxf','rm','rmvb'];
  const HEIC_EXTS  = ['heic','heif'];
  // Extra MIME types browsers report inconsistently (especially MOV = video/quicktime)
  const IMAGE_MIMES = ['image/'];
  const VIDEO_MIMES = ['video/','video/quicktime','video/x-msvideo','video/x-matroska','video/x-flv'];
  function fileExt(name) { return (name || '').split('.').pop().toLowerCase(); }
  function isImageType(fileType, fileName) {
    const t = (fileType || '').toLowerCase();
    if (IMAGE_MIMES.some((m) => t.startsWith(m))) return true;
    return IMAGE_EXTS.includes(fileExt(fileName));
  }
  function isVideoType(fileType, fileName) {
    const t = (fileType || '').toLowerCase();
    if (VIDEO_MIMES.some((m) => t.startsWith(m) || t === m)) return true;
    return VIDEO_EXTS.includes(fileExt(fileName));
  }
  function isHeicType(fileType, fileName) {
    return fileType === 'image/heic' || fileType === 'image/heif' || HEIC_EXTS.includes(fileExt(fileName));
  }

  // ---------- Theme ----------
  const THEMES = ['glass', 'dark', 'light'];
  function applyTheme(theme) {
    document.body.dataset.theme = theme;
    localStorage.setItem('webchat-yk-theme', theme);
  }
  function cycleTheme() {
    const current = document.body.dataset.theme || 'glass';
    const next = THEMES[(THEMES.indexOf(current) + 1) % THEMES.length];
    applyTheme(next);
    toast(`Theme: ${next.charAt(0).toUpperCase() + next.slice(1)}`, 1500);
  }
  (function initTheme() {
    const saved = localStorage.getItem('webchat-yk-theme');
    applyTheme(saved && THEMES.includes(saved) ? saved : 'glass');
  })();
  $('themeBtn').addEventListener('click', cycleTheme);
  $('themeBtn2').addEventListener('click', cycleTheme);

  // ---------- Lobby: chooser -> form navigation ----------
  function openForm(which) {
    hide($('chooserView'));
    show($('formView'));
    qsa('.tab-panel').forEach((p) => hide(p));
    show($(`panel-${which}`));
  }
  function backToChooser() {
    hide($('formView'));
    show($('chooserView'));
    $('joinError').textContent = '';
  }
  $('chooseCreate').addEventListener('click', () => openForm('create'));
  $('chooseJoin').addEventListener('click', () => openForm('join'));
  $('backToChooser').addEventListener('click', backToChooser);

  // ---------- Lobby: Mode toggle ----------
  let selectedMode = 'public';
  qsa('.mode-opt').forEach((btn) => {
    btn.addEventListener('click', () => {
      qsa('.mode-opt').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      selectedMode = btn.dataset.mode;
      $('modeHint').textContent =
        selectedMode === 'public'
          ? 'Anyone with the room code can join instantly.'
          : 'New members must be approved by you before they can join.';
    });
  });

  // ---------- Create / Join ----------
  $('createBtn').addEventListener('click', async () => {
    const name     = $('createName').value.trim() || 'Host';
    const roomName = $('createRoomName').value.trim();
    myName = name;
    // Generate key BEFORE creating the room so we can send it with the event
    pendingE2EEKey = await E2EE.generate();
    socket.emit('create-room', { name, mode: selectedMode, roomName, clientId, e2eeKey: pendingE2EEKey });
  });

  $('joinBtn').addEventListener('click', () => {
    const name = $('joinName').value.trim() || 'Guest';
    const code = $('joinCode').value.trim().toUpperCase();
    $('joinError').textContent = '';
    if (code.length !== 8) {
      $('joinError').textContent = 'Room codes are 8 characters long (e.g. AB12CD34).';
      return;
    }
    myName = name;
    socket.emit('join-room', { code, name, clientId });
  });

  (function prefillFromURL() {
    const params = new URLSearchParams(window.location.search);
    const codeParam = params.get('code');
    if (codeParam) {
      openForm('join');
      $('joinCode').value = codeParam.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 8);
    }
  })();

  // ---------- QR Scanner ----------
  $('scanBtn').addEventListener('click', () => {
    show($('scanModal'));
    html5QrScanner = new Html5Qrcode('qr-reader');
    html5QrScanner
      .start(
        { facingMode: 'environment' },
        { fps: 10, qrbox: 220 },
        (decodedText) => {
          let code = decodedText.trim();
          try {
            const u = new URL(decodedText);
            const c = u.searchParams.get('code');
            if (c) code = c;
          } catch (e) { /* not a URL */ }
          code = code.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 8);
          $('joinCode').value = code;
          stopScanner();
          hide($('scanModal'));
          toast('QR scanned! Tap "Join Room" to continue.');
        },
        () => {}
      )
      .catch(() => {
        toast('Could not access camera. Check permissions.');
        hide($('scanModal'));
      });
  });

  function stopScanner() {
    if (html5QrScanner) {
      html5QrScanner.stop().then(() => html5QrScanner.clear()).catch(() => {});
      html5QrScanner = null;
    }
  }
  $('closeScan').addEventListener('click', () => {
    stopScanner();
    hide($('scanModal'));
  });

  $('cancelPending').addEventListener('click', () => {
    hide($('pendingOverlay'));
    socket.emit('leave-room');
  });

  // ---------- Socket events: room lifecycle ----------
  // True only once the server has confirmed we're actually seated in a
  // room. Opening the system file/photo picker can briefly disconnect and
  // silently reconnect the socket — uploads attempted in that small window
  // used to fail with "Not in a room", so anything that talks to the room
  // waits for this to flip back on first.
  let isRoomReady = false;

  function waitUntilRoomReady(timeoutMs = 6000) {
    if (isRoomReady) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const start = Date.now();
      const iv = setInterval(() => {
        if (isRoomReady) {
          clearInterval(iv);
          resolve();
        } else if (Date.now() - start > timeoutMs) {
          clearInterval(iv);
          reject(new Error('Still reconnecting — please try again in a moment.'));
        }
      }, 100);
    });
  }

  socket.on('connect', () => {
    myId = socket.id;
    const saved = getSavedSession();
    if (saved && saved.code) {
      myName = saved.name || myName;
      socket.emit('rejoin-room', { code: saved.code, clientId });
    }
  });

  socket.on('rejoin-failed', () => {
    if (currentCode) {
      toast('You were disconnected for too long and left the room.');
      isRoomReady = false;
      backToLobby();
    }
  });

  socket.on('room-created', (data) => { isRoomReady = true; enterChat(data); });
  socket.on('join-success', (data) => {
    hide($('pendingOverlay'));
    isRoomReady = true;
    if (currentCode === data.code) {
      // Silent reconnect — resync state without re-rendering the whole chat
      myIsHost = data.isHost;
      // Reload key in case it was cleared during the brief disconnect
      if (data.e2eeKey && !E2EE.enabled) {
        E2EE.loadKey(data.e2eeKey);
        storeRoomKey(data.code, data.e2eeKey);
        setTimeout(() => updateE2EEBadge(), 50);
      }
      renderHostBadge();
      renderParticipants(data.participants);
      toggleHostOnlyUI();
      saveSession();
      return;
    }
    enterChat(data);
  });
  socket.on('join-pending', () => show($('pendingOverlay')));
  socket.on('join-declined', () => {
    hide($('pendingOverlay'));
    toast('The host declined your request to join.');
  });
  socket.on('join-error', ({ message }) => { $('joinError').textContent = message; });
  socket.on('create-error', ({ message }) => toast(message || 'Could not create the room. Please try again.', 5000));
  socket.on('removed-from-room', () => {
    toast('You were removed from the room by the host.');
    isRoomReady = false;
    backToLobby();
  });
  socket.on('room-closed', () => {
    toast('The host closed this room.');
    isRoomReady = false;
    backToLobby();
  });
  socket.on('room-closed-idle', () => {
    toast('This room was closed after 24 hours of inactivity.', 5000);
    isRoomReady = false;
    backToLobby();
  });
  socket.on('you-are-host', () => {
    myIsHost = true;
    toast("You're now the host of this room.");
    renderHostBadge();
    toggleHostOnlyUI();
  });

  function toggleHostOnlyUI() {
    qs('.requests-wrap').style.display = myIsHost ? '' : 'none';
    if (myIsHost) show($('closeRoomBtn')); else hide($('closeRoomBtn'));
  }

  async function enterChat({ code, mode, isHost, participants, roomName, messages, e2eeKey, seenMap }) {
    currentCode     = code;
    currentMode     = mode;
    myIsHost        = isHost;
    currentRoomName = roomName || `Room ${code}`;
    myName = myName || (isHost ? $('createName').value.trim() : '') || 'Guest';
    saveSession();
    messageStore.clear();
    closeMessageMenu();

    // ── E2EE key setup (awaited so history decrypts correctly) ─
    E2EE.clear();
    const keyToLoad = e2eeKey || pendingE2EEKey || loadRoomKey(code);
    if (keyToLoad) {
      await E2EE.loadKey(keyToLoad);
      storeRoomKey(code, keyToLoad);
    }
    pendingE2EEKey = null;
    // ───────────────────────────────────────────────────────────

    // Apply initial seen map from server
    currentSeenMap = seenMap || {};

    $('lobby').classList.remove('active');
    $('chatScreen').classList.add('active');

    $('roomCodeDisplay').textContent = code;
    $('headerRoomName').textContent = currentRoomName;
    document.title = `${currentRoomName} — WebChat-YK`;
    updateE2EEBadge();
    renderHostBadge();
    renderParticipants(participants);
    buildQR(code);

    joinRequests.clear();
    renderRequestsPanel();
    toggleHostOnlyUI();
    cancelReply();
    cancelEdit();

    $('messages').innerHTML = '';

    // Derive and show key fingerprint — lets users verify they all share the same key
    E2EE.fingerprint().then((fp) => {
      const el = $('fingerprintDisplay');
      if (!el) return;
      if (fp) {
        el.innerHTML = `<i data-lucide="key-round" class="ic"></i> ${fp}`;
        el.title = 'Room key fingerprint. Compare with others — if everyone sees the same code, your chat is secure.';
        el.style.display = '';
      } else {
        el.textContent = '';
        el.style.display = 'none';
      }
    });
    const history = Array.isArray(messages) ? messages : [];
    if (history.length) {
      for (const msg of history) {
        const dec = await decryptMessage(msg);
        appendChatMessage(dec);
      }
      appendSystemMessage(`You're back in ${currentRoomName}. Showing previous messages.`);
    } else {
      appendSystemMessage(`Welcome to ${currentRoomName}! ${mode === 'private' ? 'Private room' : 'Public room'}.`);
    }
    updateSeenAvatars();
  }

  function renderHostBadge() {
    $('roomModeBadge').innerHTML = currentMode === 'private'
      ? '<i data-lucide="lock" class="ic"></i> Private'
      : '<i data-lucide="globe" class="ic"></i> Public';
  }

  function buildQR(code) {
    const box = $('qrBox');
    box.innerHTML = '';
    const joinUrl = getInviteUrl(code); // includes #k=KEY so scanning grants decrypt access
    // eslint-disable-next-line no-undef
    new QRCode(box, { text: joinUrl, width: 150, height: 150, colorDark: '#1c1d2b', colorLight: '#ffffff' });
  }

  function backToLobby() {
    if (inCall) endCallLocally();
    if (p2p) { p2p.closeAll(); p2p.clearOffers(); }           // leaving the room stops sharing and receiving
    sharedFiles.clear();
    p2pSendUI.clear();
    E2EE.clear();
    closeMessageMenu();
    messageStore.clear();
    currentCode = null;
    myIsHost = false;
    isRoomReady = false;
    clearSavedSession();
    $('chatScreen').classList.remove('active');
    $('lobby').classList.add('active');
    backToChooser();
    $('joinCode').value = '';
    $('joinError').textContent = '';
    $('sidebar').classList.remove('open');
    hide($('sidebarOverlay'));
    qs('.chat-shell').classList.remove('sidebar-collapsed');
  }

  // ---------- Participants ----------
  function renderParticipants(list) {
    currentParticipants = list;
    updateSeenAvatars();
    $('participantCount').textContent = list.length;
    const ul = $('participantsList');
    ul.innerHTML = '';
    list.forEach((p) => {
      const li = document.createElement('li');
      const nameSpan = document.createElement('div');
      nameSpan.className = 'p-name';
      nameSpan.innerHTML = `<span class="p-avatar">${initials(p.name)}</span><span>${escapeHtml(p.name)}${p.id === myId ? ' (you)' : ''}</span>`;
      li.appendChild(nameSpan);

      if (p.isHost) {
        const tag = document.createElement('span');
        tag.className = 'host-tag';
        tag.innerHTML = '<i data-lucide="crown" class="ic"></i>HOST';
        li.appendChild(tag);
      } else if (myIsHost) {
        const btn = document.createElement('button');
        btn.className = 'remove-btn';
        btn.title = 'Remove participant';
        btn.innerHTML = '<i data-lucide="x" class="ic"></i>';
        btn.addEventListener('click', () => {
          if (confirm(`Remove ${p.name} from the room?`)) {
            socket.emit('remove-participant', { participantId: p.id });
          }
        });
        li.appendChild(btn);
      }
      ul.appendChild(li);
    });
  }

  socket.on('participants-update', (list) => {
    renderParticipants(list);
    const me = list.find((p) => p.id === myId);
    if (me) { myIsHost = !!me.isHost; toggleHostOnlyUI(); }
  });

  // ---------- Join requests: toast + persistent inbox ----------
  socket.on('join-request', ({ id, name }) => {
    joinRequests.set(id, { id, name, status: 'pending' });
    renderRequestsPanel();

    const el = document.createElement('div');
    el.className = 'toast request';
    el.dataset.requestId = id;
    el.innerHTML = `
      <span><i data-lucide="bell" class="ic"></i> <strong>${escapeHtml(name)}</strong> wants to join your room.</span>
      <div class="toast-actions">
        <button class="accept-btn">Accept</button>
        <button class="decline-btn">Decline</button>
      </div>`;
    qs('.accept-btn', el).addEventListener('click', () => { resolveJoinRequest(id, true); el.remove(); });
    qs('.decline-btn', el).addEventListener('click', () => { resolveJoinRequest(id, false); el.remove(); });
    $('requestToastContainer').appendChild(el);
    setTimeout(() => el.remove(), 6000);
  });

  socket.on('join-cancelled', ({ id }) => {
    const req = joinRequests.get(id);
    if (req && req.status === 'pending') { req.status = 'cancelled'; renderRequestsPanel(); }
    const liveToast = qs(`.toast.request[data-request-id="${id}"]`, $('requestToastContainer'));
    if (liveToast) liveToast.remove();
  });

  function resolveJoinRequest(id, accept) {
    socket.emit('join-response', { requesterId: id, accept });
    const req = joinRequests.get(id);
    if (req) { req.status = accept ? 'accepted' : 'declined'; renderRequestsPanel(); }
  }

  function renderRequestsPanel() {
    const list = $('requestsList');
    const items = Array.from(joinRequests.values()).reverse();
    const pendingCount = items.filter((r) => r.status === 'pending').length;

    const badge = $('requestsBadge');
    if (pendingCount > 0) { badge.textContent = pendingCount; show(badge); } else { hide(badge); }

    if (!items.length) { list.innerHTML = '<li class="requests-empty">No requests yet.</li>'; return; }

    list.innerHTML = '';
    items.forEach((r) => {
      const li = document.createElement('li');
      li.className = 'request-item';
      const statusLabel = r.status === 'pending' ? 'Waiting…'
        : r.status === 'accepted' ? 'Accepted'
        : r.status === 'cancelled' ? 'Cancelled'
        : 'Declined';
      li.innerHTML = `
        <div class="request-item-top">
          <span class="request-item-name">${escapeHtml(r.name)}</span>
          <span class="request-status ${r.status}">${statusLabel}</span>
        </div>`;
      if (r.status === 'pending') {
        const actions = document.createElement('div');
        actions.className = 'toast-actions';
        actions.innerHTML = '<button class="accept-btn">Accept</button><button class="decline-btn">Decline</button>';
        qs('.accept-btn', actions).addEventListener('click', () => resolveJoinRequest(r.id, true));
        qs('.decline-btn', actions).addEventListener('click', () => resolveJoinRequest(r.id, false));
        li.appendChild(actions);
      }
      list.appendChild(li);
    });
  }

  $('requestsBtn').addEventListener('click', () => $('requestsPanel').classList.toggle('hidden'));
  document.addEventListener('click', (e) => {
    const wrap = qs('.requests-wrap');
    if (wrap && !wrap.contains(e.target)) $('requestsPanel').classList.add('hidden');
  });

  // ---------- Sidebar toggle (desktop: collapse, mobile: drawer) ----------
  function isMobileLayout() { return window.matchMedia('(max-width: 860px)').matches; }
  $('openSidebar').addEventListener('click', () => {
    if (isMobileLayout()) { $('sidebar').classList.add('open'); show($('sidebarOverlay')); }
    else { qs('.chat-shell').classList.toggle('sidebar-collapsed'); }
  });
  function closeSidebarFn() { $('sidebar').classList.remove('open'); hide($('sidebarOverlay')); }
  $('closeSidebar').addEventListener('click', closeSidebarFn);
  $('sidebarOverlay').addEventListener('click', closeSidebarFn);

  // ---------- Copy code ----------
  $('copyCodeBtn').addEventListener('click', () => {
    const url = getInviteUrl(currentCode);
    navigator.clipboard?.writeText(url).then(() => toast('Invite link copied! Share it to give access.'));
  });

  // ---------- Leave / Close room ----------
  $('leaveBtn').addEventListener('click', () => {
    if (confirm('Leave this room?')) { socket.emit('leave-room'); backToLobby(); }
  });
  $('closeRoomBtn').addEventListener('click', () => {
    if (confirm('Close this room for everyone? Nobody will be able to use this code afterwards.')) {
      socket.emit('close-room');
      backToLobby();
    }
  });

  // ---------- Messages ----------
  function appendSystemMessage(text) {
    const div = document.createElement('div');
    div.className = 'msg-system';
    div.textContent = text;
    $('messages').appendChild(div);
    scrollMessages();
  }
  socket.on('system-message', ({ text }) => appendSystemMessage(text));

  // Call history — rendered as its own pill (not a normal chat bubble):
  // no sender avatar, no reply/edit/delete menu, just what happened and
  // an optional one-tap "call back". Comes through the same chat-message
  // pipe as regular messages so it persists in history like anything else.
  function appendCallHistoryMessage(msg) {
    const row = document.createElement('div');
    row.className = 'msg-call-history';
    row.dataset.msgId = msg.id;
    const isVideo = msg.callType === 'video';
    const missed  = msg.callSubtype !== 'ended';
    const iconName = missed ? (isVideo ? 'video-off' : 'phone-missed') : (isVideo ? 'video' : 'phone');

    let label;
    if (msg.callSubtype === 'ended') {
      label = `${isVideo ? 'Video' : 'Voice'} call ended · ${formatCallDuration(msg.durationSec)}`;
    } else if (msg.callSubtype === 'declined') {
      label = `${escapeHtml(msg.senderName)} started a ${isVideo ? 'video' : 'voice'} call — declined`;
    } else {
      label = `Missed ${isVideo ? 'video' : 'voice'} call from ${escapeHtml(msg.senderName)}`;
    }

    row.innerHTML = `
      <span class="call-history-icon${missed ? ' missed' : ''}"><i data-lucide="${iconName}" class="ic"></i></span>
      <span class="call-history-text">${label}</span>
      <span class="call-history-time">${formatTime(msg.time)}</span>
      <button type="button" class="call-history-btn" title="Call back"><i data-lucide="${isVideo ? 'video' : 'phone'}" class="ic"></i></button>`;
    qs('.call-history-btn', row).addEventListener('click', () => {
      if (inCall) { toast('You are already in a call.', 2000); return; }
      attemptCall(msg.callType, true);
    });
    $('messages').appendChild(row);
    scrollMessages();
  }

  function scrollMessages() {
    const m = $('messages');
    m.scrollTop = m.scrollHeight;
  }

  // ── Message seen receipts ──────────────────────────────────────────────
  // Observe other people's messages entering the viewport; emit seen event
  const seenObserver = new IntersectionObserver((entries) => {
    let latestTime = 0;
    entries.forEach((entry) => {
      if (!entry.isIntersecting) return;
      const t = parseInt(entry.target.dataset.msgTime, 10);
      if (t && t > latestTime) latestTime = t;
      seenObserver.unobserve(entry.target);
    });
    if (latestTime && currentCode) socket.emit('message-seen', { time: latestTime });
  }, { root: $('messages'), threshold: 0.6 });

  socket.on('seen-update', ({ seenMap }) => {
    currentSeenMap = seenMap || {};
    updateSeenAvatars();
  });

  // Instagram-style seen: small avatar circles appear below the last message
  // each viewer has seen. They float at the bottom-right of the row, just
  // like Instagram DMs. Avatars use the participant's initials.
  function updateSeenAvatars() {
    // Clear all existing seen-avatar containers first
    qsa('.msg-seen-avatars').forEach((el) => (el.innerHTML = ''));

    // For each viewer (not me), place their avatar on the last own-message
    // row with a timestamp <= their highest seen timestamp.
    Object.entries(currentSeenMap).forEach(([viewerId, seenTime]) => {
      if (viewerId === myId) return;
      const viewer = currentParticipants.find((p) => p.id === viewerId);
      if (!viewer) return;

      // Walk own-message rows to find the last one this viewer has seen
      const ownRows = qsa('.msg-row.own[data-msg-time]');
      let targetRow = null;
      for (const row of ownRows) {
        const t = parseInt(row.dataset.msgTime, 10);
        if (t <= Number(seenTime)) targetRow = row;
      }
      if (!targetRow) return;

      // Get or create the seen-avatars container on that row
      let container = qs('.msg-seen-avatars', targetRow);
      if (!container) {
        container = document.createElement('div');
        container.className = 'msg-seen-avatars';
        targetRow.appendChild(container);
      }

      const av = document.createElement('div');
      av.className = 'seen-avatar';
      av.textContent = initials(viewer.name);
      av.title = `Seen by ${viewer.name}`;
      container.appendChild(av);
    });
  }

  function buildPreviewText(msg) {
    if (msg.deleted) return 'This message was deleted';
    if (msg.type === 'text') return msg.text.length > 60 ? msg.text.slice(0, 60) + '…' : msg.text;
    if (msg.type === 'audio') return 'Voice note';
    if (msg.type === 'file') {
      const isImage = isImageType(msg.fileType, msg.fileName);
      const isVideo = isVideoType(msg.fileType, msg.fileName);
      if (isImage) return 'Photo';
      if (isVideo) return 'Video';
      return msg.fileName || 'File';
    }
    return '';
  }

  // Reads an encrypted file response progressively and decrypts each
  // length-prefixed frame as soon as it has fully arrived — this is what
  // makes large encrypted images/videos start decrypting immediately
  // instead of freezing until the whole download finishes.
  // Returns an array of decrypted Uint8Array pieces (feed directly into
  // `new Blob(parts, ...)`), or null if decryption fails (wrong key).
  async function decryptFramedStream(url, onProgress) {
    const res = await fetch(url);
    if (!res.ok) throw new Error('expired');   // file deleted (24 h limit) or storage link gone
    const totalBytes = parseInt(res.headers.get('content-length') || '0', 10);
    const parts = [];
    let received = 0;
    let failed   = false;

    async function processBuffer(getMore) {
      let leftover = new Uint8Array(0);
      while (true) {
        const { done, value } = await getMore();
        if (value && value.length) {
          const merged = new Uint8Array(leftover.length + value.length);
          merged.set(leftover); merged.set(value, leftover.length);
          leftover = merged;
          received += value.length;
          if (totalBytes && onProgress) onProgress(Math.min(99, Math.round(received / totalBytes * 100)));
        }
        // Extract every complete frame currently available
        while (leftover.length >= 4) {
          const frameLen = new DataView(leftover.buffer, leftover.byteOffset, 4).getUint32(0, true);
          if (leftover.length < 4 + frameLen) break;   // frame not fully arrived yet
          const frameBytes = leftover.slice(4, 4 + frameLen);
          // eslint-disable-next-line no-await-in-loop
          const plain = await E2EE.decryptBuffer(frameBytes.buffer);
          if (plain === null) { failed = true; return; }
          parts.push(new Uint8Array(plain));
          leftover = leftover.slice(4 + frameLen);
        }
        if (done) break;
        if (failed) break;
      }
    }

    if (res.body && res.body.getReader) {
      const reader = res.body.getReader();
      await processBuffer(() => reader.read());
    } else {
      // Fallback for browsers without streaming fetch bodies — still
      // parses frames correctly, just without progressive network reads.
      const full = new Uint8Array(await res.arrayBuffer());
      let consumed = false;
      await processBuffer(async () => {
        if (consumed) return { done: true, value: null };
        consumed = true;
        return { done: true, value: full };
      });
    }

    if (onProgress) onProgress(100);
    return failed ? null : parts;
  }

  function fillBubble(bubble, msg) {
    bubble.innerHTML = '';
    bubble.classList.remove('media-bubble', 'deleted-bubble');

    if (msg.deleted) {
      bubble.classList.add('deleted-bubble');
      bubble.textContent = msg.senderId === myId ? 'You deleted this message' : 'This message was deleted';
      return;
    }

    if (msg.replyTo) {
      const quote = document.createElement('div');
      quote.className = 'reply-quote';
      quote.innerHTML = `<strong>${escapeHtml(msg.replyTo.senderName)}</strong><span>${escapeHtml(msg.replyTo.preview)}</span>`;
      quote.addEventListener('click', () => scrollToMessage(msg.replyTo.id));
      bubble.appendChild(quote);
    }

    if (msg.type === 'text') {
      const textSpan = document.createElement('span');
      textSpan.className = 'msg-text';
      textSpan.textContent = msg.text;
      bubble.appendChild(textSpan);
      if (msg.edited) {
        const tag = document.createElement('span');
        tag.className = 'edited-tag';
        tag.textContent = '(edited)';
        bubble.appendChild(tag);
      }
    } else if (msg.type === 'file') {
      if (msg.p2p) { fillP2PCard(bubble, msg); return; }
      if (msg.expired) {
        bubble.innerHTML += `<div class="msg-file expired"><span class="file-icon"><i data-lucide="file-x" class="ic"></i></span><div><div>${escapeHtml(msg.fileName || 'File')}</div><div class="file-size">No longer available</div></div></div>`;
        return;
      }
      const isImage = isImageType(msg.fileType, msg.fileName);
      const isVideo = isVideoType(msg.fileType, msg.fileName);
      const isHeic  = isHeicType(msg.fileType, msg.fileName);
      const rawSrc  = msg.fileUrl || msg.fileData;

      if (msg.fileEncrypted && E2EE.enabled) {
        bubble.innerHTML = `<div class="file-decrypt-loading" data-decrypt-status>Decrypting… 0%</div>`;
        (async () => {
          try {
            const parts = await decryptFramedStream(rawSrc, (pct) => {
              const el = qs('[data-decrypt-status]', bubble);
              if (el) el.textContent = `Decrypting… ${pct}%`;
            });
            if (!parts) { bubble.innerHTML = '<div class="msg-file"><span class="file-icon"><i data-lucide="lock" class="ic"></i></span><div>Decryption failed — wrong key?</div></div>'; return; }
            const blob = new Blob(parts, { type: msg.fileType || 'application/octet-stream' });
            const src  = URL.createObjectURL(blob);
            bubble.innerHTML = '';
            if (isImage) {
              bubble.classList.add('media-bubble');
              const img = document.createElement('img');
              img.src = src; img.className = 'chat-image'; img.alt = msg.fileName || 'Image';
              img.title = 'Click to open full size';
              img.addEventListener('click', () => window.open(src, '_blank'));
              bubble.appendChild(img);
            } else if (isVideo) {
              bubble.classList.add('media-bubble');
              const vid = document.createElement('video');
              vid.src = src; vid.controls = true; vid.className = 'chat-video'; vid.preload = 'metadata';
              bubble.appendChild(vid);
            } else {
              // Generic file — create a click-to-download link
              const wrap = document.createElement('div');
              wrap.className = 'msg-file';
              const a = document.createElement('a');
              a.href = src; a.download = msg.fileName || 'file'; a.textContent = escapeHtml(msg.fileName || 'File');
              wrap.innerHTML = `<span class="file-icon"><i data-lucide="file" class="ic"></i></span><div></div>`;
              qs('div', wrap).appendChild(a);
              const sizeEl = document.createElement('div');
              sizeEl.className = 'file-size';
              sizeEl.textContent = formatBytes(msg.fileSize);
              qs('div', wrap).appendChild(sizeEl);
              bubble.appendChild(wrap);
            }
          } catch (e) {
            bubble.innerHTML = (e && e.message === 'expired')
              ? '<div class="msg-file expired"><span class="file-icon"><i data-lucide="file-x" class="ic"></i></span><div><div>File expired</div><div class="file-size">No longer available</div></div></div>'
              : '<div class="msg-file"><span class="file-icon"><i data-lucide="lock" class="ic"></i></span><div>Could not decrypt file</div></div>';
          }
        })();
        return;
      }

      // Non-encrypted (or E2EE not available) — normal rendering
      const src = rawSrc;
      if (isImage && isHeic) {
        const wrap = document.createElement('div');
        wrap.className = 'msg-file';
        wrap.innerHTML = `
          <span class="file-icon"><i data-lucide="image" class="ic"></i></span>
          <div>
            <div><a href="${src}" download="${escapeHtml(msg.fileName || 'photo.heic')}">${escapeHtml(msg.fileName || 'Photo')}</a></div>
            <div class="file-size">${formatBytes(msg.fileSize)} · preview not supported on this device</div>
          </div>`;
        bubble.appendChild(wrap);
      } else if (isImage) {
        bubble.classList.add('media-bubble');
        const img = document.createElement('img');
        img.src = src; img.className = 'chat-image'; img.alt = msg.fileName || 'Image';
        img.title = 'Click to open full size';
        img.addEventListener('click', () => window.open(src, '_blank'));
        bubble.appendChild(img);
      } else if (isVideo) {
        bubble.classList.add('media-bubble');
        const vid = document.createElement('video');
        vid.src = src; vid.controls = true; vid.className = 'chat-video'; vid.preload = 'metadata';
        bubble.appendChild(vid);
      } else {
        const wrap = document.createElement('div');
        wrap.className = 'msg-file';
        wrap.innerHTML = `
          <span class="file-icon"><i data-lucide="file" class="ic"></i></span>
          <div>
            <div><a href="${src}" download="${escapeHtml(msg.fileName || 'file')}">${escapeHtml(msg.fileName || 'File')}</a></div>
            <div class="file-size">${formatBytes(msg.fileSize)}</div>
          </div>`;
        bubble.appendChild(wrap);
      }
    } else if (msg.type === 'audio') {
      if (msg.expired) { bubble.textContent = 'Voice note no longer available'; return; }
      if (msg.decryptFailed) { bubble.textContent = '[Encrypted voice note — key not available]'; return; }
      const audio = document.createElement('audio');
      audio.controls = true;
      audio.src = msg.fileUrl || msg.fileData;
      bubble.appendChild(audio);
    }
  }

  // In-memory store of the latest known message objects, keyed by id.
  // Lets the context menu (opened via long-press/right-click, which only
  // has a DOM row to start from) reconstruct available actions and content
  // without re-parsing the rendered bubble.
  const messageStore = new Map();

  // Builds the list of {icon, label, danger, onClick} items available for
  // a given message — shared by the WhatsApp-style context menu.
  function buildMessageMenuItems(msg) {
    if (!msg || msg.deleted) return [];
    const isOwn = msg.senderId === myId;
    const items = [];

    const copyable = msg.type === 'text' || msg.type === 'file';
    if (copyable && navigator.clipboard) {
      items.push({
        icon: 'copy',
        label: msg.type === 'text' ? 'Copy' : 'Copy filename',
        onClick: async () => {
          const toCopy = msg.type === 'text' ? msg.text : (msg.fileName || '');
          try {
            await navigator.clipboard.writeText(toCopy);
            toast('Copied', 1400);
          } catch (e) {
            toast('Copy failed — try selecting the text manually.');
          }
        },
      });
    }

    items.push({ icon: 'reply', label: 'Reply', onClick: () => startReply(msg) });

    if (isOwn && msg.type === 'text') {
      items.push({ icon: 'pencil', label: 'Edit', onClick: () => startEdit(msg) });
    }

    if (isOwn || myIsHost) {
      items.push({
        icon: 'trash-2', label: 'Delete', danger: true,
        onClick: () => {
          if (confirm('Delete this message?')) socket.emit('delete-message', { id: msg.id });
        },
      });
    }
    return items;
  }

  // Small "⋯" button, visible only on hover (desktop) — opens the exact
  // same context menu as long-press/right-click. Mobile relies purely on
  // long-press, so this stays invisible there (no hover state on touch).
  function attachMoreButton(msg, row) {
    if (msg.deleted) return;
    const wrap = document.createElement('div');
    wrap.className = 'msg-more-wrap';
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'msg-more-btn';
    btn.title = 'More';
    btn.innerHTML = '<i data-lucide="ellipsis" class="ic"></i>';
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      const rect = btn.getBoundingClientRect();
      openMessageMenu(msg, row, { x: rect.left, y: rect.bottom + 4 });
    });
    wrap.appendChild(btn);
    row.appendChild(wrap);
  }

  // ---------- WhatsApp-style floating context menu ----------
  let activeMenuRow = null;

  function closeMessageMenu() {
    hide($('messageContextMenu'));
    hide($('msgMenuBackdrop'));
    $('messageContextMenu').innerHTML = '';
    if (activeMenuRow) activeMenuRow.classList.remove('selected');
    activeMenuRow = null;
  }

  // point: {x, y} — preferred anchor in viewport coordinates.
  // For long-press this is the touch point; for the "⋯" button it's just
  // under the button; the menu is then clamped so it never runs off-screen.
  function openMessageMenu(msg, row, point) {
    const items = buildMessageMenuItems(msg);
    if (!items.length) return;

    closeMessageMenu();
    activeMenuRow = row;
    row.classList.add('selected');

    const menu = $('messageContextMenu');
    menu.innerHTML = '';
    items.forEach((item, i) => {
      if (item.danger && i > 0) {
        const div = document.createElement('div');
        div.className = 'msg-menu-divider';
        menu.appendChild(div);
      }
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'msg-menu-item' + (item.danger ? ' danger' : '');
      btn.innerHTML = `<span class="menu-icon"><i data-lucide="${item.icon}" class="ic"></i></span><span>${escapeHtml(item.label)}</span>`;
      btn.addEventListener('click', () => { closeMessageMenu(); item.onClick(); });
      menu.appendChild(btn);
    });

    show(menu);
    show($('msgMenuBackdrop'));

    // Position + clamp to viewport so the menu never gets cut off at edges.
    requestAnimationFrame(() => {
      const mw = menu.offsetWidth, mh = menu.offsetHeight;
      const vw = window.innerWidth, vh = window.innerHeight;
      let x = point.x, y = point.y;
      if (x + mw > vw - 8) x = vw - mw - 8;
      if (x < 8) x = 8;
      if (y + mh > vh - 8) y = point.y - mh - 8; // flip above if no room below
      if (y < 8) y = 8;
      menu.style.left = `${x}px`;
      menu.style.top  = `${y}px`;
    });
  }

  $('msgMenuBackdrop').addEventListener('click', closeMessageMenu);
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeMessageMenu(); });
  $('messages').addEventListener('scroll', () => { if (activeMenuRow) closeMessageMenu(); }, { passive: true });

  // Right-click (desktop) opens the same menu.
  $('messages').addEventListener('contextmenu', (e) => {
    const row = e.target.closest('.msg-row[data-msg-id]');
    if (!row) return;
    e.preventDefault();
    const msg = messageStore.get(row.dataset.msgId);
    if (msg) openMessageMenu(msg, row, { x: e.clientX, y: e.clientY });
  });

  // Long-press (touch) opens the same menu. Implemented with a manual timer
  // rather than relying on the native 'contextmenu' touch gesture, since
  // that fires inconsistently across mobile browsers (notably iOS Safari).
  (function setupLongPress() {
    const LONG_PRESS_MS = 480;
    const MOVE_CANCEL_PX = 10;
    let timer = null, startX = 0, startY = 0, firedRow = null, longPressFired = false;

    function clear() {
      clearTimeout(timer);
      timer = null;
      if (firedRow) firedRow.classList.remove('pressing');
      firedRow = null;
    }

    $('messages').addEventListener('touchstart', (e) => {
      const row = e.target.closest('.msg-row[data-msg-id]');
      if (!row) return;
      const touch = e.touches[0];
      startX = touch.clientX; startY = touch.clientY;
      longPressFired = false;
      firedRow = row;
      row.classList.add('pressing');
      timer = setTimeout(() => {
        longPressFired = true;
        row.classList.remove('pressing');
        if (navigator.vibrate) navigator.vibrate(15);
        const msg = messageStore.get(row.dataset.msgId);
        if (msg) openMessageMenu(msg, row, { x: startX, y: startY });
      }, LONG_PRESS_MS);
    }, { passive: true });

    $('messages').addEventListener('touchmove', (e) => {
      if (!timer) return;
      const touch = e.touches[0];
      if (Math.abs(touch.clientX - startX) > MOVE_CANCEL_PX || Math.abs(touch.clientY - startY) > MOVE_CANCEL_PX) {
        clear();
      }
    }, { passive: true });

    $('messages').addEventListener('touchend', (e) => {
      if (longPressFired) {
        // Suppress the click that would otherwise follow (e.g. opening an
        // image full-size) since the long-press already opened the menu.
        e.preventDefault();
      }
      clear();
    });
    $('messages').addEventListener('touchcancel', clear);
  })();



  function appendChatMessage(msg) {
    if (msg.type === 'call') { appendCallHistoryMessage(msg); return; }
    const isOwn = msg.senderId === myId;
    const row = document.createElement('div');
    row.className = `msg-row ${isOwn ? 'own' : 'other'}`;
    row.dataset.msgId  = msg.id;
    row.dataset.msgTime = msg.time;   // used by seen observer and tick logic
    messageStore.set(msg.id, msg);    // for the long-press/right-click context menu

    if (!isOwn) {
      const sender = document.createElement('div');
      sender.className = 'msg-sender';
      sender.textContent = msg.senderName;
      row.appendChild(sender);
    }

    const bubble = document.createElement('div');
    bubble.className = 'msg-bubble';
    fillBubble(bubble, msg);
    row.appendChild(bubble);

    // Time row (no tick — seen shown via avatars below)
    const timeRow = document.createElement('div');
    timeRow.className = 'msg-time-row';
    const timeEl = document.createElement('span');
    timeEl.className = 'msg-time';
    timeEl.textContent = formatTime(msg.time);
    timeRow.appendChild(timeEl);
    row.appendChild(timeRow);

    if (!msg.deleted) attachMoreButton(msg, row);

    $('messages').appendChild(row);

    // Observe non-own messages to mark as seen when they scroll into view
    if (!isOwn && msg.time) seenObserver.observe(row);

    updateSeenAvatars();
    scrollMessages();
  }

  function scrollToMessage(id) {
    const row = qs(`.msg-row[data-msg-id="${id}"]`);
    if (!row) { toast('Original message not found.', 2000); return; }
    row.scrollIntoView({ behavior: 'smooth', block: 'center' });
    row.classList.add('highlight');
    setTimeout(() => row.classList.remove('highlight'), 1400);
  }

  // Decrypt all encrypted fields in a message object
  async function decryptMessage(msg) {
    const m = Object.assign({}, msg);
    if (m.type === 'text' && E2EE.isEncrypted(m.text)) {
      const plain = await E2EE.decryptText(m.text);
      m.text = plain !== null ? plain : '[Encrypted — join via the invite link to read this]';
      m.decryptFailed = plain === null;
    }
    if (m.type === 'audio' && E2EE.isEncrypted(m.fileData)) {
      const plain = await E2EE.decryptText(m.fileData);
      m.fileData      = plain !== null ? plain : null;
      m.decryptFailed = plain === null;
    }
    if (m.type === 'file' && E2EE.isEncrypted(m.fileName)) {
      const plain = await E2EE.decryptText(m.fileName);
      m.fileName = plain !== null ? plain : '(encrypted file)';
    }
    if (m.replyTo && E2EE.isEncrypted(m.replyTo.preview)) {
      const plain = await E2EE.decryptText(m.replyTo.preview);
      m.replyTo = { ...m.replyTo, preview: plain !== null ? plain : '[encrypted]' };
    }
    return m;
  }

  socket.on('chat-message', async (msg) => {
    if (msg.senderId === myId && msg.tempId) {
      // Own upload — decrypt metadata for our own bubble finalisation
      const dec = await decryptMessage(msg);
      finalizeUploadBubble(msg.tempId, dec);
    } else {
      const dec = await decryptMessage(msg);
      appendChatMessage(dec);
    }
  });

  socket.on('message-edited', async ({ id, text, editedAt }) => {
    const row = qs(`.msg-row[data-msg-id="${id}"]`);
    let displayText = text;
    if (E2EE.isEncrypted(text)) {
      const plain = await E2EE.decryptText(text);
      displayText = plain !== null ? plain : '[Encrypted]';
    }
    const stored = messageStore.get(id);
    if (stored) { stored.text = displayText; stored.edited = true; stored.editedAt = editedAt; }
    if (!row) return;
    const bubble  = qs('.msg-bubble', row);
    const textEl  = qs('.msg-text', bubble);
    if (textEl) textEl.textContent = displayText;
    if (!qs('.edited-tag', bubble)) {
      const tag = document.createElement('span');
      tag.className = 'edited-tag';
      tag.textContent = '(edited)';
      bubble.appendChild(tag);
    }
  });

  socket.on('message-deleted', ({ id }) => {
    const stored = messageStore.get(id);
    if (stored) stored.deleted = true;
    if (stored && stored.p2p && p2p && p2p.isOffered(stored.fileId)) {      // deleting the card stops sharing the file
      p2p.withdraw(stored.fileId);
      sharedFiles.delete(stored.fileId);
      p2pSendUI.delete(stored.fileId);
    }
    if (activeMenuRow && activeMenuRow.dataset.msgId === id) closeMessageMenu();
    const row = qs(`.msg-row[data-msg-id="${id}"]`);
    if (!row) return;
    const bubble = qs('.msg-bubble', row);
    fillBubble(bubble, { deleted: true, senderId: row.classList.contains('own') ? myId : 'other' });
    const moreWrap = qs('.msg-more-wrap', row);
    if (moreWrap) moreWrap.remove();
  });

  // ---------- Reply / Edit composer context ----------
  function showComposerContext(label, text) {
    $('composerContextLabel').textContent = label;
    $('composerContextText').textContent = text;
    show($('composerContext'));
  }
  function hideComposerContext() { hide($('composerContext')); }

  function startReply(msg) {
    cancelEdit();
    replyContext = {
      id: msg.id,
      senderName: msg.senderId === myId ? 'You' : msg.senderName,
      preview: buildPreviewText(msg),
    };
    showComposerContext(`Replying to ${replyContext.senderName}`, replyContext.preview);
    $('messageInput').focus();
  }
  function cancelReply() { replyContext = null; if (!editingMessageId) hideComposerContext(); }

  function startEdit(msg) {
    cancelReply();
    editingMessageId = msg.id;
    $('messageInput').value = msg.text;
    autoGrow($('messageInput'));
    updateComposerTypingState();
    showComposerContext('Editing message', msg.text);
    $('sendBtn').innerHTML = '<i data-lucide="check" class="ic"></i>';
    $('messageInput').focus();
  }
  function cancelEdit() {
    editingMessageId = null;
    $('sendBtn').innerHTML = '<i data-lucide="send" class="ic"></i>';
    if (!replyContext) hideComposerContext();
    if ($('messageInput').dataset.wasEditing) { resetComposerInput(); delete $('messageInput').dataset.wasEditing; }
  }

  $('composerContextCancel').addEventListener('click', () => {
    if (editingMessageId) { cancelEdit(); resetComposerInput(); }
    else cancelReply();
  });

  // ---------- Textarea auto-grow ----------
  function autoGrow(el) {
    el.style.height = 'auto';
    el.style.height = Math.min(el.scrollHeight, 140) + 'px';
  }
  // Tracks whether there's text in the composer. Desktop layout is
  // unaffected by this; on mobile, CSS uses .is-typing to collapse the
  // emoji/attach/mic buttons and reveal Send, WhatsApp-style.
  function updateComposerTypingState() {
    const typing = $('messageInput').value.trim().length > 0;
    $('messageForm').classList.toggle('is-typing', typing);
    if (typing) collapseAttachGroup();
  }
  $('messageInput').addEventListener('input', () => {
    autoGrow($('messageInput'));
    updateComposerTypingState();
    socket.emit('typing');
  });
  // Enter sends; Shift+Enter inserts a real newline
  $('messageInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      $('messageForm').dispatchEvent(new Event('submit', { cancelable: true }));
    }
  });

  socket.on('typing', ({ name }) => {
    $('typingIndicator').textContent = `${name} is typing…`;
    clearTimeout(typingTimeout);
    typingTimeout = setTimeout(() => { $('typingIndicator').textContent = ''; }, 1800);
  });

  function resetComposerInput() {
    const el = $('messageInput');
    el.value = '';
    el.style.height = 'auto';
    updateComposerTypingState();
  }

  // ---------- Send text / edit submit ----------
  $('messageForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const input = $('messageInput');
    const text = input.value.trim();
    if (!text) return;

    if (editingMessageId) {
      const encText = await E2EE.encryptText(text);
      socket.emit('edit-message', { id: editingMessageId, text: encText });
      cancelEdit();
      resetComposerInput();
      return;
    }

    const encText = await E2EE.encryptText(text);
    const payload = { type: 'text', text: encText, encrypted: E2EE.enabled };
    if (replyContext) {
      const encPreview = await E2EE.encryptText(replyContext.preview);
      payload.replyTo = { ...replyContext, preview: encPreview };
    }
    resetComposerInput();
    cancelReply();

    try {
      if (!isRoomReady) await waitUntilRoomReady();
      await emitAck('chat-message', payload);
    } catch (err) {
      toast(err.message || 'Message failed to send. Please try again.');
      $('messageInput').value = text; // restore so it isn't lost
      autoGrow($('messageInput'));
    }
  });

  // ---------- Emoji picker ----------
  const EMOJIS = ['😀','😂','😍','😎','🥳','😢','😡','👍','🙏','👏','🔥','🎉','❤️','💬','✨','🤔','😴','😱','🙌','👀','💯','🤝','🚀','🌟','😊','😉','🤗','😇','🥲','🤩','😏','🤓','👋','✌️','🤞','💪','🍕','☕','🎮','📷'];
  const emojiPicker = $('emojiPicker');
  EMOJIS.forEach((emo) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.textContent = emo;
    b.addEventListener('click', () => {
      $('messageInput').value += emo;
      autoGrow($('messageInput'));
      $('messageInput').focus();
    });
    emojiPicker.appendChild(b);
  });
  $('emojiBtn').addEventListener('click', () => emojiPicker.classList.toggle('hidden'));

  // ---------- Mobile-only: merged call button ----------
  // On desktop the two call buttons stay exactly as they were. On mobile
  // they're visually merged into one button that opens a small popover;
  // picking an option just clicks the original (hidden) button so all the
  // existing call logic is reused untouched.
  $('callToggleBtn').addEventListener('click', (e) => {
    e.stopPropagation();
    $('callPopover').classList.toggle('open');
  });
  $('popVoiceCall').addEventListener('click', () => {
    $('callPopover').classList.remove('open');
    $('callAudioBtn').click();
  });
  $('popVideoCall').addEventListener('click', () => {
    $('callPopover').classList.remove('open');
    $('callVideoBtn').click();
  });

  // ---------- Mobile-only: merged attach button (slides file/folder up) ----------
  $('attachToggleBtn').addEventListener('click', (e) => {
    e.stopPropagation();
    qs('.attach-group').classList.toggle('expanded');
  });
  function collapseAttachGroup() { qs('.attach-group').classList.remove('expanded'); }

  document.addEventListener('click', (e) => {
    if (!e.target.closest('.call-btn-group')) $('callPopover').classList.remove('open');
    if (!e.target.closest('.attach-group')) collapseAttachGroup();
  });

  $('fileBtn').addEventListener('click', () => { $('fileInput').click(); collapseAttachGroup(); });
  $('folderBtn').addEventListener('click', () => { $('folderInput').click(); collapseAttachGroup(); });

  // ---------- File / folder sending (chunked upload with real progress) ----------
  $('fileInput').addEventListener('change', (e) => {
    queueFiles(Array.from(e.target.files));
    e.target.value = '';
  });
  $('folderInput').addEventListener('change', (e) => {
    const files = Array.from(e.target.files);
    e.target.value = '';
    if (!files.length) { toast('No files found, or folder upload is not supported on this device.'); return; }
    zipAndQueueFolder(files);
  });

  let uploadQueue = [];
  let isProcessingQueue = false;

  function queueFiles(files) {
    if (!files.length) return;
    uploadQueue.push(...files);
    processQueue();
  }

  async function processQueue() {
    if (isProcessingQueue) return;
    isProcessingQueue = true;
    while (uploadQueue.length) {
      const file = uploadQueue.shift();
      // eslint-disable-next-line no-await-in-loop
      await sendFileWithPreview(file).catch((err) => {
        if (err.name !== 'AbortError') toast(err.message || 'Upload failed.');
      });
    }
    isProcessingQueue = false;
  }

  // Folders are zipped client-side and sent as one .zip
  // ── Folder upload: fflate streaming zip → unlimited size ─────────────────
  // Reads each file in small chunks via ReadableStream and pipes the zip
  // output straight to the server as it is produced. Only one chunk is
  // ever in memory at a time, so folder size is bounded only by disk
  // space on both ends — not browser RAM.
  async function zipAndQueueFolder(files) {
    if (fileMode === 'p2p') {
      try { await shareFolder(files); } catch (err) { toast(err.message || 'Could not share the folder.'); }
      return;
    }
    const folderName = (files[0].webkitRelativePath || files[0].name).split('/')[0] || 'folder';
    const totalInputBytes = files.reduce((s, f) => s + f.size, 0);

    if (typeof fflate === 'undefined') {
      toast('Streaming zip library not loaded. Please check your internet connection.');
      return;
    }

    if (files.length > 500) {
      toast(`Streaming ${files.length.toLocaleString()} files (${formatBytes(totalInputBytes)}) — this may take a while.`, 4000);
    }

    const tempId      = genTempId();
    const uploadId     = genTempId();
    const encFileName  = await E2EE.encryptText(`${folderName}.zip`);
    const replyToSend  = replyContext;
    cancelReply();
    const encReplyTo = replyToSend ? {
      ...replyToSend, preview: await E2EE.encryptText(replyToSend.preview),
    } : null;

    renderZippingBubble(tempId, folderName, files.length);

    let uploader = null;     // direct-to-bucket uploader, when the server offers one

    try {
      if (!isRoomReady) { updateUploadProgress(tempId, 0, 'Reconnecting…'); await waitUntilRoomReady(); }
      if (cancelledUploads.has(tempId)) { cancelledUploads.delete(tempId); removeUploadingBubble(tempId); return; }

      const startAck = await emitAck('file-upload-start', {
        uploadId, fileName: encFileName, fileType: 'application/zip',
        fileSize: 0, totalChunks: -1, streaming: true, tempId,
        replyTo: encReplyTo, encrypted: E2EE.enabled, fileEncrypted: E2EE.enabled, direct: canDirectUpload,
      });
      if (startAck.maxBytes && totalInputBytes > startAck.maxBytes) {
        throw new Error(`This folder is too large (max ${formatBytes(startAck.maxBytes)}).`);
      }
      const direct = startAck.mode === 'r2';
      if (direct) {
        uploader = makeDirectUploader({
          uploadId, startAck, encrypt: E2EE.enabled, onBytes: () => {},
          isCancelled: () => cancelledUploads.has(tempId),
        });
        directUploaders.set(tempId, uploader);
      }

      const { Zip, ZipDeflate } = fflate;
      let chunkIndex   = 0;
      let bytesZipped  = 0;
      let pending      = [];      // small fflate-produced pieces awaiting batching
      let pendingBytes = 0;
      let zipError     = null;
      const SEND_BATCH_SIZE = 1 * 1024 * 1024;  // 1 MB per batch (was 256KB)
      const SEND_BATCH_MAX  = 2 * 1024 * 1024;  // a batch is never sent bigger than this (see flush)
      const MAX_INFLIGHT    = 5;                 // up to 5 batches uploading at once (helps on slow/high-latency tunnels)

      // Simple concurrency limiter so several batches can be in flight at
      // once (pipelined) instead of waiting for each ack before starting
      // the next — this is what actually uses the available bandwidth.
      // The SERVER reorders chunks by index before writing, so it's safe
      // for batches to arrive out of order.
      let inFlight = 0;
      let waiters  = [];
      function acquireSlot() {
        if (inFlight < MAX_INFLIGHT) { inFlight++; return Promise.resolve(); }
        return new Promise((resolve) => waiters.push(resolve));
      }
      function releaseSlot() {
        inFlight--;
        if (waiters.length) { inFlight++; waiters.shift()(); }
      }
      const inflightSends = [];

      const zip = new Zip((err, data) => {
        if (err) { zipError = err; return; }
        pending.push(data.slice());
        pendingBytes += data.length;
      });

      // Combine buffered pieces into a batch and dispatch it without
      // blocking the zip/read loop — up to MAX_INFLIGHT batches travel
      // concurrently, which is what gives the real speed boost.
      async function flush(force = false) {
        if (direct) {
          // hand every buffered zip piece to the direct uploader (it cuts fixed-size parts itself)
          while (pending.length) {
            if (cancelledUploads.has(tempId)) return;
            const piece = pending.shift();
            pendingBytes -= piece.length;
            await uploader.push(piece);
          }
          return;
        }
        while (pending.length && (force || pendingBytes >= SEND_BATCH_SIZE)) {
          if (cancelledUploads.has(tempId)) return;
          const merged = new Uint8Array(pendingBytes);
          let offset = 0;
          for (const piece of pending) { merged.set(piece, offset); offset += piece.length; }
          pending = [];
          pendingBytes = 0;
          // A browser may hand us one huge read chunk (even a whole file). Cut the batch into pieces
          // the server accepts; each piece is its own self-delimiting encrypted frame (the format
          // decryptFramedStream reads) with its own index.
          for (let off = 0; off < merged.length; off += SEND_BATCH_MAX) {
            const piece   = merged.length <= SEND_BATCH_MAX ? merged : merged.slice(off, off + SEND_BATCH_MAX);
            const idx     = chunkIndex++;
            const payload = await E2EE.encryptFramedChunk(piece.buffer);

            await acquireSlot();
            const sendPromise = emitAck('file-upload-chunk', { uploadId, index: idx, data: payload })
              .catch((err) => { zipError = zipError || err; })
              .finally(releaseSlot);
            inflightSends.push(sendPromise);
          }
        }
      }

      async function flushAndWaitAll() {
        await flush(true);
        if (direct) { await uploader.finish(); return; }
        await Promise.all(inflightSends);
      }

      for (let fi = 0; fi < files.length; fi++) {
        if (cancelledUploads.has(tempId) || zipError) break;
        const file = files[fi];
        const entry = new ZipDeflate(file.webkitRelativePath || file.name, { level: 0 });
        zip.add(entry);

        if (file.stream) {
          const reader = file.stream().getReader();
          while (true) {
            const { done, value } = await reader.read();
            if (done) { entry.push(new Uint8Array(0), true); await flush(); break; }
            entry.push(value, false);
            bytesZipped += value.length;
            await flush();   // only actually sends once buffer is full
          }
        } else {
          const buf = await file.arrayBuffer();
          entry.push(new Uint8Array(buf), true);
          bytesZipped += file.size;
          await flush();
        }
        if (zipError) throw zipError;

        const pct = totalInputBytes > 0 ? Math.round(bytesZipped / totalInputBytes * 100) : 0;
        updateUploadProgress(tempId, pct,
          `Zipping & uploading… ${pct}%  (${(fi+1).toLocaleString()} / ${files.length.toLocaleString()} files)`);
      }

      if (cancelledUploads.has(tempId)) {
        cancelledUploads.delete(tempId);
        if (uploader) uploader.abort();
        directUploaders.delete(tempId);
        socket.emit('file-upload-cancel', { uploadId });
        removeUploadingBubble(tempId);
        toast('Upload cancelled.', 2000);
        return;
      }

      zip.end();
      await flushAndWaitAll();   // force-send remaining bytes and wait for all in-flight sends
      if (zipError) throw zipError;

      updateUploadProgress(tempId, 100, 'Finalizing…');
      await emitAck('file-upload-end', { uploadId });
      directUploaders.delete(tempId);
      // Bubble is finalized when 'chat-message' arrives from the server
    } catch (err) {
      if (uploader) uploader.abort();
      directUploaders.delete(tempId);
      cancelledUploads.delete(tempId);
      removeUploadingBubble(tempId);
      socket.emit('file-upload-cancel', { uploadId });
      toast(err.message || 'Folder upload failed. Please try again.');
    }
  }


  function renderZippingBubble(tempId, folderName, fileCount) {
    const row = document.createElement('div');
    row.className = 'msg-row own uploading actions-visible';
    row.dataset.tempid = tempId;
    const bubble = document.createElement('div');
    bubble.className = 'msg-bubble uploading-bubble';
    bubble.innerHTML = `
      <div class="msg-file">
        <span class="file-icon"><i data-lucide="archive" class="ic"></i></span>
        <div style="flex:1;min-width:0;">
          <div>${escapeHtml(folderName)}.zip</div>
          <div class="file-size">${fileCount} file${fileCount>1?'s':''}</div>
          <div class="upload-progress-track inline"><div class="upload-progress-fill" data-bar></div></div>
          <div class="upload-status inline" data-pct>Zipping… 0%</div>
        </div>
      </div>`;
    row.appendChild(bubble);
    $('messages').appendChild(row);
    scrollMessages();
  }

  // emitAck — only used for text and audio now; files go via HTTP
  function emitAck(event, payload) {
    return new Promise((resolve, reject) => {
      socket.emit(event, payload, (res) => {
        if (res && res.ok) resolve(res);
        else reject(new Error((res && res.message) || 'Send failed. Please try again.'));
      });
    });
  }

  // ---------- Direct-to-bucket uploads (Cloudflare R2 / S3) ----------
  // When the server has a bucket configured it answers 'file-upload-start' with mode:'r2'. The bytes
  // then go browser -> bucket in fixed-size parts via presigned URLs (see direct-upload.js); the chat
  // server (and Render's small disk / bandwidth quota) never touches them. Encryption is unchanged:
  // every 1 MiB frame is encrypted exactly as before, so decryptFramedStream() reads these files too.
  const DIRECT_READ_BYTES = 4 * 1024 * 1024;
  const directUploaders   = new Map();   // tempId -> uploader, so the ✕ button can stop in-flight parts at once
  const canDirectUpload   = typeof DirectUpload !== 'undefined';

  // XHR (not fetch) because only XHR reports upload progress
  function xhrPut(url, blob, onProgress, setAbort) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      setAbort(() => xhr.abort());
      xhr.open('PUT', url);
      xhr.upload.onprogress = (e) => { if (e.lengthComputable) onProgress(e.loaded); };
      xhr.onload  = () => (xhr.status >= 200 && xhr.status < 300)
        ? resolve()
        : reject(new Error(`File storage refused the upload (HTTP ${xhr.status}). If this keeps happening, check the bucket's CORS settings.`));
      xhr.onerror = () => reject(new Error('Network error while uploading. Check your connection (and the bucket CORS settings).'));
      xhr.onabort = () => { const e = new Error('Upload cancelled.'); e.name = 'AbortError'; reject(e); };
      xhr.send(blob);
    });
  }

  function makeDirectUploader({ uploadId, startAck, encrypt, onBytes, isCancelled }) {
    return DirectUpload.create({
      frameBytes:    startAck.frameBytes,
      framesPerPart: startAck.framesPerPart,
      encryptFrame:  (buf) => (encrypt ? E2EE.encryptFramedChunk(buf) : Promise.resolve(buf)),
      getPartUrl:    async (n) => (await emitAck('file-upload-part-url', { uploadId, partNumber: n })).url,
      putPart:       xhrPut,
      onBytes, isCancelled,
    });
  }

  async function convertHeicIfNeeded(file, tempId) {
    if (!isHeicType(file.type, file.name)) return file;
    if (typeof heic2any === 'undefined') return file;
    renderConvertingBubble(tempId, file.name);
    try {
      const result = await heic2any({ blob:file, toType:'image/jpeg', quality:0.85 });
      const blob = Array.isArray(result) ? result[0] : result;
      return new File([blob], file.name.replace(/\.(heic|heif)$/i, '.jpg'), { type:'image/jpeg' });
    } catch { return file; }
    finally { removeUploadingBubble(tempId); }
  }

  function renderConvertingBubble(tempId, fileName) {
    const row = document.createElement('div');
    row.className = 'msg-row own uploading actions-visible';
    row.dataset.tempid = tempId;
    const bubble = document.createElement('div');
    bubble.className = 'msg-bubble uploading-bubble';
    bubble.innerHTML = `
      <div class="msg-file">
        <span class="file-icon"><i data-lucide="image" class="ic"></i></span>
        <div style="flex:1;min-width:0;">
          <div>${escapeHtml(fileName)}</div>
          <div class="file-size">Converting photo for preview…</div>
        </div>
      </div>`;
    row.appendChild(bubble);
    $('messages').appendChild(row);
    scrollMessages();
  }

  // cancelledUploads: tempId -> true (checked after every chunk)
  const cancelledUploads = new Set();

  async function sendFileWithPreview(rawFile) {
    const prepId = genTempId();
    const file   = await convertHeicIfNeeded(rawFile, prepId);
    if (fileMode === 'p2p') { await shareFile(file); return; }     // device to device: nothing is uploaded

    const tempId     = genTempId();
    const isImage    = isImageType(file.type, file.name);
    const isVideo    = isVideoType(file.type, file.name);
    const previewUrl = (isImage||isVideo) ? URL.createObjectURL(file) : null;
    const replyToSend = replyContext;
    cancelReply();

    renderUploadingBubble({
      tempId, fileName:file.name, fileType:file.type,
      fileSizeLabel:formatBytes(file.size), previewUrl, isImage, isVideo,
    });

    const uploadId    = genTempId();

    // ── E2EE: encrypt metadata; file content is encrypted per-chunk below ──
    // (no more reading the whole file into memory and encrypting it in one
    // blocking pass — that's what made large images/videos feel frozen)
    const fileEncrypted = E2EE.enabled;
    const encFileName   = await E2EE.encryptText(file.name);
    let encReplyTo       = replyToSend;
    if (replyToSend) {
      const encPreview = await E2EE.encryptText(replyToSend.preview);
      encReplyTo = { ...replyToSend, preview: encPreview };
    }
    // ──────────────────────────────────────────────────────

    const totalChunks = Math.max(1, Math.ceil(file.size / CHUNK_SIZE));

    function bail() {
      cancelledUploads.delete(tempId);
      socket.emit('file-upload-cancel', { uploadId });
    }

    try {
      if (!isRoomReady) {
        updateUploadProgress(tempId, 0, 'Reconnecting…');
        await waitUntilRoomReady();
      }
      if (cancelledUploads.has(tempId)) { bail(); return; }

      const startAck = await emitAck('file-upload-start', {
        uploadId, fileName:encFileName, fileType:file.type,
        fileSize:file.size, totalChunks, tempId,
        replyTo:encReplyTo, encrypted:E2EE.enabled, fileEncrypted, direct:canDirectUpload,
      });
      if (cancelledUploads.has(tempId)) { bail(); return; }

      if (startAck.mode === 'r2') {
        // ── Direct path: the bytes go browser -> bucket and never touch this server ──
        let sent = 0, lastUpdate = 0;
        const label = fileEncrypted ? 'Encrypting & uploading' : 'Uploading';
        const uploader = makeDirectUploader({
          uploadId, startAck, encrypt: fileEncrypted,
          isCancelled: () => cancelledUploads.has(tempId),
          onBytes: (d) => {
            sent += d;
            const now = Date.now();
            if (now - lastUpdate < 150) return;
            lastUpdate = now;
            const shown = Math.max(0, Math.min(sent, file.size));
            const pct   = Math.min(99, Math.round(shown / file.size * 100));
            updateUploadProgress(tempId, pct, `${label}… ${pct}%  (${formatBytes(shown)} / ${formatBytes(file.size)})`);
          },
        });
        directUploaders.set(tempId, uploader);
        try {
          for (let off = 0; off < file.size; off += DIRECT_READ_BYTES) {
            const buf = await file.slice(off, Math.min(off + DIRECT_READ_BYTES, file.size)).arrayBuffer();
            await uploader.push(new Uint8Array(buf));
          }
          await uploader.finish();
        } finally {
          directUploaders.delete(tempId);
        }
        if (cancelledUploads.has(tempId)) { bail(); return; }
        updateUploadProgress(tempId, 100, 'Finishing…');
        await emitAck('file-upload-end', { uploadId });
        return;   // bubble is finalised when 'chat-message' arrives from the server
      }

      // Upload chunks with a sliding window of concurrent sends — each chunk
      // is read, optionally encrypted, and sent independently. Encryption
      // now happens DURING upload (one small chunk at a time) instead of
      // as a separate full-file pass beforehand, so there's no upfront
      // freeze and progress reflects real combined work.
      const PARALLEL_CHUNKS = 6;   // more in-flight chunks helps on high-latency tunnels (zrok/ngrok)
      let sentBytes = 0, lastUpdate = 0, nextIndex = 0, completed = 0;
      let uploadError = null;
      const label = fileEncrypted ? 'Encrypting & uploading' : 'Uploading';

      async function sendOneChunk(i) {
        const start = i * CHUNK_SIZE;
        const end   = Math.min(start + CHUNK_SIZE, file.size);
        let buf     = await file.slice(start, end).arrayBuffer();
        if (fileEncrypted) buf = await E2EE.encryptFramedChunk(buf);
        await emitAck('file-upload-chunk', { uploadId, index:i, data:buf });
        sentBytes += (end - start);   // track plaintext bytes for accurate %
        completed++;
        const pct = Math.round((sentBytes / file.size) * 100);
        const now = Date.now();
        if (now - lastUpdate > 100 || completed === totalChunks) {
          updateUploadProgress(tempId, pct,
            `${label}… ${pct}%  (${formatBytes(sentBytes)} / ${formatBytes(file.size)})`);
          lastUpdate = now;
        }
      }

      async function worker() {
        while (nextIndex < totalChunks && !uploadError && !cancelledUploads.has(tempId)) {
          const i = nextIndex++;
          try { await sendOneChunk(i); } catch (err) { uploadError = err; }
        }
      }

      await Promise.all(
        Array.from({ length: Math.min(PARALLEL_CHUNKS, totalChunks) }, () => worker())
      );

      if (uploadError) throw uploadError;
      if (cancelledUploads.has(tempId)) { bail(); return; }
      updateUploadProgress(tempId, 100, 'Finishing…');
      await emitAck('file-upload-end', { uploadId });
      // bubble is finalised when 'chat-message' arrives from the server
    } catch (err) {
      cancelledUploads.delete(tempId);
      removeUploadingBubble(tempId, previewUrl);
      if (previewUrl) URL.revokeObjectURL(previewUrl);
      socket.emit('file-upload-cancel', { uploadId });
      throw err;
    }
  }

  function buildOverlay() {
    const overlay = document.createElement('div');
    overlay.className = 'upload-overlay';
    overlay.innerHTML = `
      <div class="upload-spinner"></div>
      <div class="upload-progress-track"><div class="upload-progress-fill" data-bar></div></div>
      <div class="upload-status" data-pct>Preparing…</div>`;
    return overlay;
  }

  function renderUploadingBubble({ tempId, fileName, fileType, fileSizeLabel, previewUrl, isImage, isVideo }) {
    const row = document.createElement('div');
    row.className = 'msg-row own uploading actions-visible';
    row.dataset.tempid = tempId;
    if (previewUrl) row.dataset.objurl = previewUrl;
    const bubble = document.createElement('div');
    bubble.className = 'msg-bubble uploading-bubble';

    if (isImage && previewUrl) {
      bubble.classList.add('media-bubble');
      const img = document.createElement('img');
      img.src = previewUrl; img.className = 'chat-image upload-preview';
      bubble.appendChild(img);
      bubble.appendChild(buildOverlay());
    } else if (isVideo && previewUrl) {
      bubble.classList.add('media-bubble');
      const vid = document.createElement('video');
      vid.src = previewUrl; vid.muted = true; vid.className = 'chat-video upload-preview';
      bubble.appendChild(vid);
      bubble.appendChild(buildOverlay());
    } else {
      bubble.innerHTML = `
        <div class="msg-file">
          <span class="file-icon"><i data-lucide="file" class="ic"></i></span>
          <div style="flex:1;min-width:0;">
            <div>${escapeHtml(fileName)}</div>
            <div class="file-size">${fileSizeLabel||''}</div>
            <div class="upload-progress-track inline"><div class="upload-progress-fill" data-bar></div></div>
            <div class="upload-status inline" data-pct>Preparing…</div>
          </div>
        </div>`;
    }

    const cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.className = 'upload-cancel-btn';
    cancelBtn.title = 'Cancel upload';
    cancelBtn.innerHTML = '<i data-lucide="x" class="ic"></i>';
    cancelBtn.addEventListener('click', () => {
      cancelledUploads.add(tempId);
      const running = directUploaders.get(tempId);
      if (running) running.abort();
      removeUploadingBubble(tempId, previewUrl, true);
    });
    bubble.appendChild(cancelBtn);

    row.appendChild(bubble);
    $('messages').appendChild(row);
    scrollMessages();
  }

  function updateUploadProgress(tempId, pct, label) {
    const row = qs(`.msg-row[data-tempid="${tempId}"]`);
    if (!row) return;
    const bar   = qs('[data-bar]',  row);
    const pctEl = qs('[data-pct]',  row);
    if (bar)   bar.style.width   = pct + '%';
    if (pctEl) pctEl.textContent = label;
  }

  function removeUploadingBubble(tempId, previewUrl, userCancelled) {
    const row = qs(`.msg-row[data-tempid="${tempId}"]`);
    if (row) row.remove();
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    if (userCancelled) toast('Upload cancelled.', 2000);
  }

  function finalizeUploadBubble(tempId, msg) {
    const row = qs(`.msg-row[data-tempid="${tempId}"]`);
    if (!row) { appendChatMessage(msg); return; }
    if (row.dataset.objurl) URL.revokeObjectURL(row.dataset.objurl);
    row.classList.remove('uploading', 'actions-visible');
    row.removeAttribute('data-tempid');
    row.removeAttribute('data-objurl');
    row.dataset.msgId   = msg.id;
    row.dataset.msgTime = msg.time;
    messageStore.set(msg.id, msg);   // for the long-press/right-click context menu
    const bubble = qs('.msg-bubble', row);
    bubble.classList.remove('uploading-bubble');
    const cancelBtn = qs('.upload-cancel-btn', bubble);
    if (cancelBtn) cancelBtn.remove();
    fillBubble(bubble, msg);

    // Replace old time element with simple time-row (no tick — avatars handle seen)
    const oldTime = qs('.msg-time, .msg-time-row', row);
    if (oldTime) oldTime.remove();
    const timeRow = document.createElement('div');
    timeRow.className = 'msg-time-row';
    const timeEl = document.createElement('span');
    timeEl.className = 'msg-time';
    timeEl.textContent = formatTime(msg.time);
    timeRow.appendChild(timeEl);
    row.appendChild(timeRow);

    if (!qs('.msg-more-wrap', row)) attachMoreButton(msg, row);
    updateSeenAvatars();
    scrollMessages();
  }

  // ---------- Voice notes ----------
  $('micBtn').addEventListener('click', async () => {
    if (mediaRecorder && mediaRecorder.state === 'recording') return;
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      recordedChunks = [];
      mediaRecorder = new MediaRecorder(stream);
      mediaRecorder.ondataavailable = (e) => { if (e.data.size > 0) recordedChunks.push(e.data); };
      mediaRecorder.onstop = () => { stream.getTracks().forEach((t) => t.stop()); };
      mediaRecorder.start();
      recordSeconds = 0;
      $('recordTime').textContent = '0:00';
      show($('recordingBar'));
      recordTimer = setInterval(() => {
        recordSeconds++;
        const m = Math.floor(recordSeconds / 60);
        const s = (recordSeconds % 60).toString().padStart(2, '0');
        $('recordTime').textContent = `${m}:${s}`;
      }, 1000);
    } catch (err) {
      toast('Microphone access denied or unavailable.');
    }
  });

  function finishRecording(send) {
    if (!mediaRecorder) return;
    clearInterval(recordTimer);
    hide($('recordingBar'));
    const recorder = mediaRecorder;
    mediaRecorder = null;
    if (recorder.state !== 'inactive') {
      recorder.addEventListener('stop', async () => {
        if (send && recordedChunks.length) {
          const blob = new Blob(recordedChunks, { type: 'audio/webm' });
          const reader = new FileReader();
          reader.onload = async () => {
            const encData = await E2EE.encryptText(reader.result);
            const payload = { type:'audio', fileData:encData, fileType:'audio/webm', encrypted:E2EE.enabled };
            if (replyContext) {
              const encPreview = await E2EE.encryptText(replyContext.preview);
              payload.replyTo = { ...replyContext, preview: encPreview };
            }
            cancelReply();
            try {
              if (!isRoomReady) await waitUntilRoomReady();
              await emitAck('chat-message', payload);
            } catch (err) {
              toast((err && err.message) || 'Voice note failed to send. Please try again.');
            }
          };
          reader.readAsDataURL(blob);
        }
      }, { once: true });
      recorder.stop();
    }
  }
  $('stopRecordBtn').addEventListener('click', () => finishRecording(true));
  $('cancelRecordBtn').addEventListener('click', () => finishRecording(false));

  // ---------- Calling (peer-to-peer WebRTC, mesh) ----------
  // This server only relays the signaling handshake — audio/video connects
  // directly between browsers once negotiated, so it works fine through a
  // plain tunnel (ngrok, etc.) with no extra setup.
  const DEFAULT_ICE_SERVERS = [
    { urls: 'stun:stun.l.google.com:19302' },
    { urls: 'stun:stun1.l.google.com:19302' },
  ];
  let iceServers = DEFAULT_ICE_SERVERS;
  let fileMode   = 'server';          // the server decides: 'p2p' = files travel device to device

  // ---------- Device-to-device files ----------
  // In "p2p" mode a file is never uploaded anywhere: the chat shows a small card, and the bytes travel
  // browser -> browser over a WebRTC data channel when someone taps Download. The chat server only relays
  // a few KB of connection set-up (see p2p-files.js). The sender's tab has to stay open meanwhile.
  const sharedFiles      = new Map();          // fileId -> what THIS device is sharing { file } | { files, folderName }
  const p2pSendUI        = new Map();          // fileId -> function(activeCount): updates the sender's own card
  const MEDIA_INLINE_MAX = 25 * 1024 * 1024;   // photos / videos up to this size load straight into the chat
  const DISK_STREAM_MIN  = 64 * 1024 * 1024;   // bigger files are written straight to disk when the browser can
  const MEMORY_CAP       = 300 * 1024 * 1024;  // biggest file a browser without disk streaming will accept

  const canP2P = typeof P2PFiles !== 'undefined' && typeof window.RTCPeerConnection === 'function';
  const p2p = canP2P ? P2PFiles.create({
    RTC: window.RTCPeerConnection,
    iceServers: () => iceServers,
    send: (to, data) => socket.emit('p2p-signal', { to, data }),
    crypto: {
      enabled: () => E2EE.enabled,
      encrypt: (buf) => E2EE.encryptBuffer(buf),
      decrypt: (buf) => E2EE.decryptBuffer(buf),
    },
    onSends: (fileId, n) => { const fn = p2pSendUI.get(fileId); if (fn) fn(n); },
  }) : null;
  socket.on('p2p-signal', ({ from, data }) => { if (p2p) p2p.handleSignal(from, data); });

  // Ask the server once for STUN (+ TURN, if it's configured) and how files are shared — cheap and
  // harmless to call up front; falls back to the STUN-only default above if it doesn't answer in time.
  socket.emit('get-ice-servers', {}, (res) => {
    if (res && res.ok && Array.isArray(res.iceServers) && res.iceServers.length) {
      iceServers = res.iceServers;
    }
    if (res && res.fileMode) fileMode = res.fileMode;
  });

  async function shareFile(file) {
    if (!p2p) throw new Error("This browser can't share files device to device.");
    const replyToSend = replyContext;
    cancelReply();
    const fileId = genTempId() + genTempId();
    p2p.offer(fileId, { source: P2PFiles.fileSource(file) });
    sharedFiles.set(fileId, { file });
    try {
      await emitAck('file-offer', {
        fileId, fileName: await E2EE.encryptText(file.name), fileType: file.type, fileSize: file.size, folder: false,
        replyTo: replyToSend ? { ...replyToSend, preview: await E2EE.encryptText(replyToSend.preview) } : null,
        encrypted: E2EE.enabled, fileEncrypted: E2EE.enabled,
      });
    } catch (err) {
      p2p.withdraw(fileId);
      sharedFiles.delete(fileId);
      throw err;
    }
  }

  async function shareFolder(files) {
    if (!p2p) throw new Error("This browser can't share files device to device.");
    if (typeof fflate === 'undefined') throw new Error('Zip library not loaded. Please check your internet connection.');
    const folderName = (files[0].webkitRelativePath || files[0].name).split('/')[0] || 'folder';
    const total = files.reduce((n, f) => n + f.size, 0);
    const replyToSend = replyContext;
    cancelReply();
    const fileId = genTempId() + genTempId();
    p2p.offer(fileId, { source: P2PFiles.folderSource(files, fflate) });     // zipped on the fly for each downloader
    sharedFiles.set(fileId, { files, folderName });
    try {
      await emitAck('file-offer', {
        fileId, fileName: await E2EE.encryptText(`${folderName}.zip`), fileType: 'application/zip', fileSize: total, folder: true,
        replyTo: replyToSend ? { ...replyToSend, preview: await E2EE.encryptText(replyToSend.preview) } : null,
        encrypted: E2EE.enabled, fileEncrypted: E2EE.enabled,
      });
    } catch (err) {
      p2p.withdraw(fileId);
      sharedFiles.delete(fileId);
      throw err;
    }
  }

  // The card shown in the chat for a device-to-device file. Nothing is downloaded until someone taps the button.
  function fillP2PCard(bubble, msg) {
    const mine    = !!(p2p && p2p.isOffered(msg.fileId));
    const isHeic  = isHeicType(msg.fileType, msg.fileName);
    const isImage = isImageType(msg.fileType, msg.fileName) && !isHeic;
    const isVideo = isVideoType(msg.fileType, msg.fileName);
    const inline  = (isImage || isVideo) && !msg.folder && msg.fileSize <= MEDIA_INLINE_MAX;

    const wrap = document.createElement('div');
    wrap.className = 'msg-file p2p-card';
    const icon = document.createElement('span');
    icon.className = 'file-icon';
    icon.innerHTML = `<i data-lucide="${msg.folder ? 'archive' : isImage ? 'image' : isVideo ? 'video' : 'file'}" class="ic"></i>`;
    const body = document.createElement('div');
    body.style.flex = '1';
    body.style.minWidth = '0';
    const nameEl = document.createElement('div');
    nameEl.className = 'p2p-name';
    nameEl.textContent = msg.fileName || 'File';
    const sizeEl = document.createElement('div');
    sizeEl.className = 'file-size';
    sizeEl.textContent = (msg.folder ? '≈ ' : '') + formatBytes(msg.fileSize);
    const track = document.createElement('div');
    track.className = 'upload-progress-track inline hidden';
    const fill = document.createElement('div');
    fill.className = 'upload-progress-fill';
    track.appendChild(fill);
    const statusEl = document.createElement('div');
    statusEl.className = 'file-size p2p-status';
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'p2p-btn';
    body.appendChild(nameEl); body.appendChild(sizeEl); body.appendChild(track); body.appendChild(statusEl); body.appendChild(btn);
    wrap.appendChild(icon); wrap.appendChild(body);
    bubble.appendChild(wrap);

    const ui = { body, btn, statusEl, track, fill, inline, isImage, busy: false, active: null };

    if (mine) {
      // the sender's own card: no download button, just a reminder and how many people are receiving
      btn.classList.add('hidden');
      const idle = 'Shared from this device — keep this tab open until everyone has it.';
      statusEl.textContent = idle;
      p2pSendUI.set(msg.fileId, (n) => { statusEl.textContent = n ? `Sending to ${n} ${n === 1 ? 'person' : 'people'}…` : idle; });
      const local = sharedFiles.get(msg.fileId);
      if (local && local.file && (isImage || isVideo)) {
        const el = document.createElement(isImage ? 'img' : 'video');
        el.className = isImage ? 'chat-image' : 'chat-video';
        el.src = URL.createObjectURL(local.file);
        if (!isImage) { el.controls = true; el.preload = 'metadata'; }
        body.appendChild(el);
      }
      return;
    }

    btn.textContent = inline ? 'Load' : 'Download';
    statusEl.textContent = 'Stored on the sender’s device — it goes straight from them to you.';
    btn.addEventListener('click', () => {
      if (ui.active) { ui.active.cancel(); return; }
      if (!ui.busy) startP2PDownload(msg, ui);
    });
  }

  async function startP2PDownload(msg, ui) {
    ui.busy = true;
    const resetButton = (label) => { ui.btn.textContent = label; ui.btn.disabled = false; ui.active = null; ui.busy = false; hide(ui.track); };
    try {
      if (!p2p) throw new Error("This browser can't receive files device to device.");
      const sender = currentParticipants.find((p) => p.pid && p.pid === msg.senderPid);
      if (!sender) throw new Error('The sender is not in the room right now. Try again when they are back.');

      // Where do the bytes go? Big files are written straight to disk (Chrome / Edge — asked right here,
      // inside the tap); everything else is collected in memory and then saved or shown in the chat.
      let sink, toDisk = false;
      const wantsDisk = !ui.inline && msg.fileSize > DISK_STREAM_MIN && typeof window.showSaveFilePicker === 'function';
      if (wantsDisk) {
        try {
          const handle = await window.showSaveFilePicker({ suggestedName: msg.fileName || 'file' });
          sink = P2PFiles.writableSink(await handle.createWritable());
          toDisk = true;
        } catch (err) {
          if (err && err.name === 'AbortError') { resetButton(ui.inline ? 'Load' : 'Download'); return; }   // closed the dialog
          throw err;
        }
      } else {
        if (!ui.inline && msg.fileSize > MEMORY_CAP) {
          throw new Error(`This browser can only receive files up to ${formatBytes(MEMORY_CAP)}. Open the room in Chrome or Edge on a computer for bigger files.`);
        }
        sink = P2PFiles.memorySink({ cap: ui.inline ? MEDIA_INLINE_MAX + 5 * 1024 * 1024 : MEMORY_CAP, type: msg.fileType });
      }

      show(ui.track);
      ui.fill.style.width = '0%';
      ui.statusEl.textContent = 'Connecting to the sender…';
      ui.btn.textContent = 'Cancel';
      const dl = p2p.download({
        fileId: msg.fileId, from: sender.id, expectedSize: msg.folder ? null : msg.fileSize, sink,
        onProgress: (n) => {
          const pct = msg.fileSize ? Math.min(99, Math.round(n / msg.fileSize * 100)) : 0;
          ui.fill.style.width = pct + '%';
          ui.statusEl.textContent = `Receiving… ${pct}%  (${formatBytes(n)} / ${formatBytes(msg.fileSize)})`;
        },
      });
      ui.active = dl;
      const { result } = await dl.promise;

      if (toDisk) {
        ui.statusEl.textContent = 'Saved to your device ✓';
      } else {
        const url = URL.createObjectURL(result);
        const link = document.createElement('a');
        link.className = 'p2p-save';
        link.href = url;
        link.download = msg.fileName || 'file';
        link.textContent = 'Save';
        if (ui.inline) {
          const el = document.createElement(ui.isImage ? 'img' : 'video');
          el.className = ui.isImage ? 'chat-image' : 'chat-video';
          el.src = url;
          if (ui.isImage) { el.alt = msg.fileName || 'Image'; el.addEventListener('click', () => window.open(url, '_blank')); }
          else { el.controls = true; el.preload = 'metadata'; }
          ui.body.appendChild(el);
          ui.statusEl.textContent = 'Received ✓';
        } else {
          link.click();                                   // hand the finished file to the browser's downloads
          link.textContent = 'Save again';
          ui.statusEl.textContent = 'Received ✓';
        }
        ui.body.appendChild(link);
      }
      ui.btn.classList.add('hidden');
      ui.active = null;
      ui.busy = false;
      hide(ui.track);
    } catch (err) {
      ui.statusEl.textContent = err && err.name === 'AbortError' ? 'Cancelled.' : ((err && err.message) || 'The transfer failed. Please try again.');
      resetButton('Try again');
    }
  }

  let localStream    = null;
  let callType        = null;     // 'audio' | 'video'
  let inCall          = false;
  let callConnected   = false;    // true once a real peer has joined (vs. still ringing/dialing)
  let callTimerIv     = null;
  let callStartedAt   = null;
  let noAnswerTimer   = null;
  let micOn           = true;
  let camOn           = true;
  const peerConns      = new Map();   // peerId -> RTCPeerConnection
  const peerNames      = new Map();   // peerId -> name
  let pendingIncoming  = null;        // { type, fromId, fromName }

  const NO_ANSWER_TIMEOUT_MS = 45000;

  // Synthesized ringtone (for the person being called) and ringback tone
  // (for the person waiting on the line) — no audio files to ship, just
  // gentle oscillator tones via the Web Audio API.
  const Ringer = (() => {
    let ctx = null;
    let timer = null;
    function getCtx() {
      if (!ctx) ctx = new (window.AudioContext || window.webkitAudioContext)();
      return ctx;
    }
    function tone(freqs, duration) {
      try {
        const c = getCtx();
        if (c.state === 'suspended') c.resume().catch(() => {});
        const now = c.currentTime;
        const gain = c.createGain();
        gain.gain.setValueAtTime(0, now);
        gain.gain.linearRampToValueAtTime(0.16, now + 0.06);
        gain.gain.setValueAtTime(0.16, now + duration - 0.12);
        gain.gain.linearRampToValueAtTime(0, now + duration);
        gain.connect(c.destination);
        freqs.forEach((freq) => {
          const osc = c.createOscillator();
          osc.type = 'sine';
          osc.frequency.value = freq;
          osc.connect(gain);
          osc.start(now);
          osc.stop(now + duration);
        });
      } catch (e) { /* autoplay policy or unsupported — fail silently */ }
    }
    function start(kind) {
      stop();
      const pattern = kind === 'outgoing'
        ? { freqs: [425, 480], on: 1.0, cycle: 3.0 }   // ringback — caller's side
        : { freqs: [523, 659], on: 1.4, cycle: 3.6 };  // incoming — callee's side
      tone(pattern.freqs, pattern.on);
      timer = setInterval(() => tone(pattern.freqs, pattern.on), pattern.cycle * 1000);
    }
    function stop() {
      if (timer) { clearInterval(timer); timer = null; }
    }
    return { start, stop };
  })();

  // Flashes the browser tab title to catch attention for an incoming call
  // when the tab isn't focused — the closest thing to a native notification
  // available without asking for OS notification permission.
  const originalDocTitle = document.title;
  let titleFlashIv = null;
  function startTitleFlash(text) {
    stopTitleFlash();
    let on = false;
    titleFlashIv = setInterval(() => {
      document.title = on ? text : originalDocTitle;
      on = !on;
    }, 1000);
  }
  function stopTitleFlash() {
    if (titleFlashIv) { clearInterval(titleFlashIv); titleFlashIv = null; }
    document.title = originalDocTitle;
  }

  let vibrateIv = null;
  function startRingVibrate() {
    if (!navigator.vibrate) return;
    navigator.vibrate([350, 200, 350]);
    vibrateIv = setInterval(() => navigator.vibrate([350, 200, 350]), 2200);
  }
  function stopRingVibrate() {
    if (vibrateIv) { clearInterval(vibrateIv); vibrateIv = null; }
    if (navigator.vibrate) navigator.vibrate(0);
  }

  function callTileId(id) { return `call-tile-${id}`; }

  function renderCallTile(id, name, stream, isLocal) {
    let tile = qs(`#${callTileId(id)}`);
    if (!tile) {
      tile = document.createElement('div');
      tile.id = callTileId(id);
      tile.className = 'call-tile' + (callType === 'audio' ? ' audio-only' : '');
      tile.innerHTML = `
        <video autoplay playsinline ${isLocal ? 'muted' : ''}></video>
        <div class="call-tile-avatar">${initials(name)}</div>
        <span class="call-tile-name">${escapeHtml(name)}${isLocal ? ' (you)' : ''}</span>`;
      $('callVideos').appendChild(tile);
    }
    const videoEl = qs('video', tile);
    const avatarEl = qs('.call-tile-avatar', tile);
    if (stream) {
      videoEl.srcObject = stream;
      const hasVideo = stream.getVideoTracks().length > 0;
      videoEl.style.display = hasVideo ? '' : 'none';
      avatarEl.style.display = hasVideo ? 'none' : '';
    }
    return tile;
  }

  function removeCallTile(id) {
    const tile = qs(`#${callTileId(id)}`);
    if (tile) tile.remove();
  }

  function updateCallPanelTitle() {
    const count = peerConns.size + (inCall ? 1 : 0);
    const typeIcon = callType === 'video' ? 'video' : 'phone';
    const typeLabel = callType === 'video' ? 'Video' : 'Voice';
    $('callPanelTitle').innerHTML = `<i data-lucide="${typeIcon}" class="ic"></i> ${typeLabel} call${count > 1 ? ` · ${count}` : ''}`;
  }

  function startCallTimer() {
    callStartedAt = Date.now();
    clearInterval(callTimerIv);
    callTimerIv = setInterval(() => {
      const secs = Math.floor((Date.now() - callStartedAt) / 1000);
      const m = Math.floor(secs / 60), s = (secs % 60).toString().padStart(2, '0');
      $('callPanelTimer').textContent = `${m}:${s}`;
    }, 1000);
  }

  // Shown to the caller from the moment they dial until someone actually
  // answers — mirrors the "Calling…" state WhatsApp/Instagram show rather
  // than starting a duration timer before anyone has picked up.
  function showCallingStatus() {
    callConnected = false;
    clearInterval(callTimerIv);
    $('callPanelTimer').textContent = 'Calling…';
    const head = qs('.call-panel-head');
    if (head) head.classList.add('ringing');
  }

  function markCallConnected() {
    if (callConnected) return;
    callConnected = true;
    clearTimeout(noAnswerTimer); noAnswerTimer = null;
    Ringer.stop();
    const head = qs('.call-panel-head');
    if (head) head.classList.remove('ringing');
    startCallTimer();
  }

  async function getLocalStream(type) {
    const constraints = type === 'video'
      ? { audio: true, video: { width: { ideal: 640 }, height: { ideal: 480 } } }
      : { audio: true, video: false };
    return navigator.mediaDevices.getUserMedia(constraints);
  }

  function createPeerConnection(peerId, peerName) {
    if (peerConns.has(peerId)) return peerConns.get(peerId);
    const pc = new RTCPeerConnection({ iceServers });
    peerNames.set(peerId, peerName || 'Guest');

    if (localStream) {
      localStream.getTracks().forEach((track) => pc.addTrack(track, localStream));
    }

    pc.onicecandidate = (e) => {
      if (e.candidate) socket.emit('webrtc-signal', { to: peerId, data: { candidate: e.candidate } });
    };
    pc.ontrack = (e) => {
      renderCallTile(peerId, peerNames.get(peerId) || 'Guest', e.streams[0], false);
    };
    pc.onconnectionstatechange = () => {
      if (pc.connectionState === 'failed') {
        toast(`Connection to ${peerNames.get(peerId) || 'a participant'} was lost.`, 3000);
      }
    };

    peerConns.set(peerId, pc);
    updateCallPanelTitle();
    return pc;
  }

  async function initiateOfferTo(peerId, peerName) {
    const pc = createPeerConnection(peerId, peerName);
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    socket.emit('webrtc-signal', { to: peerId, data: { sdp: pc.localDescription } });
  }

  function teardownPeer(peerId) {
    const pc = peerConns.get(peerId);
    if (pc) { pc.close(); peerConns.delete(peerId); }
    peerNames.delete(peerId);
    removeCallTile(peerId);
    updateCallPanelTitle();
  }

  // Clears ALL FOUR inline position properties at once. Setting only
  // some of left/top/right/bottom (as earlier code did) leaves the
  // others to fight with whatever the CSS for the current breakpoint
  // says — e.g. a leftover CSS `bottom` fighting a JS-driven `top`
  // during drag causes the panel to stretch/distort instead of moving,
  // and a leftover `right` prevents the maximized state from actually
  // reaching the screen's right edge. Always clear all four together.
  function clearPanelPosition(panel) {
    panel.style.left = ''; panel.style.top = ''; panel.style.right = ''; panel.style.bottom = '';
  }

  function showCallPanel() {
    const panel = $('callPanel');
    panel.classList.remove('minimized', 'maximized', 'dragging');
    clearPanelPosition(panel);
    $('callMinimizeBtn').innerHTML = '<i data-lucide="chevron-down" class="ic"></i>';
    $('callMaximizeBtn').innerHTML = '<i data-lucide="maximize-2" class="ic"></i>';
    show(panel);
    updateCallPanelTitle();
  }

  function resetMuteButtons() {
    micOn = true; camOn = true;
    $('callMuteBtn').innerHTML = '<i data-lucide="mic" class="ic"></i>';
    $('callMuteBtn').classList.remove('active-off');
    $('callCamBtn').innerHTML = '<i data-lucide="video" class="ic"></i>';
    $('callCamBtn').classList.remove('active-off');
  }

  // ---------- Camera/mic permission help ----------
  let permRetryFn = null;

  function detectBrowser() {
    const ua = navigator.userAgent;
    if (/Edg\//.test(ua)) return 'edge';
    if (/Firefox\//.test(ua)) return 'firefox';
    if (/Safari\//.test(ua) && !/Chrome/.test(ua)) return 'safari';
    return 'chromium';
  }

  function permStepsForBrowser() {
    const b = detectBrowser();
    if (b === 'firefox') {
      return [
        'Click the <b>lock/permissions icon</b> at the left of the address bar.',
        'Find <b>Camera</b> and <b>Microphone</b> and set them to <b>Allow</b>.',
        'Reload the page and try calling again.',
      ];
    }
    if (b === 'safari') {
      return [
        'Open <b>Safari → Settings → Websites</b>.',
        'Select <b>Camera</b> and <b>Microphone</b> in the sidebar, find this site, and set it to <b>Allow</b>.',
        'Reload the page and try calling again.',
      ];
    }
    return [
      'Click the <b>lock icon</b> (or camera icon) at the left of the address bar.',
      'Set <b>Camera</b> and <b>Microphone</b> to <b>Allow</b>.',
      'Reload the page and try calling again.',
    ];
  }

  function showPermissionHelp(err, retryFn) {
    permRetryFn = retryFn;
    const name  = err && err.name;
    const title = $('permTitle');
    const msg   = $('permMessage');
    const steps = $('permSteps');
    steps.innerHTML = '';
    function addStep(html) {
      const li = document.createElement('li');
      li.innerHTML = html;
      steps.appendChild(li);
    }

    if (name === 'NotFoundError' || name === 'DevicesNotFoundError') {
      title.textContent = 'No camera or microphone found';
      msg.textContent = "This device doesn't seem to have a working camera or microphone.";
      addStep('Check that a microphone (and camera, for video calls) is plugged in and enabled.');
      addStep("Make sure it isn't disabled in your operating system's privacy settings.");
      addStep('Then try again.');
    } else if (name === 'NotReadableError' || name === 'TrackStartError') {
      title.textContent = 'Camera or microphone is busy';
      msg.textContent = 'Another app or browser tab may already be using your camera or microphone.';
      addStep('Close other apps or tabs that might be using it (Zoom, Meet, another browser tab, etc).');
      addStep('Then try again.');
    } else if (name === 'NotAllowedError' || name === 'PermissionDeniedError' || name === 'SecurityError') {
      title.textContent = 'Camera & microphone access is blocked';
      msg.textContent = 'This site needs permission to use your camera and microphone to make calls. It looks like access was previously denied.';
      permStepsForBrowser().forEach(addStep);
    } else {
      title.textContent = 'Camera & microphone access needed';
      msg.textContent = "We couldn't start your camera/microphone. Please allow access when your browser asks, then try again.";
      permStepsForBrowser().forEach(addStep);
    }

    show($('permissionModal'));
  }

  $('closePermModal').addEventListener('click', () => { permRetryFn = null; hide($('permissionModal')); });
  $('permCancelBtn').addEventListener('click', () => { permRetryFn = null; hide($('permissionModal')); });
  $('permRetryBtn').addEventListener('click', async () => {
    hide($('permissionModal'));
    if (permRetryFn) { const fn = permRetryFn; permRetryFn = null; await fn(); }
  });

  async function beginCall(type, { asStarter }) {
    try {
      localStream = await getLocalStream(type);
    } catch (err) {
      showPermissionHelp(err, () => attemptCall(type, asStarter));
      return false;
    }
    callType = type;
    inCall = true;
    resetMuteButtons();
    $('callCamBtn').classList.toggle('hidden', type !== 'video');
    $('callVideos').innerHTML = '';
    renderCallTile(myId, 'You', localStream, true);
    showCallPanel();

    if (asStarter) {
      socket.emit('call-start', { callType: type });
      showCallingStatus();
      Ringer.start('outgoing');
      clearTimeout(noAnswerTimer);
      noAnswerTimer = setTimeout(() => {
        if (inCall && !callConnected) {
          toast('No answer.', 2500);
          leaveCall();
        }
      }, NO_ANSWER_TIMEOUT_MS);
    } else {
      // Accepting an incoming call — we're connected the moment we join.
      markCallConnected();
    }
    return true;
  }

  async function attemptCall(type, asStarter) {
    const ok = await beginCall(type, { asStarter });
    if (ok && !asStarter) socket.emit('call-join');
    return ok;
  }

  $('callAudioBtn').addEventListener('click', async () => {
    if (inCall) { toast('You are already in a call.', 2000); return; }
    await attemptCall('audio', true);
  });
  $('callVideoBtn').addEventListener('click', async () => {
    if (inCall) { toast('You are already in a call.', 2000); return; }
    await attemptCall('video', true);
  });

  function dismissIncomingCall() {
    pendingIncoming = null;
    hide($('incomingCallModal'));
    Ringer.stop();
    stopRingVibrate();
    stopTitleFlash();
  }

  socket.on('incoming-call', ({ type, fromId, fromName }) => {
    if (inCall) { socket.emit('call-decline'); return; } // already busy
    pendingIncoming = { type, fromId, fromName };
    $('incomingCallInitials').textContent = initials(fromName);
    $('incomingCallStatus').innerHTML = `<i data-lucide="${type === 'video' ? 'video' : 'phone'}" class="ic"></i> Incoming call`;
    $('incomingCallTitle').textContent = fromName;
    $('incomingCallSubtitle').textContent = type === 'video' ? 'Video call' : 'Voice call';
    show($('incomingCallModal'));
    Ringer.start('incoming');
    startRingVibrate();
    if (document.hidden) startTitleFlash(`📞 ${fromName} is calling…`);
  });

  $('acceptCallBtn').addEventListener('click', async () => {
    if (!pendingIncoming) return;
    const { type } = pendingIncoming;
    dismissIncomingCall();
    await attemptCall(type, false);
  });

  $('declineCallBtn').addEventListener('click', () => {
    if (!pendingIncoming) return;
    dismissIncomingCall();
    socket.emit('call-decline');
  });

  socket.on('call-declined', ({ name }) => {
    if (inCall) toast(`${name} declined the call.`, 2500);
  });

  // We just joined — connect to everyone already on the call (we initiate).
  socket.on('call-peers', ({ peers }) => {
    peers.forEach((p) => { if (p.id !== myId) initiateOfferTo(p.id, p.name); });
  });

  // Someone else joined after us — we wait for their offer, just track name.
  // If we're the caller still waiting ("Calling…"), this is the moment the
  // call actually connects — stop ringing back and start the real timer.
  socket.on('call-peer-joined', ({ id, name }) => {
    if (id === myId) return;
    peerNames.set(id, name);
    updateCallPanelTitle();
    markCallConnected();
  });

  socket.on('call-peer-left', ({ id }) => {
    teardownPeer(id);
  });

  socket.on('call-state', ({ active }) => {
    if (!active) {
      if (pendingIncoming) dismissIncomingCall();
      if (inCall) endCallLocally();
    }
  });

  socket.on('webrtc-signal', async ({ from, fromName, data }) => {
    let pc = peerConns.get(from);
    if (data.sdp) {
      if (data.sdp.type === 'offer') {
        pc = pc || createPeerConnection(from, fromName);
        await pc.setRemoteDescription(new RTCSessionDescription(data.sdp));
        const answer = await pc.createAnswer();
        await pc.setLocalDescription(answer);
        socket.emit('webrtc-signal', { to: from, data: { sdp: pc.localDescription } });
      } else if (data.sdp.type === 'answer') {
        if (pc) await pc.setRemoteDescription(new RTCSessionDescription(data.sdp));
      }
    } else if (data.candidate && pc) {
      try { await pc.addIceCandidate(new RTCIceCandidate(data.candidate)); } catch (e) { /* ignore */ }
    }
  });

  function endCallLocally() {
    clearInterval(callTimerIv);
    clearTimeout(noAnswerTimer); noAnswerTimer = null;
    Ringer.stop();
    callConnected = false;
    const head = qs('.call-panel-head');
    if (head) head.classList.remove('ringing');
    peerConns.forEach((pc) => pc.close());
    peerConns.clear();
    peerNames.clear();
    if (localStream) { localStream.getTracks().forEach((t) => t.stop()); localStream = null; }
    $('callVideos').innerHTML = '';
    hide($('callPanel'));
    inCall = false;
    callType = null;
  }

  function leaveCall() {
    if (!inCall) return;
    socket.emit('call-leave');
    endCallLocally();
  }

  $('callLeaveBtn').addEventListener('click', leaveCall);
  $('callMinimizeBtn').addEventListener('click', () => {
    $('callPanel').classList.toggle('minimized');
    $('callMinimizeBtn').innerHTML = $('callPanel').classList.contains('minimized')
      ? '<i data-lucide="chevron-up" class="ic"></i>' : '<i data-lucide="chevron-down" class="ic"></i>';
  });

  // ── Maximize / restore ──────────────────────────────────────────────────
  let preMaximizeRect = null;
  $('callMaximizeBtn').addEventListener('click', () => {
    const panel = $('callPanel');
    const isMax = panel.classList.toggle('maximized');
    $('callMaximizeBtn').innerHTML = isMax
      ? '<i data-lucide="minimize-2" class="ic"></i>' : '<i data-lucide="maximize-2" class="ic"></i>';
    if (isMax) {
      preMaximizeRect = {
        left: panel.style.left, top: panel.style.top,
        right: panel.style.right, bottom: panel.style.bottom,
      };
      // Clear every inline offset so the .maximized CSS rule (which sets
      // all four of top/left/right/bottom to fully cover the screen) has
      // nothing left over to fight — a stale inline `right` from an
      // earlier drag was exactly what caused maximize to only fill part
      // of the screen instead of the whole thing.
      clearPanelPosition(panel);
    } else if (preMaximizeRect) {
      panel.style.left   = preMaximizeRect.left;
      panel.style.top    = preMaximizeRect.top;
      panel.style.right  = preMaximizeRect.right;
      panel.style.bottom = preMaximizeRect.bottom;
    }
  });

  // ── Drag to move anywhere on screen (grab the header, not its buttons) ──
  // Works with mouse, touch and pen via Pointer Events. Movement is batched
  // to the next animation frame so it stays smooth on mobile, and the drag
  // is clamped to the viewport so the panel can never be dragged off-screen.
  (function setupCallPanelDrag() {
    const panel = $('callPanel');
    const head  = qs('.call-panel-head', panel);
    let dragging = false, activePointerId = null;
    let startX = 0, startY = 0, startLeft = 0, startTop = 0;
    let pendingX = 0, pendingY = 0, moveRAF = null;

    function beginDrag(e) {
      if (panel.classList.contains('maximized')) return;
      if (e.target.closest('button')) return;   // don't drag when tapping controls
      if (dragging) return;

      const rect = panel.getBoundingClientRect();
      // Switch from CSS-anchored positioning (which on mobile pins BOTH
      // top/bottom or left/right at once) to explicit left/top only, with
      // right/bottom neutralized. Leaving the mobile CSS's `bottom:90px`
      // in effect here was the actual drag bug: with top changing on every
      // move but bottom still pinned by CSS, the browser was resizing the
      // panel's height every frame instead of translating it — it looked
      // like dragging barely did anything.
      panel.style.left   = rect.left + 'px';
      panel.style.top    = rect.top + 'px';
      panel.style.right  = 'auto';
      panel.style.bottom = 'auto';

      startX = e.clientX; startY = e.clientY;
      startLeft = rect.left; startTop = rect.top;
      dragging = true;
      activePointerId = e.pointerId;
      panel.classList.add('dragging');

      try { head.setPointerCapture(e.pointerId); } catch (err) { /* ignore */ }
      if (e.cancelable) e.preventDefault();
    }

    function applyDrag() {
      moveRAF = null;
      const pw = panel.offsetWidth, ph = panel.offsetHeight;
      let left = startLeft + pendingX, top = startTop + pendingY;
      left = Math.max(4, Math.min(window.innerWidth  - pw - 4, left));
      top  = Math.max(4, Math.min(window.innerHeight - ph - 4, top));
      panel.style.left = left + 'px';
      panel.style.top  = top + 'px';
    }

    function moveDrag(e) {
      if (!dragging || e.pointerId !== activePointerId) return;
      pendingX = e.clientX - startX;
      pendingY = e.clientY - startY;
      if (moveRAF === null) moveRAF = requestAnimationFrame(applyDrag);
      if (e.cancelable) e.preventDefault();
    }

    function endDrag(e) {
      if (!dragging || (e && e.pointerId !== activePointerId)) return;
      dragging = false;
      activePointerId = null;
      panel.classList.remove('dragging');
      if (moveRAF !== null) { cancelAnimationFrame(moveRAF); moveRAF = null; applyDrag(); }
      try { head.releasePointerCapture(e.pointerId); } catch (err) { /* ignore */ }
    }

    head.addEventListener('pointerdown', beginDrag);
    head.addEventListener('pointermove', moveDrag);
    head.addEventListener('pointerup', endDrag);
    head.addEventListener('pointercancel', endDrag);

    // Keep the panel on-screen if the viewport itself resizes/rotates.
    window.addEventListener('resize', () => {
      if (panel.classList.contains('maximized') || !panel.style.left) return;
      const pw = panel.offsetWidth, ph = panel.offsetHeight;
      const left = Math.max(4, Math.min(window.innerWidth  - pw - 4, parseFloat(panel.style.left) || 0));
      const top  = Math.max(4, Math.min(window.innerHeight - ph - 4, parseFloat(panel.style.top)  || 0));
      panel.style.left = left + 'px';
      panel.style.top  = top + 'px';
    });
  })();

  $('callMuteBtn').addEventListener('click', () => {
    if (!localStream) return;
    micOn = !micOn;
    localStream.getAudioTracks().forEach((t) => (t.enabled = micOn));
    $('callMuteBtn').innerHTML = micOn ? '<i data-lucide="mic" class="ic"></i>' : '<i data-lucide="mic-off" class="ic"></i>';
    $('callMuteBtn').classList.toggle('active-off', !micOn);
  });
  $('callCamBtn').addEventListener('click', () => {
    if (!localStream) return;
    camOn = !camOn;
    localStream.getVideoTracks().forEach((t) => (t.enabled = camOn));
    $('callCamBtn').innerHTML = camOn ? '<i data-lucide="video" class="ic"></i>' : '<i data-lucide="video-off" class="ic"></i>';
    $('callCamBtn').classList.toggle('active-off', !camOn);
  });

  // ---------- Disconnect handling ----------
  socket.on('disconnect', () => {
    isRoomReady = false;
    if (currentCode) toast('Reconnecting…', 2000);
  });
})();
