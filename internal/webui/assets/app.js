const CHUNK_SIZE = 256 * 1024;

let accessToken = sessionStorage.getItem('goshare_token') || '';
let selectedFile = null;
let activeUpload = null;
let activeShareFileID = '';
let selfNodeID = '';
let knownPeers = [];
let eventSource = null;
let currentFolder = '';

const $ = (id) => document.getElementById(id);

function showFlash(msg, isErr = false) {
  const el = $('flash');
  el.textContent = msg;
  el.className = 'card ' + (isErr ? 'status-err' : 'status-ok');
  el.classList.remove('hidden');
}

function clearFlash() {
  $('flash').classList.add('hidden');
}

function fmtBytes(n) {
  if (n < 1024) return n + ' B';
  const units = ['KiB', 'MiB', 'GiB'];
  let v = n / 1024;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) { v /= 1024; u++; }
  return v.toFixed(1) + ' ' + units[u];
}

async function apiFetch(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  if (accessToken) headers['Authorization'] = 'Bearer ' + accessToken;
  const resp = await fetch(path, Object.assign({}, opts, { headers }));
  return resp;
}

function setTab(name) {
  document.querySelectorAll('.tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === name));
  ['files', 'nodes', 'clipboard', 'drop', 'security'].forEach((t) => {
    const el = $('tab-' + t);
    if (!el) return;
    if (t === name && ((t !== 'files' && t !== 'clipboard') || accessToken)) {
      el.classList.remove('hidden');
    } else {
      el.classList.add('hidden');
    }
  });
  if (name === 'nodes') {
    loadMeshNodes();
    loadMeshTransfers();
  }
  if (name === 'clipboard' && accessToken) loadClipboard();
  if (name === 'security' && accessToken) loadSystemInfo();
  if (name === 'drop' && accessToken) loadDropSessions();
}

function connectEvents() {
  if (eventSource) {
    eventSource.close();
    eventSource = null;
  }
  if (!accessToken || typeof EventSource === 'undefined') return;
  eventSource = new EventSource('/api/v1/events?access_token=' + encodeURIComponent(accessToken));
  eventSource.addEventListener('file.created', () => loadFiles());
  eventSource.addEventListener('file.deleted', () => loadFiles());
  eventSource.addEventListener('drop.received', () => {
    showFlash('New Quick-Drop file received!');
    loadFiles();
    loadDropSessions();
  });
  eventSource.addEventListener('mesh.peer_online', () => {
    refreshPeerCache();
    loadMeshNodes();
  });
  eventSource.addEventListener('clipboard.updated', () => loadClipboard());
}

async function loadClipboard() {
  if (!accessToken) return;
  const metaEl = $('clipboard-meta');
  const txtEl = $('clipboard-text');
  if (!metaEl || !txtEl) return;
  const resp = await apiFetch('/api/v1/clipboard');
  if (resp.status === 404) {
    metaEl.textContent = 'Clipboard empty (RAM cleared or expired).';
    return;
  }
  if (!resp.ok) return;
  const snip = await resp.json();
  txtEl.value = snip.text || '';
  metaEl.textContent = `${fmtBytes(snip.size || 0)} · from ${peerDisplayName(snip.origin_node_id)} · expires ${snip.expires_at}`;
}

async function saveClipboard() {
  const text = $('clipboard-text').value;
  if (!text) {
    showFlash('Enter text to send to LAN Clipboard', true);
    return;
  }
  const ttl = parseInt($('clipboard-ttl').value, 10) || 300;
  const resp = await apiFetch('/api/v1/clipboard', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text, ttl_seconds: ttl, gossip: true }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    showFlash(data.error || 'Failed to update LAN clipboard', true);
    return;
  }
  showFlash('Encrypted & synced to RAM-only LAN Clipboard');
  await loadClipboard();
}

async function clearClipboard() {
  const resp = await apiFetch('/api/v1/clipboard', { method: 'DELETE' });
  if (resp.ok) {
    $('clipboard-text').value = '';
    $('clipboard-meta').textContent = 'Clipboard wiped from RAM.';
    showFlash('LAN Clipboard wiped from RAM');
  }
}

async function syncAuthState() {
  if (!accessToken) {
    if (eventSource) {
      eventSource.close();
      eventSource = null;
    }
    $('auth-section').classList.remove('hidden');
    $('owner-drop-card').classList.add('hidden');
    $('logout-btn').classList.add('hidden');
    $('user-label').textContent = 'Not signed in';
    $('tab-files').classList.add('hidden');
    if ($('tab-clipboard')) $('tab-clipboard').classList.add('hidden');
    return;
  }
  const resp = await apiFetch('/api/v1/auth/me');
  if (!resp.ok) {
    accessToken = '';
    sessionStorage.removeItem('goshare_token');
    syncAuthState();
    return;
  }
  const user = await resp.json();
  const profile = user.user || user;
  $('auth-section').classList.add('hidden');
  $('owner-drop-card').classList.remove('hidden');
  $('logout-btn').classList.remove('hidden');
  $('user-label').textContent = profile.email || '';
  await refreshPeerCache();
  connectEvents();
  setTab('files');
  await loadFiles();
}

async function refreshPeerCache() {
  if (!accessToken) return;
  try {
    const r = await apiFetch('/api/v1/mesh/peers');
    if (r.ok) {
      const data = await r.json();
      if (data.self && data.self.node_id) selfNodeID = data.self.node_id;
      knownPeers = data.peers || [];
    }
  } catch (_) {}
}

function peerDisplayName(nodeID) {
  if (!nodeID) return 'This Node';
  if (nodeID === selfNodeID) return 'This Node';
  const match = knownPeers.find((p) => p.node_id === nodeID);
  return match ? (match.name || match.hostname || nodeID.slice(0, 8)) : nodeID.slice(0, 8);
}

async function pushFileToPeer(file, targetPeer) {
  const resp = await apiFetch('/api/v1/mesh/push', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ file_id: file.id, target_node_id: targetPeer.node_id }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    showFlash(data.error || 'Failed to push file to ' + (targetPeer.name || targetPeer.node_id), true);
    return;
  }
  if (resp.status === 202 && data.queued) {
    showFlash('Peer offline \u2014 queued ' + file.name + ' for automatic delivery when ' + (targetPeer.name || targetPeer.node_id) + ' reconnects');
    return;
  }
  showFlash('Sent ' + file.name + ' to ' + (targetPeer.name || targetPeer.node_id));
  await loadFiles();
}

async function doAuth(endpoint) {
  clearFlash();
  const payload = {
    email: $('auth-email').value.trim(),
    password: $('auth-password').value,
  };
  if (endpoint === 'register') payload.name = $('auth-name').value.trim();
  const resp = await fetch('/api/v1/auth/' + endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    showFlash(data.error || 'Authentication failed', true);
    return;
  }
  accessToken = data.tokens.access_token;
  sessionStorage.setItem('goshare_token', accessToken);
  showFlash('Authenticated as ' + data.user.email);
  await syncAuthState();
}

async function loadFiles() {
  if (!selfNodeID) await refreshPeerCache();
  const q = encodeURIComponent($('search-input').value.trim());
  const folderQ = currentFolder ? '&folder=' + encodeURIComponent(currentFolder) : '';
  const resp = await apiFetch('/api/v1/files?limit=50&q=' + q + folderQ);
  if (!resp.ok) return;
  const page = await resp.json();
  renderFolderBreadcrumbs();
  const tbody = $('files-tbody');
  tbody.innerHTML = '';
  const pairedPeers = knownPeers.filter((p) => p.paired);
  for (const f of page.items || []) {
    const tr = document.createElement('tr');
    const tdName = document.createElement('td');
    if (f.folder_path) {
      const folderLink = document.createElement('a');
      folderLink.href = '#';
      folderLink.className = 'muted';
      folderLink.textContent = f.folder_path + '/';
      folderLink.onclick = (e) => {
        e.preventDefault();
        currentFolder = f.folder_path;
        loadFiles();
      };
      tdName.append(folderLink, document.createTextNode(f.name));
    } else {
      tdName.textContent = f.name;
    }
    const tdSize = document.createElement('td');
    tdSize.textContent = fmtBytes(f.size);
    const tdMode = document.createElement('td');
    tdMode.textContent = f.encryption_mode;

    const reps = Array.isArray(f.replicas) && f.replicas.length > 0
      ? f.replicas
      : (f.origin_node_id ? [f.origin_node_id] : (selfNodeID ? [selfNodeID] : []));
    const isLocal = !selfNodeID || reps.includes(selfNodeID);
    const tdLoc = document.createElement('td');
    const badge = document.createElement('span');
    badge.className = 'pill';
    if (isLocal && reps.length > 1) {
      badge.textContent = 'This Node +' + (reps.length - 1);
    } else if (isLocal) {
      badge.textContent = 'This Node';
    } else {
      badge.textContent = peerDisplayName(reps[0] || f.origin_node_id);
    }
    tdLoc.append(badge);

    const tdAct = document.createElement('td');
    tdAct.className = 'row';

    const dlBtn = document.createElement('button');
    dlBtn.textContent = 'Download';
    dlBtn.className = 'secondary';
    dlBtn.onclick = () => downloadFile(f);

    const shBtn = document.createElement('button');
    shBtn.textContent = 'Share';
    shBtn.className = 'secondary';
    shBtn.onclick = () => openShareModal(f);

    const delBtn = document.createElement('button');
    delBtn.textContent = 'Delete';
    delBtn.className = 'danger';
    delBtn.onclick = async () => {
      const r = await apiFetch('/api/v1/files/' + f.id, { method: 'DELETE' });
      if (r.ok) loadFiles();
    };

    tdAct.append(dlBtn, shBtn);
    if (isLocal && pairedPeers.length > 0) {
      const targetPeers = pairedPeers.filter((p) => !reps.includes(p.node_id));
      if (targetPeers.length > 0) {
        const pushBtn = document.createElement('button');
        pushBtn.textContent = targetPeers.length === 1 ? ('Send \u2192 ' + (targetPeers[0].name || 'Peer')) : 'Send \u2192';
        pushBtn.className = 'secondary';
        pushBtn.onclick = async () => {
          let chosen = targetPeers[0];
          if (targetPeers.length > 1) {
            const list = targetPeers.map((p, idx) => `${idx + 1}. ${p.name || p.node_id}`).join('\n');
            const pick = prompt('Send ' + f.name + ' to which paired node?\n' + list, '1');
            if (!pick) return;
            const i = parseInt(pick, 10) - 1;
            if (isNaN(i) || i < 0 || i >= targetPeers.length) return;
            chosen = targetPeers[i];
          }
          await pushFileToPeer(f, chosen);
        };
        tdAct.append(pushBtn);
      }
    }
    tdAct.append(delBtn);
    tr.append(tdName, tdSize, tdMode, tdLoc, tdAct);
    tbody.append(tr);
  }
}

async function downloadFile(f) {
  const headers = {};
  if (f.encryption_mode === 'passphrase') {
    const p = prompt('Enter decryption passphrase for ' + f.name);
    if (!p) return;
    headers['X-File-Passphrase'] = p;
  }
  const resp = await apiFetch('/api/v1/files/' + f.id + '/download', { headers });
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({}));
    showFlash(err.error || 'Download failed', true);
    return;
  }
  const blob = await resp.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = f.name;
  a.click();
  URL.revokeObjectURL(url);
}

function openShareModal(f) {
  activeShareFileID = f.id;
  $('share-modal-title').textContent = 'Share: ' + f.name;
  $('share-link-result').classList.add('hidden');
  $('share-modal').classList.remove('hidden');
}

async function createShareLink() {
  const body = {};
  const ttl = parseInt($('link-ttl').value, 10);
  const maxdl = parseInt($('link-maxdl').value, 10);
  const pass = $('link-pass').value;
  if (ttl > 0) body.expires_in_seconds = ttl;
  if (maxdl > 0) body.max_downloads = maxdl;
  if (pass) body.password = pass;

  const resp = await apiFetch('/api/v1/files/' + activeShareFileID + '/links', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    showFlash(data.error || 'Failed to create share link', true);
    return;
  }
  const fullURL = window.location.origin + '/s/' + data.token;
  $('share-link-url').textContent = fullURL;
  $('share-link-qr').src = '/api/v1/s/' + data.token + '/qr';
  $('share-link-result').classList.remove('hidden');
}

function renderFolderBreadcrumbs() {
  const el = $('folder-breadcrumbs');
  if (!el) return;
  el.innerHTML = '';
  const rootBtn = document.createElement('button');
  rootBtn.type = 'button';
  rootBtn.className = 'secondary';
  rootBtn.textContent = '/ Root';
  rootBtn.onclick = () => {
    currentFolder = '';
    loadFiles();
  };
  el.append(rootBtn);
  if (!currentFolder) return;
  const parts = currentFolder.split('/');
  let acc = '';
  for (const seg of parts) {
    acc = acc ? acc + '/' + seg : seg;
    const target = acc;
    const sep = document.createElement('span');
    sep.textContent = '/';
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'secondary';
    btn.textContent = seg;
    btn.onclick = () => {
      currentFolder = target;
      loadFiles();
    };
    el.append(sep, btn);
  }
}

async function downloadFolderZip() {
  const url = '/api/v1/folders/archive?prefix=' + encodeURIComponent(currentFolder);
  const resp = await apiFetch(url);
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({}));
    showFlash(err.error || 'Folder archive download failed', true);
    return;
  }
  const blob = await resp.blob();
  const objURL = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = objURL;
  a.download = (currentFolder ? currentFolder.split('/').pop() : 'go-share-archive') + '.zip';
  a.click();
  URL.revokeObjectURL(objURL);
}

async function uploadFolderFiles(fileList) {
  if (!fileList || fileList.length === 0) return;
  clearFlash();
  const mode = $('enc-mode').value;
  const passphrase = $('upload-passphrase').value;
  const baseFolder = ($('upload-folder') ? $('upload-folder').value.trim() : '');
  let uploadedCount = 0;
  for (const f of fileList) {
    const rel = f.webkitRelativePath || f.name;
    const parts = rel.split('/');
    parts.pop();
    const relFolder = [baseFolder, ...parts].filter(Boolean).join('/');
    const fd = new FormData();
    fd.append('file', f, f.name);
    fd.append('encryption_mode', mode);
    if (relFolder) fd.append('folder_path', relFolder);
    const headers = {};
    if (passphrase) headers['X-File-Passphrase'] = passphrase;
    const r = await apiFetch('/api/v1/files', { method: 'POST', headers, body: fd });
    if (r.ok) uploadedCount++;
  }
  showFlash(`Uploaded ${uploadedCount} of ${fileList.length} file(s) with folder hierarchy`);
  await loadFiles();
}

async function startResumableUpload() {
  if (!selectedFile) return;
  clearFlash();
  const mode = $('enc-mode').value;
  const passphrase = $('upload-passphrase').value;
  if (mode === 'passphrase' && passphrase.length < 6) {
    showFlash('Passphrase must be at least 6 characters', true);
    return;
  }

  const createResp = await apiFetch('/api/v1/uploads', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      file_name: selectedFile.name,
      folder_path: ($('upload-folder') ? $('upload-folder').value.trim() : '') || currentFolder,
      content_type: selectedFile.type || 'application/octet-stream',
      description: $('upload-desc').value.trim(),
      encryption_mode: mode,
      total_size: selectedFile.size,
    }),
  });
  const sess = await createResp.json().catch(() => ({}));
  if (!createResp.ok) {
    showFlash(sess.error || 'Could not start upload', true);
    return;
  }

  activeUpload = {
    id: sess.id,
    file: selectedFile,
    offset: 0,
    paused: false,
    cancelled: false,
    passphrase,
    startedAt: performance.now(),
  };
  $('upload-progress-wrap').classList.remove('hidden');
  $('upload-pause-btn').classList.remove('hidden');
  $('upload-cancel-btn').classList.remove('hidden');
  $('upload-pause-btn').textContent = 'Pause';
  await pumpUpload();
}

async function pumpUpload() {
  if (!activeUpload) return;
  while (activeUpload && !activeUpload.paused && !activeUpload.cancelled && activeUpload.offset < activeUpload.file.size) {
    const end = Math.min(activeUpload.offset + CHUNK_SIZE, activeUpload.file.size);
    const slice = activeUpload.file.slice(activeUpload.offset, end);
    const resp = await apiFetch('/api/v1/uploads/' + activeUpload.id, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/offset+octet-stream',
        'Upload-Offset': String(activeUpload.offset),
      },
      body: slice,
    });
    if (resp.status === 409) {
      const serverOff = parseInt(resp.headers.get('Upload-Offset') || '0', 10);
      activeUpload.offset = serverOff;
      continue;
    }
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      showFlash(err.error || 'Upload interrupted; click Resume to continue', true);
      activeUpload.paused = true;
      $('upload-pause-btn').textContent = 'Resume';
      return;
    }
    activeUpload.offset = end;
    const pct = activeUpload.file.size > 0 ? Math.round((activeUpload.offset / activeUpload.file.size) * 100) : 100;
    const elapsedSec = Math.max(0.05, (performance.now() - activeUpload.startedAt) / 1000);
    const speedMBs = (activeUpload.offset / (1024 * 1024)) / elapsedSec;
    $('upload-progress-bar').style.width = pct + '%';
    $('upload-status-text').textContent = `${pct}% (${fmtBytes(activeUpload.offset)} / ${fmtBytes(activeUpload.file.size)}) · ${speedMBs.toFixed(1)} MB/s`;
  }

  if (!activeUpload || activeUpload.paused || activeUpload.cancelled) return;

  const headers = {};
  if (activeUpload.passphrase) headers['X-File-Passphrase'] = activeUpload.passphrase;
  const doneResp = await apiFetch('/api/v1/uploads/' + activeUpload.id + '/complete', { method: 'POST', headers });
  const file = await doneResp.json().catch(() => ({}));
  if (!doneResp.ok) {
    showFlash(file.error || 'Finalizing upload failed', true);
    return;
  }
  activeUpload = null;
  $('upload-pause-btn').classList.add('hidden');
  $('upload-cancel-btn').classList.add('hidden');
  showFlash('Uploaded & encrypted: ' + file.name);
  await loadFiles();
}

async function createDropSession() {
  const resp = await apiFetch('/api/v1/drop-sessions', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      ttl_seconds: parseInt($('drop-ttl').value, 10) || 600,
      max_files: parseInt($('drop-maxfiles').value, 10) || 10,
    }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    showFlash(data.error || 'Failed to open Quick-Drop inbox', true);
    return;
  }
  $('created-pin').textContent = data.pin;
  $('created-pin-meta').textContent = 'Expires at ' + data.expires_at + ' · Max files: ' + data.max_files;
  $('active-pin-box').classList.remove('hidden');
  await loadDropSessions();
}

async function loadDropSessions() {
  const resp = await apiFetch('/api/v1/drop-sessions');
  if (!resp.ok) return;
  const data = await resp.json();
  const wrap = $('drop-sessions-list');
  wrap.innerHTML = '';
  for (const s of data.items || []) {
    const row = document.createElement('div');
    row.className = 'row';
    const info = document.createElement('span');
    info.className = 'muted';
    info.textContent = `Session ${s.id.slice(0, 8)} · ${s.uploaded}/${s.max_files} files · expires ${s.expires_at}`;
    const btn = document.createElement('button');
    btn.className = 'danger';
    btn.textContent = 'Close';
    btn.onclick = async () => {
      await apiFetch('/api/v1/drop-sessions/' + s.id, { method: 'DELETE' });
      loadDropSessions();
    };
    row.append(info, btn);
    wrap.append(row);
  }
}

async function guestDropUpload() {
  const pin = $('guest-pin').value.trim();
  const fileInput = $('guest-file');
  if (!pin || !fileInput.files || !fileInput.files[0]) {
    $('guest-drop-status').textContent = 'Enter a 6-digit PIN and select a file.';
    return;
  }
  const fd = new FormData();
  fd.append('file', fileInput.files[0]);
  const resp = await fetch('/api/v1/drop/' + encodeURIComponent(pin), { method: 'POST', body: fd });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    $('guest-drop-status').textContent = data.error || 'Drop failed';
    return;
  }
  $('guest-drop-status').textContent = 'Delivered securely: ' + data.name + ' (' + fmtBytes(data.size) + ')';
}

async function loadMeshNodes() {
  const selfEl = $('self-node-info');
  const tbody = $('peers-tbody');
  try {
    const selfResp = await fetch('/api/v1/mesh/self');
    if (selfResp.ok) {
      const s = await selfResp.json();
      const fpShort = s.signing_key_fp ? s.signing_key_fp.slice(0, 24) + '...' : 'n/a';
      selfEl.textContent = `${s.name} (${s.hostname}) · ${s.os}/${s.arch} · id=${s.node_id} · ML-DSA-87=${fpShort}`;
    }
  } catch (_) {}

  tbody.innerHTML = '';
  if (!accessToken) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 5;
    td.className = 'muted';
    td.textContent = 'Sign in to inspect discovered LAN peers.';
    tr.append(td);
    tbody.append(tr);
    return;
  }

  const resp = await apiFetch('/api/v1/mesh/peers');
  if (!resp.ok) return;
  const data = await resp.json();
  const peers = data.peers || [];
  if (peers.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 5;
    td.className = 'muted';
    td.textContent = 'No other Go-Share nodes discovered on this LAN yet.';
    tr.append(td);
    tbody.append(tr);
    return;
  }

  for (const p of peers) {
    const tr = document.createElement('tr');
    const tdName = document.createElement('td');
    tdName.textContent = p.name || p.hostname || p.node_id;

    const tdOS = document.createElement('td');
    tdOS.textContent = (p.os && p.arch) ? `${p.os}/${p.arch}` : 'unknown';

    const tdURL = document.createElement('td');
    const primaryURL = (p.urls && p.urls[0]) ? p.urls[0] : '';
    if (primaryURL) {
      const a = document.createElement('a');
      a.href = primaryURL;
      a.target = '_blank';
      a.rel = 'noopener';
      a.textContent = primaryURL;
      tdURL.append(a);
    } else {
      tdURL.textContent = p.hostname || 'n/a';
    }

    const tdStatus = document.createElement('td');
    const statusText = (p.online ? 'Online' : 'Offline') + (p.paired ? ' · Paired' : '');
    tdStatus.className = p.online ? 'status-ok' : 'muted';
    tdStatus.textContent = statusText;

    const tdFP = document.createElement('td');
    tdFP.className = 'mono muted';
    tdFP.textContent = p.signing_key_fp ? p.signing_key_fp.slice(0, 16) + '...' : 'n/a';

    const tdAct = document.createElement('td');
    if (p.paired) {
      const unpairBtn = document.createElement('button');
      unpairBtn.className = 'danger';
      unpairBtn.textContent = 'Unpair';
      unpairBtn.onclick = async () => {
        const r = await apiFetch('/api/v1/mesh/peers/' + encodeURIComponent(p.node_id), { method: 'DELETE' });
        if (r.ok) {
          showFlash('Unpaired node ' + (p.name || p.node_id));
          loadMeshNodes();
        }
      };
      tdAct.append(unpairBtn);
    } else if (primaryURL) {
      const fillBtn = document.createElement('button');
      fillBtn.className = 'secondary';
      fillBtn.textContent = 'Pair';
      fillBtn.onclick = () => {
        $('pair-peer-url').value = primaryURL;
        $('pair-peer-code').focus();
      };
      tdAct.append(fillBtn);
    }

    tr.append(tdName, tdOS, tdURL, tdStatus, tdFP, tdAct);
    tbody.append(tr);
  }
  await loadMeshTransfers();
}

async function loadMeshTransfers() {
  const tbody = $('transfers-tbody');
  if (!tbody) return;
  tbody.innerHTML = '';
  if (!accessToken) return;
  const resp = await apiFetch('/api/v1/mesh/transfers');
  if (!resp.ok) return;
  const data = await resp.json();
  const items = data.items || [];
  if (items.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 5;
    td.className = 'muted';
    td.textContent = 'No pending or recent peer transfers.';
    tr.append(td);
    tbody.append(tr);
    return;
  }
  for (const j of items) {
    const tr = document.createElement('tr');
    const tdFile = document.createElement('td');
    tdFile.textContent = j.file_name || j.file_id;
    const tdTarget = document.createElement('td');
    tdTarget.textContent = peerDisplayName(j.target_node_id);
    const tdStatus = document.createElement('td');
    tdStatus.textContent = j.status + (j.last_error ? ' (' + j.last_error + ')' : '');
    const tdAtt = document.createElement('td');
    tdAtt.textContent = String(j.attempts || 0);
    const tdAct = document.createElement('td');
    if (j.status === 'pending' || j.status === 'failed') {
      const cancelBtn = document.createElement('button');
      cancelBtn.className = 'danger';
      cancelBtn.textContent = 'Cancel';
      cancelBtn.onclick = async () => {
        const r = await apiFetch('/api/v1/mesh/transfers/' + encodeURIComponent(j.id), { method: 'DELETE' });
        if (r.ok) loadMeshTransfers();
      };
      tdAct.append(cancelBtn);
    }
    tr.append(tdFile, tdTarget, tdStatus, tdAtt, tdAct);
    tbody.append(tr);
  }
}

async function startNodePairing() {
  clearFlash();
  const resp = await apiFetch('/api/v1/mesh/pair/start', { method: 'POST' });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    showFlash(data.error || 'Failed to generate pairing code', true);
    return;
  }
  $('pair-offer-code').textContent = data.code;
  $('pair-offer-meta').textContent = `URL: ${data.url || window.location.origin} · Expires: ${data.expires_at}`;
  $('pair-offer-box').classList.remove('hidden');
}

async function acceptNodePairing() {
  clearFlash();
  const peerURL = $('pair-peer-url').value.trim();
  const code = $('pair-peer-code').value.trim();
  if (!peerURL || code.length !== 6) {
    showFlash('Enter a valid peer URL and 6-digit pairing code', true);
    return;
  }
  const resp = await apiFetch('/api/v1/mesh/pair/accept', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ peer_url: peerURL, code }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    showFlash(data.error || 'Pairing failed', true);
    return;
  }
  $('pair-peer-code').value = '';
  showFlash('Paired with ' + (data.name || data.node_id) + ' (ML-DSA-87 verified)');
  await loadMeshNodes();
}

async function loadSystemInfo() {
  const [netR, cryR] = await Promise.all([
    apiFetch('/api/v1/system/network'),
    apiFetch('/api/v1/system/crypto'),
  ]);
  const out = {
    network: netR.ok ? await netR.json() : null,
    crypto: cryR.ok ? await cryR.json() : null,
  };
  $('system-info-pre').textContent = JSON.stringify(out, null, 2);
}

// Wire DOM events
document.querySelectorAll('.tab').forEach((b) => {
  b.addEventListener('click', () => setTab(b.dataset.tab));
});
$('login-btn').addEventListener('click', () => doAuth('login'));
$('register-btn').addEventListener('click', () => doAuth('register'));
$('logout-btn').addEventListener('click', () => {
  accessToken = '';
  sessionStorage.removeItem('goshare_token');
  syncAuthState();
});
$('enc-mode').addEventListener('change', (e) => {
  $('upload-passphrase').classList.toggle('hidden', e.target.value !== 'passphrase');
});
$('dropzone').addEventListener('click', () => $('file-input').click());
$('dropzone').addEventListener('dragover', (e) => { e.preventDefault(); $('dropzone').classList.add('dragover'); });
$('dropzone').addEventListener('dragleave', () => $('dropzone').classList.remove('dragover'));
$('dropzone').addEventListener('drop', (e) => {
  e.preventDefault();
  $('dropzone').classList.remove('dragover');
  if (e.dataTransfer.files && e.dataTransfer.files[0]) {
    selectedFile = e.dataTransfer.files[0];
    $('dropzone').querySelector('p').textContent = `Selected: ${selectedFile.name} (${fmtBytes(selectedFile.size)})`;
    $('upload-start-btn').disabled = false;
  }
});
$('file-input').addEventListener('change', (e) => {
  if (e.target.files && e.target.files[0]) {
    selectedFile = e.target.files[0];
    $('dropzone').querySelector('p').textContent = `Selected: ${selectedFile.name} (${fmtBytes(selectedFile.size)})`;
    $('upload-start-btn').disabled = false;
  }
});
$('upload-start-btn').addEventListener('click', startResumableUpload);
$('upload-pause-btn').addEventListener('click', async () => {
  if (!activeUpload) return;
  activeUpload.paused = !activeUpload.paused;
  $('upload-pause-btn').textContent = activeUpload.paused ? 'Resume' : 'Pause';
  if (!activeUpload.paused) await pumpUpload();
});
$('upload-cancel-btn').addEventListener('click', async () => {
  if (!activeUpload) return;
  activeUpload.cancelled = true;
  await apiFetch('/api/v1/uploads/' + activeUpload.id, { method: 'DELETE' });
  activeUpload = null;
  $('upload-progress-wrap').classList.add('hidden');
  $('upload-pause-btn').classList.add('hidden');
  $('upload-cancel-btn').classList.add('hidden');
  showFlash('Upload cancelled');
});
$('refresh-files-btn').addEventListener('click', loadFiles);
if ($('download-zip-btn')) $('download-zip-btn').addEventListener('click', downloadFolderZip);
if ($('upload-folder-btn') && $('folder-input')) {
  $('upload-folder-btn').addEventListener('click', () => $('folder-input').click());
  $('folder-input').addEventListener('change', (e) => uploadFolderFiles(e.target.files));
}
$('refresh-nodes-btn').addEventListener('click', loadMeshNodes);
$('pair-start-btn').addEventListener('click', startNodePairing);
$('pair-accept-btn').addEventListener('click', acceptNodePairing);
$('search-input').addEventListener('input', loadFiles);
$('create-link-btn').addEventListener('click', createShareLink);
$('close-share-btn').addEventListener('click', () => $('share-modal').classList.add('hidden'));
$('create-drop-btn').addEventListener('click', createDropSession);
$('guest-drop-btn').addEventListener('click', guestDropUpload);
if ($('clipboard-save-btn')) $('clipboard-save-btn').addEventListener('click', saveClipboard);
if ($('clipboard-clear-btn')) $('clipboard-clear-btn').addEventListener('click', clearClipboard);
if ($('clipboard-copy-btn')) {
  $('clipboard-copy-btn').addEventListener('click', async () => {
    if (navigator.clipboard && $('clipboard-text').value) {
      await navigator.clipboard.writeText($('clipboard-text').value).catch(() => {});
      showFlash('Copied to local device clipboard');
    }
  });
}
if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('/sw.js').catch(() => {});
}

syncAuthState();
