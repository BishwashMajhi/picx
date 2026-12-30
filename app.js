import { validatePin, createVault, wrapMasterKey, unwrapMasterKey, encryptBytes, decryptBytes, sha256Hex, shortHash, kindOf, filterSortItems, formatBytes, vaultStats, FREE_STORAGE_LIMIT_BYTES, storagePlan, planImports, isSupportedMedia, generateRecoveryCode, normalizeRecoveryCode, validRecoveryCode, hashAlbumPin, verifyAlbumPin, duplicateGroups, trashExpired, backupChecksum, verifyBackup, migrateRecord, shouldLockOnHide, autoLockDue, planGalleryDeletion } from './vault-core.js';

// PicX v1.2 — on-device encrypted photo & video locker. No cloud, no account.
// Vault data (encrypted originals + encrypted thumbnails + albums) in IndexedDB.
// Only non-sensitive settings (theme, auto-lock minutes) in localStorage.
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const uid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 10);

// ---------- settings / theme ----------
const settings = Object.assign({ theme: 'dark', autoLockSec: 0, accent: '#7c5cff', trashAuto30: false, layout: 'grid', galleryRemove: true },
  JSON.parse(localStorage.getItem('picx-settings') || '{}'));
// v1.2 migration: default auto-lock is exactly 0 seconds (immediate). Old
// autoLockMin/lockOnHide settings are replaced; 0 never means disabled.
if (settings.autoLockSec === undefined || settings.autoLockSec === null) settings.autoLockSec = 0;
delete settings.autoLockMin; delete settings.lockOnHide;
const saveSettings = () => localStorage.setItem('picx-settings', JSON.stringify(settings));
function applyTheme() {
  document.documentElement.dataset.theme = settings.theme;
  $('#themeBtn').textContent = settings.theme === 'dark' ? '☀️' : '🌙';
  $('#themeSel').value = settings.theme;
  document.documentElement.style.setProperty('--accent', settings.accent || '#7c5cff');
  const ac = $('#accentSel'); if (ac) ac.value = settings.accent || '#7c5cff';
}

// ---------- IndexedDB ----------
const dbP = new Promise((res, rej) => {
  const rq = indexedDB.open('picx-vault', 1);
  rq.onupgradeneeded = () => {
    const db = rq.result;
    db.createObjectStore('meta', { keyPath: 'key' });
    db.createObjectStore('items', { keyPath: 'id' });
    db.createObjectStore('albums', { keyPath: 'id' });
  };
  rq.onsuccess = () => res(rq.result);
  rq.onerror = () => rej(rq.error);
});
async function idb(store, mode, fn) {
  const db = await dbP;
  return new Promise((res, rej) => {
    const tx = db.transaction(store, mode);
    const rq = fn(tx.objectStore(store));
    tx.oncomplete = () => res(rq && rq.result);
    tx.onerror = () => rej(tx.error);
    if (rq) rq.onerror = () => rej(rq.error);
  });
}
const getMeta = () => idb('meta', 'readonly', (s) => s.get('vault'));
const getMetaKey = (k) => idb('meta', 'readonly', (s) => s.get(k));
const putMetaKey = (k, m) => idb('meta', 'readwrite', (s) => s.put({ key: k, ...m }));
const putMeta = (m) => idb('meta', 'readwrite', (s) => s.put({ key: 'vault', ...m }));
const allItems = () => idb('items', 'readonly', (s) => s.getAll());
const putItem = (it) => idb('items', 'readwrite', (s) => s.put(it));
const delItem = (id) => idb('items', 'readwrite', (s) => s.delete(id));
const allAlbums = () => idb('albums', 'readonly', (s) => s.getAll());
const putAlbum = (a) => idb('albums', 'readwrite', (s) => s.put(a));
const delAlbumRec = (id) => idb('albums', 'readwrite', (s) => s.delete(id));

// ---------- state ----------
let masterKey = null;          // live only while unlocked, never stored
let items = [];                // metadata + encrypted blobs (decrypted on demand)
let albums = [];
let currentView = 'home';
let openAlbumId = null;
const ui = { query: '', sort: 'newest', favoritesOnly: false, dateRange: 'all' };
let selectMode = false;
const selected = new Set();
const thumbUrls = new Map();   // id -> object URL of decrypted thumbnail
let lastActivity = Date.now();
let hiddenAt = null;
let activeVault = 'real';       // 'real' | 'decoy' (separate PIN, separate data)
let totalBytesAllVaults = 0;
const unlockedAlbums = new Set();
let showHiddenAlbums = false;
let suppressLockUntil = 0;      // file-picker / biometric prompt must not self-lock
const suppressLock = (ms=4000) => { suppressLockUntil = Date.now() + ms; };

let toastTimer;
function toast(msg) {
  const t = $('#toast'); t.textContent = msg; t.classList.add('show');
  clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove('show'), 3400);
}
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtDate = (ts) => new Date(ts).toLocaleString();
async function logSecurity(event) {
  try {
    const rec = (await getMetaKey('security')) || { attempts: [] };
    rec.attempts = [...(rec.attempts || []), { at: Date.now(), event }].slice(-100);
    await putMetaKey('security', rec);
  } catch (e) { /* log is best-effort, never blocks unlock */ }
}
async function renderSecurityLog() {
  const el = $('#securityLog'); if (!el) return;
  const rec = await getMetaKey('security');
  const list = (rec && rec.attempts) || [];
  el.innerHTML = list.length ? list.slice().reverse().map(a =>
    `${esc(fmtDate(a.at))} — ${esc(a.event)}`).join('<br>') : 'No activity recorded yet.';
}

// ---------- lock / unlock ----------
async function refreshLockScreen() {
  const meta = await getMeta();
  const setup = !meta;
  $('#lockMsg').textContent = setup
    ? 'Create a PIN (4–8 digits) or password (8–32 characters) for your new vault. You will get a recovery code — store it safely.'
    : 'Enter your PIN or password to unlock your vault.';
  $('#pinConfirm').hidden = !setup;
  $('#unlockBtn').textContent = setup ? 'Create vault' : 'Unlock';
  $('#pinInput').value = ''; $('#pinConfirm').value = ''; $('#pinError').textContent = '';
  const bio = $('#biometricBtn');
  if (bio) bio.hidden = !(window.PicXBridge && PicXBridge.isBiometricEnrolled && PicXBridge.isBiometricEnrolled());
  const fg = $('#forgotBtn'); if (fg) fg.hidden = setup;
  updateDots();
}
function updateDots() {
  $('#pinDots').textContent = '●'.repeat($('#pinInput').value.length);
}
async function tryUnlock() {
  const pin = $('#pinInput').value.trim();
  const v = validatePin(pin);
  if (!v.ok) { $('#pinError').textContent = v.error; return; }
  $('#unlockBtn').disabled = true;
  try {
    const meta = await getMeta();
    if (!meta) {
      if (pin !== $('#pinConfirm').value.trim()) {
        $('#pinError').textContent = 'PINs do not match. Try again.'; return;
      }
      const made = await createVault(pin);
      await putMeta(made.meta);
      masterKey = made.masterKey; activeVault = 'real';
      const code = generateRecoveryCode();
      await putMetaKey('recovery', await wrapMasterKey(normalizeRecoveryCode(code), masterKey));
      await logSecurity('Vault created');
      toast('Vault created 🔐');
      setTimeout(() => showModal('Save your recovery code',
        `<p class="note">Write this down and store it safely offline. It can reset a forgotten PIN. It will not be shown again.</p><p style="font-size:1.15rem;word-break:break-all"><b>${esc(code)}</b></p>`, 'I saved it'), 400);
    } else {
      try {
        masterKey = await unwrapMasterKey(pin, meta); activeVault = 'real';
      } catch (e1) {
        const decoy = await getMetaKey('decoy');
        if (!decoy) throw e1;
        masterKey = await unwrapMasterKey(pin, decoy); activeVault = 'decoy';
      }
      await logSecurity('Unlock succeeded');
    }
    if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
    await enterApp();
  } catch (e) {
    masterKey = null;
    await logSecurity('Failed unlock attempt');
    $('#pinError').textContent = e.message === 'Wrong PIN'
      ? 'Wrong PIN. Attempt recorded.' : 'Could not unlock: ' + e.message;
    $('#pinInput').value = ''; updateDots();
  } finally { $('#unlockBtn').disabled = false; }
}
async function tryRecoveryReset() {
  const code = $('#recoveryInput').value, newPin = $('#recoveryNewPin').value.trim();
  if (!validRecoveryCode(code)) { $('#pinError').textContent = 'Recovery code format is not valid.'; return; }
  const v = validatePin(newPin);
  if (!v.ok) { $('#pinError').textContent = v.error; return; }
  try {
    const rec = await getMetaKey('recovery');
    if (!rec) { $('#pinError').textContent = 'No recovery code was set up for this vault.'; return; }
    const key = await unwrapMasterKey(normalizeRecoveryCode(code), rec);
    await putMeta(await wrapMasterKey(newPin, key));
    masterKey = key; activeVault = 'real';
    await logSecurity('PIN reset with recovery code');
    toast('PIN reset ✅');
    await enterApp();
  } catch (e) {
    await logSecurity('Failed recovery attempt');
    $('#pinError').textContent = 'Recovery code is wrong. Attempt recorded.';
  }
}
function lock(reason) {
  if (!masterKey && $('#lockScreen') && !$('#lockScreen').hidden) return;
  saveVideoPosition(); masterKey = null; items = []; albums = []; selected.clear(); selectMode = false; unlockedAlbums.clear(); showHiddenAlbums = false;
  viewerList = []; $('#pinInput').value = ''; $('#pinConfirm').value = '';
  const vid = $('#viewerVideo'); if (vid) { vid.pause(); vid.removeAttribute('src'); }
  if (reason) toast(reason);
  for (const u of thumbUrls.values()) URL.revokeObjectURL(u);
  thumbUrls.clear();
  closeViewer();
  $('#appShell').hidden = true; $('#lockScreen').hidden = false;
  refreshLockScreen();
}
async function enterApp() {
  $('#lockScreen').hidden = true; $('#appShell').hidden = false;
  lastActivity = Date.now();
  await reloadData();
  if (settings.trashAuto30) {
    for (const i of items.filter(x => trashExpired(x))) { await delItem(i.id); }
    items = items.filter(x => !trashExpired(x));
  }
  renderSecurityLog(); renderDecoyState(); renderBiometricState();
  showView('home');
}
async function reloadData() {
  const allI = (await allItems()).map(migrateRecord);
  const allA = (await allAlbums()).map(migrateRecord);
  totalBytesAllVaults = allI.reduce((sum, i) => sum + (i.size || 0), 0);
  items = allI.filter(i => i.vaultId === activeVault);
  albums = allA.filter(a => a.vaultId === activeVault).sort((a, b) => a.createdAt - b.createdAt);
  renderAll();
}

// ---------- auto-lock: default 0 seconds = immediate ----------
// 0 means lock INSTANTLY on losing foreground (Home/switch/minimize/blur).
// It never means disabled. Only explicit -1 ("Never") disables auto-lock.
setInterval(() => {
  if (masterKey && autoLockDue(settings.autoLockSec, lastActivity)) { lock(); toast('Auto-locked 🔒'); }
}, 1000);
for (const ev of ['pointerdown', 'keydown', 'touchstart'])
  document.addEventListener(ev, () => { lastActivity = Date.now(); }, { passive: true });
function lockOnForegroundLoss() {
  if (!masterKey || Date.now() < suppressLockUntil) return;
  if (shouldLockOnHide(settings.autoLockSec)) lock();
  else hiddenAt = Date.now();
}
document.addEventListener('visibilitychange', () => {
  if (!masterKey) return;
  if (document.hidden) lockOnForegroundLoss();
  else {
    if (hiddenAt && settings.autoLockSec > 0 &&
        Date.now() - hiddenAt >= settings.autoLockSec * 1000) lock('Auto-locked 🔒');
    hiddenAt = null; lastActivity = Date.now();
  }
});
window.addEventListener('pagehide', lockOnForegroundLoss);
window.addEventListener('blur', lockOnForegroundLoss);

// ---------- navigation ----------
function showView(name) {
  currentView = name;
  for (const v of ['home', 'photos', 'videos', 'albums', 'settings', 'trash'])
    $('#view-' + v).hidden = v !== name;
  $$('#bottomNav button').forEach((b) => b.classList.toggle('on', b.dataset.view === name));
  if (name !== 'albums') { openAlbumId = null; }
  renderAll();
}

// ---------- thumbnails (separate small image, stored encrypted) ----------
async function makeThumbnail(file) {
  try {
    let bmp = null, w = 0, h = 0, draw = null;
    if (file.type.startsWith('image/')) {
      bmp = await createImageBitmap(file); w = bmp.width; h = bmp.height; draw = bmp;
    } else if (file.type.startsWith('video/')) {
      const url = URL.createObjectURL(file);
      const vid = document.createElement('video');
      vid.muted = true; vid.playsInline = true; vid.preload = 'metadata'; vid.src = url;
      await new Promise((res, rej) => { vid.onloadedmetadata = res; vid.onerror = rej; setTimeout(rej, 6000); });
      vid.currentTime = Math.min(0.5, (vid.duration || 1) / 2);
      await new Promise((res) => { vid.onseeked = res; setTimeout(res, 4000); });
      w = vid.videoWidth; h = vid.videoHeight; draw = vid;
      if (!w || !h) { URL.revokeObjectURL(url); return null; }
      const thumb = await canvasThumb(draw, w, h);
      URL.revokeObjectURL(url);
      return thumb;
    } else return null;
    return await canvasThumb(draw, w, h);
  } catch (e) { return null; } // grid falls back to an icon; original untouched
}
async function canvasThumb(src, w, h) {
  const scale = Math.min(1, 360 / Math.max(w, h));
  const c = document.createElement('canvas');
  c.width = Math.max(1, Math.round(w * scale)); c.height = Math.max(1, Math.round(h * scale));
  c.getContext('2d').drawImage(src, 0, 0, c.width, c.height);
  const blob = await new Promise((r) => c.toBlob(r, 'image/jpeg', 0.8));
  return blob ? blob.arrayBuffer() : null;
}
async function thumbUrl(item) {
  if (thumbUrls.has(item.id)) return thumbUrls.get(item.id);
  if (!item.thumbData) return null;
  try {
    const bytes = await decryptBytes(masterKey, item.thumbIv, item.thumbData);
    const url = URL.createObjectURL(new Blob([bytes], { type: 'image/jpeg' }));
    thumbUrls.set(item.id, url);
    return url;
  } catch (e) { return null; }
}

// ---------- import (original bytes, encrypted; never recompressed) ----------
async function importFiles(fileList, sourceUris = []) {
  const files = [...fileList].filter((f) => isSupportedMedia(f.type, f.name));
  if (!files.length) { toast('Choose image or video files.'); return; }
  const usedBefore = totalBytesAllVaults;
  const plan = planImports(usedBefore, files.map((f) => f.size));
  let done = 0, failed = 0, blocked = 0, duplicates = 0; const importResults = [];
  for (let fi = 0; fi < files.length; fi++) {
    const file = files[fi];
    if (!plan.results[fi].allowed) { blocked++; importResults.push({uri:sourceUris[fi],blocked:true}); continue; }
    toast(`Encrypting ${done + failed + 1}/${files.length}: ${file.name}`);
    try {
      const original = await file.arrayBuffer();
      const sha = await sha256Hex(original);
      if (items.some(i => !i.trashed && i.sha256 === sha)) { duplicates++; importResults.push({uri:sourceUris[fi],duplicate:true}); continue; }
      const [enc, thumb] = await Promise.all([
        encryptBytes(masterKey, original), makeThumbnail(file)]);
      const encThumb = thumb ? await encryptBytes(masterKey, thumb) : null;
      const item = {
        id: uid(), name: file.name, type: file.type, size: file.size,
        kind: kindOf(file.type, file.name), vaultId: activeVault, addedAt: Date.now(), fileDate: file.lastModified || Date.now(),
        favorite: false, albumId: openAlbumId || null, trashed: false, trashedAt: null,
        sha256: sha, iv: enc.iv, data: enc.data,
        thumbIv: encThumb ? encThumb.iv : null, thumbData: encThumb ? encThumb.data : null,
      };
      await putItem(item);
      // Verify decrypt + SHA-256 BEFORE any gallery deletion is requested.
      const check = await decryptOriginal(item);
      if (!check.verified) throw new Error('SHA-256 verification failed after import');
      items.push(item); totalBytesAllVaults += item.size; done++;
      importResults.push({ uri: sourceUris[fi], imported: true, verified: true });
    } catch (e) { failed++; importResults.push({uri:sourceUris[fi],failed:true}); }
  }
  renderAll();
  const deleteUris = planGalleryDeletion(importResults);
  if (deleteUris.length && settings.galleryRemove &&
      window.PicXBridge && PicXBridge.requestDeleteOriginals) {
    toast(`✅ ${done} verified in vault. Android will ask to remove ${deleteUris.length} original(s) from main gallery…`);
    suppressLock(120000);
    PicXBridge.requestDeleteOriginals(JSON.stringify(deleteUris));
  }
  if (blocked) {
    const sp = storagePlan(totalBytesAllVaults);
    toast(`⛔ ${blocked} file(s) not imported: Free plan limit is 10 GB (used ${formatBytes(sp.usedBytes)} of 10 GB, ${formatBytes(sp.remainingBytes)} left). More than 10 GB needs a subscription — checkout is not available yet, no charge. Existing files were not deleted. Imported ${done}.`);
    showView('settings');
  } else toast(failed
    ? `Imported ${done}, failed ${failed} (storage full?). Originals in your gallery are unchanged.`
    : `✅ ${done} item(s) encrypted into your vault.${duplicates ? ` ${duplicates} duplicate(s) skipped (same SHA-256).` : ''} Delete gallery originals yourself if you want them only here.`);
}

// ---------- decrypt + verify (view / download) ----------
async function decryptOriginal(item) {
  const bytes = await decryptBytes(masterKey, item.iv, item.data);
  const sha = await sha256Hex(bytes);
  return { bytes, verified: sha === item.sha256 };
}
async function downloadItem(item) {
  try {
    toast('Decrypting original…');
    const { bytes, verified } = await decryptOriginal(item);
    if (!verified) { toast('⚠️ SHA-256 mismatch — file may be corrupted. Download stopped.'); return; }
    const bridge = window.PicXBridge;
    if (bridge && typeof bridge.saveBase64 === 'function') {
      const b64 = bytesToBase64(new Uint8Array(bytes));
      const where = bridge.saveBase64(item.name, item.type || 'application/octet-stream', b64);
      toast(where ? `⬇ Saved original to ${where}` : 'Save failed in app shell.');
      return;
    }
    const url = URL.createObjectURL(new Blob([bytes], { type: item.type }));
    const a = document.createElement('a');
    a.href = url; a.download = item.name; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 8000);
    toast('⬇ Original downloaded (SHA-256 verified ✓)');
  } catch (e) { toast('Download failed: ' + e.message); }
}
function bytesToBase64(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i += 0x8000)
    s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
  return btoa(s);
}

// ---------- rendering ----------
function tileHtml(item) {
  const sel = selected.has(item.id);
  return `<button class="tile${sel ? ' selected' : ''}" data-id="${item.id}" aria-label="${esc(item.name)}">
    <span class="ph">${item.kind === 'video' ? '🎬' : '🖼'}</span>
    ${item.kind === 'video' ? '<span class="play">▶</span>' : ''}
    ${item.favorite ? '<span class="fav">♥</span>' : ''}
    ${selectMode ? `<span class="check">${sel ? '✓' : ''}</span>` : ''}
    <span class="meta">${esc(item.name)} · ${formatBytes(item.size)}</span></button>`;
}
async function fillGrid(el, list) {
  el.innerHTML = list.map(tileHtml).join('');
  for (const item of list) {
    const url = await thumbUrl(item);
    if (!url || !masterKey) continue;
    const tile = el.querySelector(`[data-id="${item.id}"]`);
    if (tile) {
      const img = document.createElement('img');
      img.src = url; img.alt = ''; img.loading = 'lazy';
      tile.insertBefore(img, tile.firstChild);
      const ph = tile.querySelector('.ph'); if (ph) ph.remove();
    }
  }
}
function renderAll() {
  if (!masterKey) return;
  const st = vaultStats(items);
  $('#statPhotos').textContent = st.photos;
  $('#statVideos').textContent = st.videos;
  $('#statFavs').textContent = st.favorites;
  $('#statAlbums').textContent = albums.length;
  $('#trashCount').textContent = st.trashed;
  const favs = filterSortItems(items, { sort: 'newest', favoritesOnly: true }).slice(0, 12);
  fillGrid($('#favGrid'), favs); $('#favEmpty').hidden = favs.length > 0;
  $$('.grid').forEach(g => g.classList.toggle('listMode', settings.layout === 'list'));
  const recent = filterSortItems(items, { sort: 'newest' }).slice(0, 12);
  fillGrid($('#recentGrid'), recent);
  $('#recentEmpty').hidden = recent.length > 0;

  const photos = filterSortItems(items, { ...ui, kind: 'photo' });
  fillGrid($('#photoGrid'), photos);
  $('#photoEmpty').hidden = photos.length > 0;
  const videos = filterSortItems(items, { ...ui, kind: 'video' });
  fillGrid($('#videoGrid'), videos);
  $('#videoEmpty').hidden = videos.length > 0;

  renderAlbums(); renderTrash(); renderStorage(st);
  $$('.bulkBar').forEach((b) => {
    b.hidden = !selectMode;
    b.querySelector('.bulkCount').textContent = `${selected.size} selected`;
  });
  $$('.selectToggle').forEach((b) => b.classList.toggle('on', selectMode));
}
async function renderStorage(st) {
  const sp = storagePlan(st.bytes);
  $('#storageBar').style.width = sp.percent + '%';
  let device = '';
  try {
    if (navigator.storage && navigator.storage.estimate) {
      const e = await navigator.storage.estimate();
      if (e.quota) device = ` Device/browser storage: about ${formatBytes(e.usage)} used of ${formatBytes(e.quota)} available.`;
    }
  } catch (e) { /* estimate unavailable */ }
  const text = `Free plan: ${formatBytes(sp.usedBytes)} used of 10 GB · ${formatBytes(sp.remainingBytes)} remaining` +
    (sp.overLimitBytes ? ` · ${formatBytes(sp.overLimitBytes)} over the free limit (existing files kept; new imports blocked until you free space or subscribe when checkout opens)` : '') + '.' + device;
  $('#storageText').textContent = text;
  $('#storageDetails').textContent = text +
    ' More than 10 GB requires a subscription. Subscription checkout is not available yet — no charge, and paid storage cannot be unlocked until a real payment provider is connected. No cloud storage is used; files stay on this device. Uninstalling or clearing app data deletes the vault — download originals to back up.';
  const planEl = $('#planText'); if (planEl) planEl.textContent = text;
}
function renderAlbums() {
  $('#albumListWrap').hidden = !!openAlbumId;
  $('#albumDetail').hidden = !openAlbumId;
  $('#albumEmpty').hidden = albums.length > 0;
  const visibleAlbums = albums.filter(a => showHiddenAlbums || !a.hidden);
  $('#albumEmpty').hidden = visibleAlbums.length > 0;
  $('#showHiddenBtn').textContent = showHiddenAlbums ? '🙈 Hide hidden albums' : '👁 Show hidden albums';
  $('#albumList').innerHTML = visibleAlbums.map((a) => {
    const n = items.filter((i) => !i.trashed && i.albumId === a.id).length;
    return `<div class="albumRow"><button class="grow" data-open-album="${a.id}" style="background:none;padding:0">
      <b>${a.lockHash ? '🔐' : '📁'} ${esc(a.name)}${a.hidden ? ' (hidden)' : ''}</b><small>${n} item(s)${a.lockHash ? ' · album PIN set' : ''}</small></button>
      <button class="smallBtn" data-lock-album="${a.id}">${a.lockHash ? 'PIN ✓' : 'Lock'}</button>
      <button class="smallBtn" data-hide-album="${a.id}">${a.hidden ? 'Unhide' : 'Hide'}</button>
      <button class="smallBtn" data-rename-album="${a.id}">Rename</button>
      <button class="smallBtn danger" data-delete-album="${a.id}">Delete</button></div>`;
  }).join('');
  if (openAlbumId) {
    const a = albums.find((x) => x.id === openAlbumId);
    $('#albumTitle').textContent = '📁 ' + (a ? a.name : '');
    const list = filterSortItems(items, { sort: ui.sort, albumId: openAlbumId });
    fillGrid($('#albumGrid'), list);
    $('#albumDetailEmpty').hidden = list.length > 0;
  }
}
async function renderTrash() {
  const list = filterSortItems(items, { trashed: true, sort: 'newest' });
  $('#trashEmpty').hidden = list.length > 0;
  $('#trashList').innerHTML = list.map((i) => `<div class="trashRow">
    <span class="ph" style="font-size:1.6rem">${i.kind === 'video' ? '🎬' : '🖼'}</span>
    <div class="grow"><b>${esc(i.name)}</b>
    <small>${formatBytes(i.size)} · trashed ${i.trashedAt ? fmtDate(i.trashedAt) : ''}</small></div>
    <button class="smallBtn" data-restore="${i.id}">Restore</button>
    <button class="smallBtn danger" data-purge="${i.id}">Delete forever</button></div>`).join('');
}

// ---------- modal helper ----------
let modalResolve = null;
function showModal(title, bodyHtml, okText = 'OK') {
  $('#modalTitle').textContent = title;
  $('#modalBody').innerHTML = bodyHtml;
  $('#modalOk').textContent = okText;
  $('#modal').hidden = false;
  return new Promise((res) => { modalResolve = res; });
}
function closeModal(val) { $('#modal').hidden = true; if (modalResolve) modalResolve(val); modalResolve = null; }
async function promptText(title, initial = '') {
  const p = showModal(title, `<input id="modalInput" type="text" maxlength="60" value="${esc(initial)}">`, 'Save');
  setTimeout(() => $('#modalInput').focus(), 50);
  const ok = await p;
  return ok ? $('#modalInput').value.trim() : null;
}
const confirmModal = (title, text, okText = 'Yes') =>
  showModal(title, `<p class="note">${esc(text)}</p>`, okText);
async function pickAlbum() {
  const opts = [{ id: null, name: 'No album' }, ...albums];
  const p = showModal('Move to album',
    opts.map((a) => `<button class="albumPick" data-pick-album="${a.id || ''}">📁 ${esc(a.name)}</button>`).join('') +
    '<button class="albumPick" data-pick-album="__new">➕ New album…</button>', 'Cancel');
  $('#modalCancel').hidden = true;
  const picked = await new Promise((res) => {
    $$('#modalBody [data-pick-album]').forEach((b) => b.onclick = () => res(b.dataset.pickAlbum));
    p.then(() => res(undefined));
  });
  $('#modalCancel').hidden = false;
  closeModal(false);
  if (picked === undefined) return undefined;
  if (picked === '__new') {
    const name = await promptText('New album name');
    if (!name) return undefined;
    const a = { id: uid(), name, createdAt: Date.now(), vaultId: activeVault, hidden: false, lockHash: null };
    await putAlbum(a); albums.push(a);
    return a.id;
  }
  return picked || null;
}

// ---------- viewer ----------
let viewerList = [], viewerIdx = 0, viewerUrl = null, slideshowTimer = null;
let zoom = 1, panX = 0, panY = 0;
function applyTransform() {
  $('#viewerImg').style.transform = `translate(${panX}px,${panY}px) scale(${zoom})`;
}
function stopSlideshow() {
  if (slideshowTimer) { clearInterval(slideshowTimer); slideshowTimer = null; }
  $('#vSlideshow').textContent = '▶ Slideshow';
}
async function openViewer(list, idx) {
  viewerList = list; viewerIdx = idx;
  $('#viewer').hidden = false;
  await showViewerItem();
}
async function showViewerItem() {
  const item = viewerList[viewerIdx];
  if (!item) { closeViewer(); return; }
  zoom = 1; panX = 0; panY = 0; applyTransform();
  $('#viewerInfo').hidden = true;
  $('#viewerTitle').textContent = `${item.name} (${viewerIdx + 1}/${viewerList.length})`;
  $('#vFav').textContent = item.favorite ? '♥ Favorited' : '♡ Favorite';
  const badge = $('#viewerVerified');
  badge.textContent = 'Decrypting…'; badge.classList.remove('bad');
  const img = $('#viewerImg'), vid = $('#viewerVideo');
  img.hidden = true; vid.hidden = true; vid.pause(); vid.removeAttribute('src');
  if (viewerUrl) { URL.revokeObjectURL(viewerUrl); viewerUrl = null; }
  try {
    const { bytes, verified } = await decryptOriginal(item);
    badge.textContent = verified ? '✓ SHA-256 verified' : '⚠️ SHA-256 mismatch';
    badge.classList.toggle('bad', !verified);
    viewerUrl = URL.createObjectURL(new Blob([bytes], { type: item.type }));
    if (item.kind === 'video') {
      vid.src = viewerUrl; vid.hidden = false;
      vid.playbackRate = Number($('#vSpeed').value || 1);
      const saved = Number(localStorage.getItem('picx-pos-' + item.id) || 0);
      if (saved > 2) vid.addEventListener('loadedmetadata', () => {
        if (saved < vid.duration - 2) vid.currentTime = saved;
      }, { once: true });
    }
    else { img.src = viewerUrl; img.hidden = false; }
    const isImg = item.kind === 'photo';
    for (const id of ['vZoomIn', 'vZoomOut', 'vZoomReset', 'vSlideshow'])
      $('#' + id).style.display = isImg ? '' : 'none';
    $('#vSpeed').hidden = isImg;
  } catch (e) {
    badge.textContent = '⚠️ Decrypt failed'; badge.classList.add('bad');
    toast('Could not decrypt: ' + e.message);
  }
}
function saveVideoPosition() {
  const vid = $('#viewerVideo'), i = viewerItem();
  if (vid && i && i.kind === 'video' && vid.currentTime > 0)
    try { localStorage.setItem('picx-pos-' + i.id, String(vid.currentTime)); } catch (e) {}
}
function closeViewer() {
  saveVideoPosition();
  stopSlideshow();
  const vid = $('#viewerVideo'); vid.pause(); vid.removeAttribute('src');
  if (viewerUrl) { URL.revokeObjectURL(viewerUrl); viewerUrl = null; }
  $('#viewer').hidden = true;
}
const viewerItem = () => viewerList[viewerIdx];
async function stepViewer(dir) {
  if (!viewerList.length) return;
  saveVideoPosition();
  viewerIdx = (viewerIdx + dir + viewerList.length) % viewerList.length;
  await showViewerItem();
}

// ---------- item actions ----------
async function updateItem(item, patch) {
  Object.assign(item, patch);
  await putItem(item);
  renderAll();
}
async function bulkAction(action) {
  const chosen = items.filter((i) => selected.has(i.id));
  if (action === 'cancel') { selectMode = false; selected.clear(); renderAll(); return; }
  if (!chosen.length) { toast('Select at least one item.'); return; }
  if (action === 'favorite') {
    const target = !chosen.every((i) => i.favorite);
    for (const i of chosen) { i.favorite = target; await putItem(i); }
    toast(target ? '♥ Added to favorites' : 'Removed from favorites');
  } else if (action === 'trash') {
    if (!await confirmModal('Move to trash?', `${chosen.length} item(s) will move to trash. You can restore them there.`, 'Move to trash')) return;
    for (const i of chosen) { i.trashed = true; i.trashedAt = Date.now(); await putItem(i); }
    toast('Moved to trash 🗑');
  } else if (action === 'copy') {
    for (const i of chosen) {
      const copy = { ...i, id: uid(), name: i.name.replace(/(\.[^.]+)?$/, ' copy$1'), addedAt: Date.now() };
      await putItem(copy); items.push(copy); totalBytesAllVaults += copy.size;
    }
    toast(`Copied ${chosen.length} item(s) ⧉`);
  } else if (action === 'album') {
    const albumId = await pickAlbum();
    if (albumId === undefined) return;
    for (const i of chosen) { i.albumId = albumId; await putItem(i); }
    toast('Moved to album 📁');
  }
  selectMode = false; selected.clear(); renderAll();
}
function gridClickHandler(listFn) {
  return async (e) => {
    const tile = e.target.closest('.tile');
    if (!tile) return;
    const item = items.find((i) => i.id === tile.dataset.id);
    if (!item) return;
    if (selectMode) {
      selected.has(item.id) ? selected.delete(item.id) : selected.add(item.id);
      renderAll(); return;
    }
    const list = listFn();
    openViewer(list, Math.max(0, list.findIndex((i) => i.id === item.id)));
  };
}


// ---------- decoy / recovery / biometric / backup / duplicates ----------
async function renderDecoyState() {
  const decoy = await getMetaKey('decoy');
  const el = $('#decoyText'), rm = $('#decoyRemoveBtn');
  if (el) el.textContent = decoy
    ? 'Decoy vault is ON. Entering the decoy PIN at the lock screen opens the separate decoy vault. Your real vault stays hidden.'
    : 'A separate fake PIN opens a separate empty-looking vault with its own photos/videos. Your real vault stays hidden.';
  if (rm) rm.hidden = !decoy || activeVault !== 'real';
}
function renderBiometricState() {
  const el = $('#biometricText'), btn = $('#biometricToggleBtn');
  if (!el || !btn) return;
  const bridge = window.PicXBridge;
  if (!bridge || !bridge.isBiometricAvailable) {
    el.textContent = 'Biometric unlock is available only in the Android APK on a device with fingerprint/face enrolled. In the browser, use PIN/password.';
    btn.hidden = true; return;
  }
  const avail = bridge.isBiometricAvailable();
  const enrolled = bridge.isBiometricEnrolled && bridge.isBiometricEnrolled();
  el.textContent = !avail
    ? 'No fingerprint/face is enrolled on this device, or biometrics are unavailable. PIN/password only.'
    : enrolled ? 'Fingerprint / face unlock is ON for this vault (Android Keystore).'
    : 'Fingerprint / face unlock is available on this device but not enabled for PicX yet.';
  btn.hidden = !avail;
  btn.textContent = enrolled ? 'Disable fingerprint / face unlock' : 'Enable fingerprint / face unlock';
}
window.__picxBiometricResult = async (b64) => {
  suppressLock(1500);
  if (!b64) { $('#pinError').textContent = 'Biometric unlock cancelled or failed. Use PIN.'; return; }
  try {
    const raw = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
    masterKey = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    activeVault = 'real';
    await logSecurity('Biometric unlock succeeded');
    await enterApp();
  } catch (e) { $('#pinError').textContent = 'Biometric unlock failed. Use PIN.'; }
};
window.__picxNativeImport = async (json) => {
  suppressLock(1500);
  try {
    const arr = JSON.parse(json);
    if (!arr.length) { toast('No files selected.'); return; }
    toast(`Importing ${arr.length} file(s) into vault…`);
    const files = [], uris = [];
    for (const f of arr) {
      const bytes = Uint8Array.from(atob(f.dataB64), c => c.charCodeAt(0));
      files.push(new File([bytes], f.name, { type: f.type || '', lastModified: f.lastModified || Date.now() }));
      uris.push(f.uri);
    }
    await importFiles(files, uris);
  } catch (e) { toast('Native import failed: ' + e.message + ' Gallery originals kept.'); }
};
window.__picxDeleteResult = (status, count) => {
  suppressLock(1500);
  if (status === 'deleted') { toast(`🗑 Removed ${count} original(s) from main gallery. Copies are safe in PicX.`); logSecurity('Gallery originals removed after verified import'); }
  else if (status === 'denied') { toast('Gallery removal denied — originals kept in main gallery. Vault copies are safe.'); logSecurity('Gallery removal denied by user'); }
  else toast('Gallery removal not completed — originals kept.');
};
const bufToB64 = (buf) => bytesToBase64(new Uint8Array(buf));
const b64ToBuf = (b64) => Uint8Array.from(atob(b64), c => c.charCodeAt(0)).buffer;
async function exportBackup() {
  const meta = activeVault === 'real' ? await getMeta() : await getMetaKey('decoy');
  const payloadObj = {
    version: '1.2', vault: activeVault, exportedAt: Date.now(),
    meta: { salt: bufToB64(meta.salt), wrapIv: bufToB64(meta.wrapIv), wrapped: bufToB64(meta.wrapped), iterations: meta.iterations },
    albums: albums.map(a => ({ ...a })),
    items: items.map(i => ({ ...i, iv: bufToB64(i.iv), data: bufToB64(i.data),
      thumbIv: i.thumbIv ? bufToB64(i.thumbIv) : null,
      thumbData: i.thumbData ? bufToB64(i.thumbData) : null })),
  };
  const payload = JSON.stringify(payloadObj);
  const backup = { app: 'PicX', kind: 'encrypted-backup', payload, checksum: await backupChecksum(payload) };
  const text = JSON.stringify(backup);
  const name = `picx-backup-${new Date().toISOString().slice(0,10)}.picxbackup`;
  suppressLock(30000);
  if (window.PicXBridge && PicXBridge.saveBase64) {
    const where = PicXBridge.saveBase64(name, 'application/json', btoa(unescape(encodeURIComponent(text))));
    toast(where ? `⬇ Backup saved to ${where}` : 'Backup save failed.');
  } else {
    const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
    const a = document.createElement('a'); a.href = url; a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 8000);
    toast('⬇ Encrypted backup downloaded. Keep it safe — PIN still required to restore.');
  }
}
async function importBackupFile(file) {
  const msg = $('#backupMsg');
  try {
    const backup = JSON.parse(await file.text());
    const check = await verifyBackup(backup);
    if (!check.ok) { msg.textContent = '⚠️ ' + check.error; return; }
    const data = JSON.parse(backup.payload);
    const pin = await promptText('Enter the PIN/password of this backup');
    if (!pin) return;
    const meta = { salt: b64ToBuf(data.meta.salt), wrapIv: b64ToBuf(data.meta.wrapIv),
      wrapped: b64ToBuf(data.meta.wrapped), iterations: data.meta.iterations };
    await unwrapMasterKey(pin, meta); // verify before touching current vault
    if (!await confirmModal('Restore backup?',
      `This replaces the current ${activeVault} vault with ${data.items.length} item(s) from the backup. Current ${activeVault} files not in the backup will be removed. Other vault is untouched.`, 'Restore')) return;
    for (const i of items) await delItem(i.id);
    for (const a of albums) await delAlbumRec(a.id);
    if (activeVault === 'real') await putMeta(meta); else await putMetaKey('decoy', meta);
    for (const a of data.albums) await putAlbum({ ...a, vaultId: activeVault });
    for (const i of data.items) await putItem({ ...i, vaultId: activeVault,
      iv: b64ToBuf(i.iv), data: b64ToBuf(i.data),
      thumbIv: i.thumbIv ? b64ToBuf(i.thumbIv) : null,
      thumbData: i.thumbData ? b64ToBuf(i.thumbData) : null });
    await logSecurity('Backup restored');
    msg.textContent = '✅ Backup verified (SHA-256) and restored. Lock and unlock with the backup PIN.';
    toast('Backup restored ✅ Locking…');
    setTimeout(() => lock(), 1200);
  } catch (e) {
    msg.textContent = e.message === 'Wrong PIN'
      ? '⚠️ Backup PIN is wrong. Nothing was changed.'
      : '⚠️ Restore failed: ' + e.message + ' Nothing was changed before verification.';
  }
}
function wireSecurity() {
  $('#forgotBtn').onclick = () => { $('#recoveryBox').hidden = !$('#recoveryBox').hidden; };
  $('#recoveryBtn').onclick = tryRecoveryReset;
  const bio = $('#biometricBtn');
  if (bio) bio.onclick = () => { suppressLock(60000); PicXBridge.authenticateBiometric(); };
  $('#dupBtn').onclick = () => {
    const groups = duplicateGroups(items, activeVault);
    $('#dupText').textContent = groups.length
      ? `${groups.length} duplicate group(s): ` + groups.map(g => g.map(i => i.name).join(' = ')).join(' · ')
      : 'No duplicates found (checked by SHA-256).';
  };
  $('#genRecoveryBtn').onclick = async () => {
    if (activeVault !== 'real') { toast('Recovery code is for the real vault only.'); return; }
    try {
      await unwrapMasterKey($('#recoveryPinCheck').value.trim(), await getMeta());
      const code = generateRecoveryCode();
      await putMetaKey('recovery', await wrapMasterKey(normalizeRecoveryCode(code), masterKey));
      $('#recoveryPinCheck').value = '';
      $('#recoveryCodeOut').innerHTML = `New recovery code (shown once, store safely): <b>${esc(code)}</b>`;
      await logSecurity('Recovery code regenerated');
    } catch (e) { $('#recoveryCodeOut').textContent = 'PIN is wrong. No code generated.'; }
  };
  $('#decoyBtn').onclick = async () => {
    if (activeVault !== 'real') { toast('Set the decoy PIN from the real vault.'); return; }
    const pin = $('#decoyPin').value.trim();
    if (!/^\d{4,8}$/.test(pin)) { toast('Decoy PIN must be 4-8 digits.'); return; }
    if (pin !== $('#decoyPin2').value.trim()) { toast('Decoy PINs do not match.'); return; }
    try { await unwrapMasterKey(pin, await getMeta()); toast('Decoy PIN must be different from your real PIN.'); return; }
    catch (e) { /* different: good */ }
    const existing = await getMetaKey('decoy');
    if (existing) {
      try {
        const k = await unwrapMasterKey(pin, existing);
        await putMetaKey('decoy', await wrapMasterKey(pin, k));
      } catch (e) {
        if (!await confirmModal('Replace decoy PIN?', 'A decoy vault already exists. Replacing its PIN with a new key makes existing decoy files unreadable.', 'Replace')) return;
        const made = await createVault(pin); await putMetaKey('decoy', made.meta);
      }
    } else {
      const made = await createVault(pin); await putMetaKey('decoy', made.meta);
    }
    $('#decoyPin').value = $('#decoyPin2').value = '';
    await logSecurity('Decoy vault PIN set');
    renderDecoyState(); toast('Decoy vault ready 🎭 Lock, then enter decoy PIN to open it.');
  };
  $('#decoyRemoveBtn').onclick = async () => {
    if (!await confirmModal('Remove decoy PIN?', 'Decoy files stay stored but cannot be opened until a decoy PIN is set again with the same key — in practice, treat them as locked away.', 'Remove')) return;
    await idb('meta', 'readwrite', (s) => s.delete('decoy'));
    renderDecoyState(); toast('Decoy PIN removed');
  };
  $('#clearLogBtn').onclick = async () => {
    await putMetaKey('security', { attempts: [] }); renderSecurityLog(); toast('Security history cleared');
  };
  $('#biometricToggleBtn').onclick = async () => {
    const bridge = window.PicXBridge;
    if (!bridge) return;
    if (bridge.isBiometricEnrolled()) {
      bridge.clearBiometric(); renderBiometricState(); toast('Biometric unlock disabled');
      return;
    }
    if (activeVault !== 'real') { toast('Enable biometrics from the real vault.'); return; }
    const raw = await crypto.subtle.exportKey('raw', masterKey);
    suppressLock(60000);
    const ok = bridge.enrollBiometric(bytesToBase64(new Uint8Array(raw)));
    renderBiometricState();
    toast(ok ? 'Fingerprint / face unlock enabled 👆' : 'Could not enable biometrics on this device.');
    if (ok) logSecurity('Biometric unlock enabled');
  };
  $('#backupExportBtn').onclick = exportBackup;
  $('#backupImportBtn').onclick = () => { suppressLock(120000); $('#backupInput').click(); };
  $('#backupInput').addEventListener('change', (e) => {
    suppressLock(1500);
    if (e.target.files[0]) importBackupFile(e.target.files[0]);
    e.target.value = '';
  });
}

// ---------- wiring ----------
function wire() {
  $('#pinInput').addEventListener('input', updateDots);
  $('#pinInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') tryUnlock(); });
  $('#pinConfirm').addEventListener('keydown', (e) => { if (e.key === 'Enter') tryUnlock(); });
  $('#unlockBtn').onclick = tryUnlock;
  $$('#bottomNav button').forEach((b) => b.onclick = () => showView(b.dataset.view));
  $('#themeBtn').onclick = () => {
    settings.theme = settings.theme === 'dark' ? 'light' : 'dark';
    saveSettings(); applyTheme();
  };
  $('#lockNowBtn').onclick = () => lock('Locked 🔒 Enter PIN to reopen.');
  const lnh=$('#lockNowBtnHome'); if(lnh) lnh.onclick=()=>lock('Locked 🔒 Enter PIN to reopen.');
  $('#lockNowBtn2').onclick = () => lock('Locked 🔒 Enter PIN to reopen.');
  const openPicker = () => {
    suppressLock(120000);
    if (settings.galleryRemove && window.PicXBridge && PicXBridge.startNativeImport) {
      PicXBridge.startNativeImport();
    } else $('#fileInput').click();
  };
  $('#importBtnHome').onclick = openPicker;
  $$('.importBtn').forEach((b) => b.onclick = openPicker);
  $('#fileInput').addEventListener('change', (e) => {
    suppressLock(1500); importFiles(e.target.files); e.target.value = '';
  });
  window.addEventListener('focus', () => { if (Date.now() < suppressLockUntil) suppressLock(800); });
  $('#trashBtnHome').onclick = () => showView('trash');
  $('#trashBtnSettings').onclick = () => showView('trash');
  $('#trashBackBtn').onclick = () => showView('home');

  // toolbar (photos + videos share ui state)
  $$('.searchBox').forEach((el) => el.addEventListener('input', () => {
    ui.query = el.value;
    $$('.searchBox').forEach((o) => { if (o !== el) o.value = el.value; });
    renderAll();
  }));
  $$('.sortSel').forEach((el) => el.addEventListener('change', () => {
    ui.sort = el.value;
    $$('.sortSel').forEach((o) => o.value = el.value);
    renderAll();
  }));
  $$('.favToggle').forEach((el) => el.onclick = () => {
    ui.favoritesOnly = !ui.favoritesOnly;
    $$('.favToggle').forEach((o) => { o.classList.toggle('on', ui.favoritesOnly); o.setAttribute('aria-pressed', ui.favoritesOnly); });
    renderAll();
  });
  $$('.dateSel').forEach((el) => el.onchange = () => {
    ui.dateRange = el.value;
    $$('.dateSel').forEach((o) => o.value = el.value);
    renderAll();
  });
  $$('.layoutToggle').forEach((el) => el.onclick = () => {
    settings.layout = settings.layout === 'list' ? 'grid' : 'list';
    saveSettings();
    $$('.layoutToggle').forEach((o) => o.textContent = settings.layout === 'list' ? '▦ Grid' : '☰ List');
    renderAll();
  });
  $$('.layoutToggle').forEach((o) => o.textContent = settings.layout === 'list' ? '▦ Grid' : '☰ List');
  $$('.selectToggle').forEach((el) => el.onclick = () => {
    selectMode = !selectMode; if (!selectMode) selected.clear(); renderAll();
  });
  $$('.bulkBar [data-bulk]').forEach((b) => b.onclick = () => bulkAction(b.dataset.bulk));

  $('#favGrid').onclick = gridClickHandler(() => filterSortItems(items, { sort: 'newest', favoritesOnly: true }).slice(0, 12));
  $('#recentGrid').onclick = gridClickHandler(() => filterSortItems(items, { sort: 'newest' }).slice(0, 12));
  $('#photoGrid').onclick = gridClickHandler(() => filterSortItems(items, { ...ui, kind: 'photo' }));
  $('#videoGrid').onclick = gridClickHandler(() => filterSortItems(items, { ...ui, kind: 'video' }));
  $('#albumGrid').onclick = gridClickHandler(() => filterSortItems(items, { sort: ui.sort, albumId: openAlbumId }));

  // albums
  $('#newAlbumBtn').onclick = async () => {
    const name = await promptText('New album name');
    if (!name) return;
    const a = { id: uid(), name, createdAt: Date.now(), vaultId: activeVault, hidden: false, lockHash: null };
    await putAlbum(a); albums.push(a); renderAll(); toast('Album created 📁');
  };
  $('#albumBackBtn').onclick = () => { openAlbumId = null; renderAll(); };
  $('#showHiddenBtn').onclick = () => { showHiddenAlbums = !showHiddenAlbums; renderAll(); };
  $('#albumList').onclick = async (e) => {
    const open = e.target.closest('[data-open-album]');
    const ren = e.target.closest('[data-rename-album]');
    const del = e.target.closest('[data-delete-album]');
    const lockA = e.target.closest('[data-lock-album]');
    const hideA = e.target.closest('[data-hide-album]');
    if (hideA) {
      const a = albums.find((x) => x.id === hideA.dataset.hideAlbum);
      a.hidden = !a.hidden; await putAlbum(a); renderAll();
      toast(a.hidden ? 'Album hidden 🙈' : 'Album visible 👁');
    }
    if (lockA) {
      const a = albums.find((x) => x.id === lockA.dataset.lockAlbum);
      if (a.lockHash) {
        if (await confirmModal('Remove album PIN?', `Album "${a.name}" will open without its own PIN (vault PIN still required).`, 'Remove PIN')) {
          a.lockHash = null; a.lockSalt = null; unlockedAlbums.delete(a.id);
          await putAlbum(a); renderAll(); toast('Album PIN removed');
        }
      } else {
        const pin = await promptText('Set album PIN (4-8 digits)');
        if (pin && /^\d{4,8}$/.test(pin)) {
          const h = await hashAlbumPin(pin);
          a.lockSalt = h.salt; a.lockHash = h.hash; unlockedAlbums.add(a.id);
          await putAlbum(a); renderAll(); toast('Album PIN set 🔐');
        } else if (pin) toast('Album PIN must be 4-8 digits.');
      }
    }
    if (open) {
      const a = albums.find((x) => x.id === open.dataset.openAlbum);
      if (a && a.lockHash && !unlockedAlbums.has(a.id)) {
        const pin = await promptText('Enter album PIN');
        if (!pin || !(await verifyAlbumPin(pin, { salt: a.lockSalt, hash: a.lockHash }))) {
          toast('Wrong album PIN 🔐'); return;
        }
        unlockedAlbums.add(a.id);
      }
      openAlbumId = open.dataset.openAlbum; renderAll();
    }
    if (ren) {
      const a = albums.find((x) => x.id === ren.dataset.renameAlbum);
      const name = await promptText('Rename album', a.name);
      if (name) { a.name = name; await putAlbum(a); renderAll(); }
    }
    if (del) {
      const a = albums.find((x) => x.id === del.dataset.deleteAlbum);
      if (!await confirmModal('Delete album?', `Album "${a.name}" will be deleted. Its photos/videos stay in your vault (not deleted).`, 'Delete album')) return;
      for (const i of items.filter((x) => x.albumId === a.id)) { i.albumId = null; await putItem(i); }
      await delAlbumRec(a.id);
      albums = albums.filter((x) => x.id !== a.id);
      renderAll(); toast('Album deleted (items kept)');
    }
  };

  // trash
  $('#trashList').onclick = async (e) => {
    const res = e.target.closest('[data-restore]');
    const purge = e.target.closest('[data-purge]');
    if (res) {
      const i = items.find((x) => x.id === res.dataset.restore);
      await updateItem(i, { trashed: false, trashedAt: null });
      toast('Restored ✅');
    }
    if (purge) {
      const i = items.find((x) => x.id === purge.dataset.purge);
      if (!await confirmModal('Delete forever?', `"${i.name}" will be permanently deleted from this device. This cannot be undone.`, 'Delete forever')) return;
      await delItem(i.id);
      items = items.filter((x) => x.id !== i.id);
      if (thumbUrls.has(i.id)) { URL.revokeObjectURL(thumbUrls.get(i.id)); thumbUrls.delete(i.id); }
      renderAll(); toast('Deleted forever');
    }
  };

  // settings
  $('#autoLockSel').value = String(settings.autoLockSec);
  $('#autoLockSel').onchange = (e) => {
    settings.autoLockSec = Number(e.target.value); saveSettings(); lastActivity = Date.now();
    toast(settings.autoLockSec === 0 ? 'Auto-lock: 0 seconds — immediate 🔒'
      : settings.autoLockSec < 0 ? 'Auto-lock: Never (not recommended)'
      : `Auto-lock after ${settings.autoLockSec} seconds`);
  };
  $('#galleryRemoveSel').value = settings.galleryRemove ? '1' : '0';
  $('#galleryRemoveSel').onchange = (e) => {
    settings.galleryRemove = e.target.value === '1'; saveSettings();
    toast(settings.galleryRemove ? 'Gallery removal after verified import: ON (APK)' : 'Gallery removal: OFF');
  };
  if (!(window.PicXBridge && PicXBridge.startNativeImport))
    $('#galleryRemoveText').textContent += ' You are in the browser/PWA now, so gallery originals cannot be deleted here — install/open the PicX APK for automatic removal.';
  $('#accentSel').onchange = (e) => { settings.accent = e.target.value; saveSettings(); applyTheme(); };
  $('#trashAutoSel').value = settings.trashAuto30 ? '1' : '0';
  $('#trashAutoSel').onchange = (e) => {
    settings.trashAuto30 = e.target.value === '1'; saveSettings();
    toast(settings.trashAuto30 ? 'Trash auto-delete after 30 days: ON' : 'Trash auto-delete: OFF');
  };
  $('#themeSel').onchange = (e) => { settings.theme = e.target.value; saveSettings(); applyTheme(); };
  $('#changePinBtn').onclick = async () => {
    const msg = $('#changePinMsg');
    const oldPin = $('#oldPin').value.trim(), newPin = $('#newPin').value.trim();
    const v = validatePin(newPin);
    if (!v.ok) { msg.textContent = v.error; return; }
    if (newPin !== $('#newPin2').value.trim()) { msg.textContent = 'New PINs do not match.'; return; }
    try {
      const meta = await getMeta();
      await unwrapMasterKey(oldPin, meta); // verify old PIN (throws if wrong)
      await putMeta(await wrapMasterKey(newPin, masterKey)); // same master key, new wrap
      $('#oldPin').value = $('#newPin').value = $('#newPin2').value = '';
      msg.textContent = '✅ PIN changed. Your vault files were not re-encrypted or moved.';
      toast('PIN changed 🔑');
    } catch (e) {
      msg.textContent = e.message === 'Wrong PIN' ? 'Current PIN is wrong.' : 'Failed: ' + e.message;
    }
  };

  // modal buttons
  $('#modalOk').onclick = () => closeModal(true);
  $('#modalCancel').onclick = () => closeModal(false);

  // viewer controls
  $('#viewerClose').onclick = closeViewer;
  $('#viewerPrev').onclick = () => stepViewer(-1);
  $('#viewerNext').onclick = () => stepViewer(1);
  $('#vZoomIn').onclick = () => { zoom = Math.min(5, zoom * 1.3); applyTransform(); };
  $('#vZoomOut').onclick = () => { zoom = Math.max(1, zoom / 1.3); if (zoom === 1) { panX = panY = 0; } applyTransform(); };
  $('#vZoomReset').onclick = () => { zoom = 1; panX = panY = 0; applyTransform(); };
  $('#vSlideshow').onclick = () => {
    if (slideshowTimer) { stopSlideshow(); return; }
    $('#vSlideshow').textContent = '⏸ Pause';
    slideshowTimer = setInterval(async () => {
      // advance to next photo (skip videos in slideshow)
      let n = viewerIdx;
      for (let k = 0; k < viewerList.length; k++) {
        n = (n + 1) % viewerList.length;
        if (viewerList[n].kind === 'photo') break;
      }
      viewerIdx = n; await showViewerItem();
      $('#vSlideshow').textContent = '⏸ Pause';
    }, 3000);
  };
  $('#vFav').onclick = async () => {
    const i = viewerItem(); if (!i) return;
    await updateItem(i, { favorite: !i.favorite });
    $('#vFav').textContent = i.favorite ? '♥ Favorited' : '♡ Favorite';
  };
  $('#vDownload').onclick = () => { const i = viewerItem(); if (i) downloadItem(i); };
  $('#vAlbum').onclick = async () => {
    const i = viewerItem(); if (!i) return;
    const albumId = await pickAlbum();
    if (albumId === undefined) return;
    await updateItem(i, { albumId }); toast('Moved to album 📁');
  };
  $('#vRename').onclick = async () => {
    const i = viewerItem(); if (!i) return;
    const name = await promptText('Rename file', i.name);
    if (name) { await updateItem(i, { name }); $('#viewerTitle').textContent = name; toast('Renamed ✏'); }
  };
  $('#vCopy').onclick = async () => {
    const i = viewerItem(); if (!i) return;
    const copy = { ...i, id: uid(), name: i.name.replace(/(\.[^.]+)?$/, ' copy$1'), addedAt: Date.now() };
    await putItem(copy); items.push(copy); totalBytesAllVaults += copy.size;
    renderAll(); toast('Copied ⧉');
  };
  $('#vSpeed').onchange = (e) => { $('#viewerVideo').playbackRate = Number(e.target.value); };
  $('#vFullscreen').onclick = async () => {
    try {
      const el = $('#viewer');
      if (document.fullscreenElement) await document.exitFullscreen();
      else await el.requestFullscreen();
      if (screen.orientation && screen.orientation.lock)
        screen.orientation.lock('landscape').catch(() => {});
    } catch (e) { toast('Fullscreen not available here.'); }
  };
  // swipe between items
  let touchX = null;
  stage.addEventListener('touchstart', (e) => { touchX = e.changedTouches[0].clientX; }, { passive: true });
  stage.addEventListener('touchend', (e) => {
    if (touchX === null || zoom > 1) return;
    const dx = e.changedTouches[0].clientX - touchX;
    if (Math.abs(dx) > 60) stepViewer(dx < 0 ? 1 : -1);
    touchX = null;
  }, { passive: true });
  $('#vTrash').onclick = async () => {
    const i = viewerItem(); if (!i) return;
    if (!await confirmModal('Move to trash?', `"${i.name}" will move to trash. You can restore it there.`, 'Move to trash')) return;
    await updateItem(i, { trashed: true, trashedAt: Date.now() });
    viewerList = viewerList.filter((x) => x.id !== i.id);
    if (!viewerList.length) closeViewer();
    else { viewerIdx = Math.min(viewerIdx, viewerList.length - 1); showViewerItem(); }
    toast('Moved to trash 🗑');
  };
  $('#vInfo').onclick = () => {
    const i = viewerItem(); if (!i) return;
    const box = $('#viewerInfo');
    const a = albums.find((x) => x.id === i.albumId);
    box.innerHTML = `<b>${esc(i.name)}</b><br>Size: ${formatBytes(i.size)} (${i.size} bytes) · Type: ${esc(i.type || 'unknown')}<br>` +
      `Added: ${fmtDate(i.addedAt)} · File date: ${fmtDate(i.fileDate)}<br>` +
      `Album: ${a ? esc(a.name) : '—'} · Favorite: ${i.favorite ? 'yes' : 'no'}<br>` +
      `SHA-256: ${esc(i.sha256)}<br>Short: ${esc(shortHash(i.sha256))}`;
    box.hidden = !box.hidden;
  };
  // pan when zoomed (pointer drag) + double-tap zoom toggle
  const stage = $('#viewerStage');
  let drag = null;
  stage.addEventListener('pointerdown', (e) => {
    if (zoom > 1 && e.target.id === 'viewerImg') drag = { x: e.clientX - panX, y: e.clientY - panY };
  });
  stage.addEventListener('pointermove', (e) => {
    if (!drag) return;
    panX = e.clientX - drag.x; panY = e.clientY - drag.y; applyTransform();
  });
  stage.addEventListener('pointerup', () => { drag = null; });
  stage.addEventListener('dblclick', (e) => {
    if (e.target.id !== 'viewerImg') return;
    zoom = zoom > 1 ? 1 : 2; if (zoom === 1) { panX = panY = 0; } applyTransform();
  });
  document.addEventListener('keydown', (e) => {
    if ($('#viewer').hidden) return;
    if (e.key === 'Escape') closeViewer();
    if (e.key === 'ArrowLeft') stepViewer(-1);
    if (e.key === 'ArrowRight') stepViewer(1);
  });
}

// ---------- init ----------
applyTheme();
wire();
wireSecurity();
refreshLockScreen();
if ('serviceWorker' in navigator && location.protocol.startsWith('http'))
  navigator.serviceWorker.register('sw.js').catch(() => {});
