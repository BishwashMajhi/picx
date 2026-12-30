// PicX vault-core — pure helpers + WebCrypto vault crypto.
// Used by app.js (browser/PWA/APK bundle) and tests/test.mjs (Node webcrypto).
// Design (honest, on-device only, NO cloud):
//  - Master key: random AES-GCM 256, generated once at PIN setup.
//  - PIN -> KEK via PBKDF2-HMAC-SHA-256, PBKDF2_ITERATIONS rounds, random
//    16-byte salt. The KEK AES-GCM-encrypts ("wraps") the raw master key.
//    Only salt + wrapped master key are stored; the PIN itself never is.
//  - Every photo/video is encrypted with the master key (fresh random
//    12-byte IV per file) over its ORIGINAL bytes: no compression, resize
//    or format conversion. Thumbnails are separate small images, also
//    encrypted, used for the grid only.
//  - SHA-256 of the original bytes is stored and re-verified after every
//    decrypt (view + download), so corruption/tampering is detected.
//  - Wrong PIN => AES-GCM tag check fails => unlock is rejected.
export const PBKDF2_ITERATIONS = 210000;
export const APP_VERSION = '1.2';
export const FREE_STORAGE_LIMIT_BYTES = 10 * 1024 * 1024 * 1024; // 10 GB free plan

const subtle = () => globalThis.crypto.subtle;
export const randomBytes = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));

export function validatePin(pin) {
  // PIN: 4-8 digits. Password alternative: 8-32 characters (no spaces).
  if (typeof pin === 'string' && (/^\d{4,8}$/.test(pin) || /^\S{8,32}$/.test(pin)))
    return { ok: true };
  return { ok: false, error: 'Use a PIN of 4 to 8 digits, or a password of 8 to 32 characters (no spaces).' };
}
export const validateCredential = validatePin;

export async function sha256Hex(bytes) {
  const buf = bytes instanceof ArrayBuffer ? bytes : bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
  const digest = await subtle().digest('SHA-256', buf);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
export const shortHash = (hex) => (hex ? hex.slice(0, 12) + '…' : '');

async function deriveKek(pin, salt, iterations = PBKDF2_ITERATIONS) {
  const base = await subtle().importKey('raw', new TextEncoder().encode(pin), 'PBKDF2', false, ['deriveKey']);
  return subtle().deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

// Create a brand-new vault for `pin`. Returns storable meta + live master key.
export async function createVault(pin) {
  const v = validatePin(pin);
  if (!v.ok) throw new Error(v.error);
  const masterKey = await subtle().generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const meta = await wrapMasterKey(pin, masterKey);
  return { meta, masterKey };
}

// (Re)wrap an existing master key under a PIN. Used at setup and PIN change.
export async function wrapMasterKey(pin, masterKey) {
  const v = validatePin(pin);
  if (!v.ok) throw new Error(v.error);
  const salt = randomBytes(16);
  const kek = await deriveKek(pin, salt);
  const wrapIv = randomBytes(12);
  const raw = await subtle().exportKey('raw', masterKey);
  const wrapped = await subtle().encrypt({ name: 'AES-GCM', iv: wrapIv }, kek, raw);
  return {
    salt: salt.buffer, wrapIv: wrapIv.buffer, wrapped,
    iterations: PBKDF2_ITERATIONS, createdAt: Date.now(),
  };
}

// Unlock: throws (AES-GCM auth failure) when the PIN is wrong.
export async function unwrapMasterKey(pin, meta) {
  const kek = await deriveKek(pin, new Uint8Array(meta.salt), meta.iterations || PBKDF2_ITERATIONS);
  let raw;
  try {
    raw = await subtle().decrypt({ name: 'AES-GCM', iv: new Uint8Array(meta.wrapIv) }, kek, meta.wrapped);
  } catch (e) {
    throw new Error('Wrong PIN');
  }
  return subtle().importKey('raw', raw, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}

export async function encryptBytes(masterKey, bytes) {
  const iv = randomBytes(12);
  const data = await subtle().encrypt({ name: 'AES-GCM', iv }, masterKey, bytes);
  return { iv: iv.buffer, data };
}
export async function decryptBytes(masterKey, iv, data) {
  return subtle().decrypt({ name: 'AES-GCM', iv: new Uint8Array(iv) }, masterKey, data);
}

// ---- pure list helpers (search / sort / filter) ----
export function kindOf(type, name='') {
  if (type && type.startsWith('video/')) return 'video';
  if (type && type.startsWith('image/')) return 'photo';
  return /\.(mp4|mkv|mov|webm|avi|3gp)$/i.test(name||'') ? 'video' : 'photo';
}
export const SUPPORTED_EXT = /\.(jpe?g|png|webp|gif|bmp|heic|heif|mp4|mkv|mov|webm|avi|3gp)$/i;
export const isSupportedMedia = (type,name='') => !!((type&&(type.startsWith('image/')||type.startsWith('video/')))||SUPPORTED_EXT.test(name||''));

export function filterSortItems(items, opts = {}) {
  const { query = '', sort = 'newest', favoritesOnly = false, kind = null, albumId = undefined, trashed = false, vaultId = undefined, dateRange = 'all', now = Date.now() } = opts;
  const q = query.trim().toLowerCase();
  let out = items.filter((it) =>
    !!it.trashed === trashed &&
    (!kind || it.kind === kind) &&
    (albumId === undefined || (it.albumId || null) === albumId) &&
    (!favoritesOnly || it.favorite) &&
    (!q || it.name.toLowerCase().includes(q)) &&
    (vaultId === undefined || (it.vaultId || 'real') === vaultId) &&
    (dateRange === 'all' || it.addedAt >= now - ({today:864e5,week:6048e5,month:2592e6}[dateRange]||Infinity)));
  const by = {
    newest: (a, b) => b.addedAt - a.addedAt,
    oldest: (a, b) => a.addedAt - b.addedAt,
    name: (a, b) => a.name.localeCompare(b.name),
    size: (a, b) => b.size - a.size,
  };
  return out.sort(by[sort] || by.newest);
}

export function formatBytes(n) {
  if (!Number.isFinite(n) || n < 0) return '—';
  if (n < 1024) return n + ' B';
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = n / 1024, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return (v >= 100 ? v.toFixed(0) : v.toFixed(1)) + ' ' + units[i];
}

export function vaultStats(items) {
  const live = items.filter((i) => !i.trashed);
  return {
    photos: live.filter((i) => i.kind === 'photo').length,
    videos: live.filter((i) => i.kind === 'video').length,
    favorites: live.filter((i) => i.favorite).length,
    trashed: items.length - live.length,
    bytes: items.reduce((s, i) => s + (i.size || 0), 0),
  };
}

// ---- storage plan / quota (v1.1) ----
// Free plan: up to 10 GB of vault originals (incl. trash, since trashed
// files still occupy the vault). More than 10 GB requires a subscription;
// checkout is NOT connected yet, so nothing here can unlock paid storage.
export function storagePlan(usedBytes, limitBytes = FREE_STORAGE_LIMIT_BYTES) {
  const used = Math.max(0, usedBytes || 0);
  return { plan: 'free', limitBytes, usedBytes: used,
    remainingBytes: Math.max(0, limitBytes - used),
    overLimitBytes: Math.max(0, used - limitBytes),
    percent: limitBytes ? Math.min(100, (used / limitBytes) * 100) : 0,
    subscriptionRequiredForMore: true, checkoutAvailable: false };
}
// Decide per-file imports against the free limit without deleting anything.
// Files that fit are allowed (in order); files that would exceed are blocked.
export function planImports(usedBytes, fileSizes, limitBytes = FREE_STORAGE_LIMIT_BYTES) {
  let used = Math.max(0, usedBytes || 0);
  const results = (fileSizes || []).map((size) => {
    const n = Math.max(0, size || 0);
    if (used + n <= limitBytes) { used += n; return { size: n, allowed: true, reason: null }; }
    return { size: n, allowed: false, reason: 'free-limit' };
  });
  return { results, allowedCount: results.filter(r => r.allowed).length,
    blockedCount: results.filter(r => !r.allowed).length,
    projectedUsedBytes: used, remainingBytes: Math.max(0, limitBytes - used) };
}
export const canImportBytes = (usedBytes, incomingBytes, limitBytes = FREE_STORAGE_LIMIT_BYTES) =>
  Math.max(0, usedBytes || 0) + Math.max(0, incomingBytes || 0) <= limitBytes;

// ---- v1.2 helpers ----
// Auto-lock: 0 seconds = IMMEDIATE on losing foreground (never "disabled").
// -1 = never auto-lock (only if user explicitly chooses it).
export const DEFAULT_AUTO_LOCK_SEC = 0;
export function shouldLockOnHide(autoLockSec) { return autoLockSec === 0; }
export function autoLockDue(autoLockSec, lastActivity, now = Date.now()) {
  if (autoLockSec === 0) return false; // handled instantly on hide/blur, not by timer
  if (!autoLockSec || autoLockSec < 0) return false;
  return now - lastActivity >= autoLockSec * 1000;
}
// Recovery code: shown once, wraps master key like a PIN (hashed via PBKDF2 wrap).
export function generateRecoveryCode() {
  const abc = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const b = randomBytes(20);
  const raw = [...b].map(x => abc[x % abc.length]).join('');
  return raw.replace(/(.{4})(?=.)/g, '$1-');
}
export const normalizeRecoveryCode = (c) => String(c||'').toUpperCase().replace(/[^A-Z0-9]/g,'');
export const validRecoveryCode = (c) => /^[A-Z2-9]{20}$/.test(normalizeRecoveryCode(c));
// Album PIN: salted SHA-256 (album lock is a second gate inside unlocked vault).
export async function hashAlbumPin(pin, saltB64) {
  const salt = saltB64 || btoa(String.fromCharCode(...randomBytes(12)));
  const hash = await sha256Hex(new TextEncoder().encode(salt + ':' + pin));
  return { salt, hash };
}
export async function verifyAlbumPin(pin, rec) {
  if (!rec || !rec.hash) return true;
  const { hash } = await hashAlbumPin(pin, rec.salt);
  return hash === rec.hash;
}
// Duplicates by SHA-256 within a vault.
export function duplicateGroups(items, vaultId = undefined) {
  const by = new Map();
  for (const i of items) {
    if (i.trashed || !i.sha256) continue;
    if (vaultId !== undefined && (i.vaultId||'real') !== vaultId) continue;
    if (!by.has(i.sha256)) by.set(i.sha256, []);
    by.get(i.sha256).push(i);
  }
  return [...by.values()].filter(g => g.length > 1);
}
// Trash auto-delete after 30 days (only when user enables it).
export const trashExpired = (item, now = Date.now(), days = 30) =>
  !!(item.trashed && item.trashedAt && now - item.trashedAt >= days * 864e5);
// Backup integrity: SHA-256 over canonical payload string.
export async function backupChecksum(payloadString) {
  return sha256Hex(new TextEncoder().encode(payloadString));
}
export async function verifyBackup(backup) {
  if (!backup || backup.app !== 'PicX' || !backup.payload || !backup.checksum) return {ok:false,error:'Not a PicX backup file.'};
  const sum = await backupChecksum(backup.payload);
  return sum === backup.checksum ? {ok:true} : {ok:false,error:'Backup integrity check failed (SHA-256 mismatch). Restore stopped.'};
}
// v1.1 -> v1.2 migration: tag existing records as real vault, keep everything.
export function migrateRecord(rec) {
  if (!rec.vaultId) rec.vaultId = 'real';
  return rec;
}

// Gallery removal safety: only verified-successful imports may be deleted
// from the main gallery. Duplicates/blocked/failed/interrupted never delete.
export function planGalleryDeletion(results) {
  return (results || [])
    .filter(r => r && r.uri && r.imported === true && r.verified === true && !r.duplicate && !r.blocked && !r.failed)
    .map(r => r.uri);
}
