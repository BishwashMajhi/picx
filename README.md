# PicX — Photo & Video Locker v1.1
Day 9 daily app, 2026-12-30 (owner override replacing Bachat Hisab for Dec 30).
Tagline: *Your Memories. Your Private Space.* "Made by Bishwash" very small inside app only (lock screen + Settings/About); never in promo videos/captions.

## What it is (honest architecture)
On-device encrypted vault ONLY. **No cloud backup, no sync, no account, no
subscription** in v1.0 — nothing is advertised that does not exist.
- PIN 4–8 digits. Master key = random AES-GCM 256, wrapped by a KEK derived
  from the PIN with PBKDF2-HMAC-SHA-256, 210,000 iterations, random 16-byte
  salt. Only salt + wrapped master key are stored; PIN never stored. Wrong
  PIN fails AES-GCM authentication and is rejected. Change PIN re-wraps the
  same master key (files untouched) after verifying the old PIN.
- Every photo/video encrypted per-file (fresh 12-byte IV) over its ORIGINAL
  bytes in IndexedDB — no compression/resize/conversion. Thumbnails are
  separate small JPEGs, also stored encrypted, grid only (video thumbnail
  from a captured frame; if capture fails the grid shows a 🎬 placeholder).
- SHA-256 of the original stored; re-verified on every view (badge) and
  download (download stops on mismatch). Download = identical original bytes.
- Features: import multiple photos/videos; bottom nav Home/Photos/Videos/
  Albums/Settings; Home counts + real storage usage (vault bytes +
  `navigator.storage.estimate()` quota/used, "on this device, no cloud");
  search by name; sort newest/oldest/name/size; favorites filter/toggle;
  bulk select (favorite / move-to-album / trash); albums create/rename/
  delete (items kept) + assign; trash restore + permanent delete (confirm);
  full-screen viewer (image zoom in/out/reset + drag pan + double-tap,
  prev/next, slideshow for images, video native controls/seek,
  favorite/album/trash/download/info with SHA-256); auto-lock timeout
  (Never/1/2/5/10/30 min) + Lock now + lock after hidden beyond timeout;
  dark/light theme persisted. Empty states everywhere.
- Limits stated in-app (Settings → About): no cloud/account; uninstall or
  clearing data deletes the vault; forgotten PIN = unrecoverable;
  **biometric unlock not available in PWA/WebView shell — PIN only, no fake
  button**; importing does not delete gallery originals; storage limit =
  device browser/app storage.
- Consent-first anonymous analytics (appId `picx`, v1.0; Allow/No thanks,
  nothing sent/no ID before consent, opt-out deletes ID, allowlisted feature
  names only — never file names/content/PIN). Privacy: privacy.html.
  app-ads.txt published (same APP HUB publisher line).

## Android APK
Plain WebView shell — **deliberately NO AdMob banner inside a private vault**
(privacy), so no ads SDK and no AdMob app/banner IDs for PicX. Build:
`bash android-apk/build.sh` (package `com.bishwashmajhi.picx`, versionCode 1,
versionName 1.0, label PicX, `allowBackup=false` so the vault is excluded
from Android backup). Assets served over local `https://picx.local/` via
`shouldInterceptRequest` for a secure context (crypto.subtle + IndexedDB).
File chooser: `EXTRA_ALLOW_MULTIPLE` + image/video MIME types, ClipData
multi-URI handling. Downloads: `PicXBridge.saveBase64` JS bridge writes the
decrypted original to `Downloads/PicX/` via MediaStore (API 29+; app
Downloads folder below that) with a toast; http(s) downloads via
DownloadManager. Note: very large videos pass through memory as base64 in
the bridge — fine for typical clips, may be slow/OOM for multi-hundred-MB
files in the APK; browser PWA download streams via Blob instead.

APK v1.0 built + apksigner-verified (same signer e82a1168… as other APP HUB
apps): 246,882 bytes, SHA-256
`213286be81f3f8b67bf8b5fe057f77c0408b86f032c304ca87c81d2a5435ffd3`.

## Tests
`node tests/test.mjs` (15: PIN validation, PBKDF2 ≥150k, wrap/unwrap,
wrong-PIN rejection, original-bytes round-trip + SHA-256, tamper detection,
fresh IVs, PIN-change rewrap, search/sort/filter/stats) +
`node tests/test-analytics.mjs` (8). All passing 2026-12-30.
Not yet done: real-phone test (import/view/download in the APK) — needs a
device; no headless browser was available in the build environment.

## Links (fill in at publish time)
Canonical (planned): https://picx-apphub.vercel.app/ · All APP HUB apps:
https://apphub-nepal.vercel.app/


## v1.1 update (2026-12-30, owner request)
- **Immediate lock:** prominent 🔒 Lock now (header, Home, Settings) locks
  instantly, clears master key/session/thumbnails/viewer, PIN required to
  reopen. By default PicX also locks **immediately when hidden/backgrounded**
  (`lockOnHide`, Settings toggle; `visibilitychange` + `pagehide`).
- **Storage plan:** Free up to **10 GB** vault originals (incl. trash).
  Home/Settings show used / 10 GB + remaining. Imports that would exceed
  10 GB are blocked per-file with a clear message; existing files are never
  deleted, view/download still work over the limit.
- **Subscription honesty:** more than 10 GB requires a subscription, but
  checkout is **not connected** (no Play Billing/eSewa/Khalti merchant
  verified for PicX). Premium screen states coming soon, disabled subscribe
  button, no charge, paid storage cannot be unlocked yet. No fake checkout.
- Tests: 20 vault/quota/lock + 8 analytics passed. APK v1.1 versionCode 2,
  same signer, 246,882 B, SHA-256
  `8e43a547571e717dabbe686933fe0e8028006b3cbbc735543712d736b0dfe144`.

## v1.2 master update (2026-12-30, owner spec)
Preserved v1.1 data/features (migration tags old records real vault).
- Auto-lock default exactly 0s immediate on blur/hide/pagehide/Home/switch/
  minimize, no grace; configurable 0/30/60/120/300/600/never(-1 explicit).
  0 != disabled. File-picker/biometric suppress self-lock briefly.
- PIN or password (8-32), change PIN/password, recovery code (shown once,
  PBKDF2-wrapped master key, real reset), decoy/fake PIN separate vault/key/
  data, failed-attempt security log, album PIN + hidden albums.
- Android APK: FLAG_SECURE (screenshot/recording block + blank recents),
  real biometric unlock via BiometricPrompt + AndroidKeyStore user-auth key
  (enroll in Settings; button only when device supports + enrolled).
  Intruder selfie NOT captured (Android silent-camera restriction, no camera
  permission) — attempts logged instead. Web/PWA cannot block screenshots
  or do biometric; no fake buttons there.
- Gallery: jpg/png/webp/gif/mkv/mov etc, rename/move/copy/delete, bulk
  favorite/album/copy/trash, search, date filter, sort, grid/list, favorites,
  recent, duplicate detection by SHA-256 (duplicates skipped on import).
- Viewer: video speed/fullscreen/resume position, image zoom/pan, swipe,
  slideshow, thumbnails. Trash restore/permanent confirm/optional 30-day
  auto-delete. Encrypted manual backup export/import, SHA-256 integrity
  verified + backup PIN verified before restore, never auto-uploaded.
- Premium UI dark/light + accent themes, dashboard, animations, responsive.
- Tests 30 vault + 8 analytics passed. APK v1.2 versionCode 3, same signer
  e82a1168…, 263,266 B, SHA-256
  69d13f5659e067af03ad555b63c9341f7a68ca7e5b8efab2a0bf01fa75c0fca0.
  Real-phone biometric/import test still needed.

- Gallery removal (owner add): APK native import via ACTION_OPEN_DOCUMENT,
  JS encrypts + decrypt/SHA verifies, only then MediaStore.createDeleteRequest
  (Android 11+ system confirmation; older API direct delete attempt).
  Never deletes on failure/duplicate/blocked/denied/interrupt. Web/PWA cannot
  delete gallery originals, stated in UI. No .nomedia fake hide.
  Real-device MediaStore confirmation test still needed.
