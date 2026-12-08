# AASF Prompt 2 — Local Browser Session Security (A1) — Specification

**Status:** Specification for the LOCAL client. The Local Native Browser does not exist in this repository (see the Prompt 1 review), so the client-side parts below are **specified, not implemented**. The server-side parts (metadata, lifecycle, ownership, audit) **are implemented** and are listed at the end.

## 1. Principle
The authenticated browser profile (cookies, persistent cookies, localStorage, sessionStorage, IndexedDB, login state) lives only on the user's device. The server never receives, stores or logs it. The server only stores metadata: which user registered which local profile, for which site, and whether it may be used.

## 2. Two different protections (do not conflate)

| | Application-level encryption | Operating-system protection |
|---|---|---|
| What | The app encrypts profile data with its own key (e.g. AES-256-GCM) | The OS encrypts or guards data/keys (Windows DPAPI, macOS Keychain, Linux Secret Service/libsecret, Android Keystore, iOS Keychain; full-disk encryption; file permissions) |
| Protects against | Another local user or backup tool reading the files; casual copying | Other OS accounts, offline disk access (when disk encryption is on), other apps (where the OS sandboxes them) |
| Does NOT protect against | Malware running as the same user (it can read the key from memory or ask the OS for it) | Malware running as the same user (the OS usually releases the key to that user's processes) |
| Depends on | Correct key handling | Platform and configuration; weaker or absent on some Linux setups |

Neither is a defence against a compromised device. State this to users; do not claim it is.

## 3. Required client behaviour (to implement when the Native Browser exists)
1. **Profile isolation per user and per site/device scope.** One browser profile directory per (app user id, profile id), created with owner-only permissions (0700 / user-only ACL). Never share a directory between app users on the same machine.
2. **Key handling.** Generate a random data key per profile. Store only a *wrapped* key in the OS credential store (DPAPI / Keychain / libsecret). Do not write the key to disk, config, logs, or the server. If no OS store is available, say so, fall back to a clearly labelled weaker mode, and require a user-held passphrase (key derived with a memory-hard KDF) instead of silently storing a key beside the data.
3. **Encrypt at rest** the profile storage the browser engine allows to be encrypted; otherwise rely on OS disk encryption and say so. Be explicit which data is covered.
4. **No unnecessary copying.** Do not export, sync, back up or upload the profile. Exclude the profile directory from app-managed backups and cloud sync where the platform allows. No "export session" feature.
5. **Restricted access.** Only the Native Browser process may open the profile; refuse to start if permissions are wider than expected; lock the profile while in use (single instance).
6. **Session cleanup.** On user sign-out from the app, on disconnect, and on clear: close the browser, delete cookies/storage/cache, delete the wrapped key, overwrite where practical, then confirm to the server.
7. **User-controlled disconnect and clear.** The user can disconnect (close session, keep nothing running) or clear (wipe all local data) at any time. Server endpoints record the decision and return `local_action` (`close_session` / `wipe_local_session`); the client must perform it. The server cannot wipe the device.
8. **Local access protection.** Where supported, require OS user authentication (biometric/PIN) before unlocking a profile after idle timeout.

## 4. Manual authentication
- The user performs website login, password entry, OTP and CAPTCHA inside the Native Browser.
- The app never asks for, stores or replays third-party passwords, OTPs or CAPTCHA answers. Automatic password-based re-login is not supported.
- Official OAuth/authorised integrations are evaluated separately and are not covered here.
- Website security challenges are never bypassed.

## 5. Devices and re-authentication
Sessions are not assumed to be transferable between devices or browsers. The profile state becomes `needs_reauth` with a reason when: a website revoked the session (`session_revoked`), browser data was cleared (`browser_data_cleared`), device binding changed (`device_binding_changed`), browser binding changed (`browser_binding_changed`), a site demands fresh verification (`fresh_verification_required`), or the session expired (`session_expired`). A new profile starts as `needs_reauth` / `initial_login`. Only an `active` profile may be used.

## 6. Lifecycle
`needs_reauth → active` (client reports a manual login) · `active → needs_reauth` · `* → disconnected` · `* → cleared` · `disconnected/cleared → needs_reauth`. `disconnected` and `cleared` can never go straight to `active`.

## 7. What the backend implements now
- `browser_profiles` table (metadata only; no secret-bearing columns) with ownership, uniqueness per (user, device, site) and status constraints.
- Routes under `/api/v1/browser-profiles`: register, list, get, `reauth`, `confirm-login`, `disconnect`, `clear-session`, delete. All scoped to the authenticated user; foreign or missing ids answer 404.
- Request bodies reject unknown fields (422), so cookies/storage/passwords/OTP cannot be submitted or stored.
- `disconnect`, `clear-session` and delete additionally confirm with Supabase that the session is still active (fail closed).
- Audit rows for success (same transaction) and denied attempts.

## 8. Limits of this design
- `confirm-login` is a claim by the local client; the server cannot verify a login that happens on the device.
- A compromised device or a malicious local client can lie about state; server checks reduce but cannot remove that risk.
- Nothing here has been run against a real browser.
