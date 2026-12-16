# oneSafe Share — native clients amendment (revision `1a-r4`)

Status: **binding contract** for the service side of the oneSafe 6 apps (Android + iOS), 2026-10-14. Amends
`oneSafe6_common/share-protocol/SPEC.md` (revision `1a-r3`); every amended SPEC section carries an "amendment native-N" note that points
here. Where a SPEC section and this file disagree on a native-client detail, **this file wins**; for everything a
native client does not touch, SPEC is unchanged.

Inputs (read-only, monorepo `oneSafe6`, worktree `onesafe-share-client`, commit `a0cfea3ad`):

- `oneSafe6_common/share-protocol/README.md` (the 9 "pending amendments" the clients implement against),
  `AMENDMENT-item.md`, `vectors/item-v1.json`, `tools/item_v1_vectors.py` (copied here: `oneSafe6_common/share-protocol/AMENDMENT-item.md`,
  `web/test/vectors/item-v1.json`, `web/test/tools/item_v1_vectors.py`; the generator reproduces the vectors
  byte-for-byte from its new location).
- KMP modules `oneSafe6_KMP/linkshare/{remote,signaling,osp,domain,crypto,repository}` (exact headers, JSON keys,
  paths, status/close codes, error codes parsed, telemetry fields), `oneSafe6_KMP/error/.../OSLinkShareError.kt`.
- Android (`oneSafe6_Android/app`, flavors, `AndroidManifest.xml`, `feature/linkshare/**`), iOS
  (`oneSafe6_iOS/oneSafe/**`, entitlements, `project.pbxproj`, `Constant.LinkShare`), `oneSafe6_KMP/shared/src/iosMain`.
- `.docs/onesafe-share/PRD.md`, `decisions/app-integration-decisions.md` (A1–A17, identical to
  `decisions/app-integration-decisions.md` here), `issues/*.md`.
- Service: `oneSafe6_common/share-protocol/SPEC.md` r3, `backend/src/**`, `web/public/**`, `web/default.conf.template`,
  `deploy/nginx-demo.conf`, `decisions/*.md`.

Principle: the clients are already implemented. This file states the **exact wire contract as the clients send and
expect it**; when the clients disagree with each other or with the spec intent, §15 lists the conflict and picks the
resolution that needs the least client change, naming the side that must change.

**No gate (2026-10-14, product decision).** Direct mode and native app access are always on: the per-platform
flags (`APP_ANDROID_MODE` / `APP_IOS_MODE`, `/api/config.platforms`, 503 `app_disabled`) and the Direct gate
(`P2P_MODE`, `P2P_BETA_CODE`, 403 `beta_required`, 503/4403 `p2p_disabled`) are removed; §15 C4 and C5 are resolved
by that (no client work). `X-Share-App`, 400 `bad_app`, 426 `upgrade_required` (`APP_*_MIN_CLIENT`) and
`APP_*_SOFT_CLIENT` stay (compatibility, not gating). Operator kill switches: `P2P_IP_DENYLIST`,
`oss share-close <id>`, empty `TURN_URLS` (STUN only), or taking the service down. Sections below are updated in
place.

Conventions: RFC 2119 key words; `b64url` = RFC 4648 §5 without padding; `b64` = §4 with padding; "app" = a request
carrying a **valid** `X-Share-App` header (§4.1); "web" = any other request. User-facing server texts exist in French
and English (§8).

---

## 0. Summary

| # | Amendment | SPEC sections | Server | Web | Clients |
|---|---|---|---|---|---|
| native-1 | Native transport = WebRTC DataChannel (no QUIC/iroh) | §3.8, §0 | none | none | done |
| native-2 | Native apps may persist share secrets encrypted under the safe's keys; ackToken never | §1.1 | none | `/securite` copy | done |
| native-3 | `item` container, `itemBundle` file flag, `unsupported_type` (r5: Direct also carries `text`/`item`, SPEC §20) | §2.5, §2.7, §2.10, §9 | none (opaque) | render | done |
| native-4 | `X-Share-App`, `426 upgrade_required`, `minClient`/`softClient`, `linkBase`, `protocols`, 12-month compat (per-platform flags removed, *No gate*) | §4.1, §4.2, §5, §5.1, §8 | yes | none | done (§15 C4, C5 resolved: no gate) |
| native-5 | Bearer recipient session (`sessionToken`, `Authorization: Bearer`), Origin only for cookie upgrades | §1.1, §4.1, §5.6–§5.8, §5.11, §18.6 | yes | none | done |
| native-6 | Telemetry: `client` `android\|ios`, `sink` `vault`, build/client derived from `X-Share-App` | §11.1, §7.2 | yes | none | done (§15 C1–C3) |
| native-7 | `GET /api/shares/:id/status` (sender secret); per-share offline grace for app senders (`P2P_APP_SENDER_GRACE_MIN`, was up to `expires_at`); app Direct TTL 1/2/8 h; `/meta.senderKind` | §5.3, §5.5, new §5.13, §6.3, §6.5, §7.2 | yes | copy | done |
| native-8 | Machine `code` on **every** error; FR + EN texts; language from `Accept-Language` | §5, §5.12, §5.11, §4.4 | yes | EN locale | done |
| native-9 | UX addendum U9–U11 for apps (already implemented server-side in r3) | §18.4–§18.6 | none | none | done (no resume) |
| native-10 | `/.well-known/apple-app-site-association` + `/.well-known/assetlinks.json` | new §10.8 | yes | nginx | done |
| native-11 | Verification cookie `__Host-osv_<nonce>` (`Path=/`) | §1.1, §18.5 | yes | none | n/a |
| native-12 | Domains: production host, verify-domain and public-URL aliases during a cutover | §8.1 | yes | CSP env | done |
| native-13 | "Pourquoi c'est sûr" at `/securite` for apps too; app paragraph | §18.9 | none | yes | iOS (§15 C7) |

Nothing here changes the `share-v2` byte format (except the additive container types of native-3), OSP/1, the
signaling envelope (`sig` stays 1), the K2 gate, the one-read/ack model or the 3-claim cap.

---

## 1. native-1 — Native transport is WebRTC

SPEC §3.8 "Phase 4 (native): QUIC + iroh" is **withdrawn** (A2). Native apps run the same OSP/1 over the same single
WebRTC DataChannel as the web:

- Libraries: Android `io.github.webrtc-sdk:android` 150.x; iOS `stasel/WebRTC` (SPM, exact version + checksum).
- Channel: `label 'osp'`, `negotiated: true`, `id: 0`, ordered, fully reliable; `maxFrame` = 65 536 (libwebrtc
  native exposes no `sctp.maxMessageSize`); `bufferedAmountLowThreshold` emulated with the buffered-amount callback;
  the DTLS transport state is read from the PeerConnection connection state.
- `channelBinding` = the sha-256 DTLS fingerprints of the local and remote SDP (§2.8), exactly as the web.
- **NOHOST policy** (native, normative for apps): a native client never signals a `host` candidate. Trickled
  candidates other than `srflx`/`relay` are dropped (the empty end-of-candidates marker is kept); the SDP it sends has
  every `a=candidate` line other than `srflx`/`relay` removed, `c=` addresses replaced by `0.0.0.0` / `::`,
  `a=rtcp:` lines removed and the `m=application` port set to `9` (`NoHostPolicy.kt`). Such SDP passes the server
  sanitizer of §4.7 unchanged; nothing changes server-side. LAN paths are therefore never direct for apps.
- Path reporting (`path{type}`) and `turn-refresh`, `renegotiate`, tier-1/tier-2 recovery: as §3.5/§3.8.

Server impact: none (the server never sees OSP; §4.7 already accepts what native libwebrtc produces).

## 2. native-2 — Native encrypted persistence of share secrets

SPEC §1.1 says senderSecret lives "in sender JS memory only (never storage)". For native apps (A11, A15):

| Secret | Native sender | Native recipient |
|---|---|---|
| K1, K2 | MAY be stored, encrypted under the safe's key hierarchy (sent-share list, Direct session) | K1 MAY be stored encrypted with the recipient session; K2 never stored (released by each claim) |
| senderSecret, cancelToken, transferId, item reference | MAY be stored encrypted (Direct session, "Re-copier le lien", status polling) | — |
| `sessionToken` (native-5) | — | MAY be stored encrypted for the verification's life |
| ackToken | **never** persisted | **never** persisted |

Rules: encryption under a per-item/per-safe key of the safe (never a plaintext file, preference or OS keychain item
outside the safe hierarchy); every stored secret is wiped on any terminal state (done, fallback done, closed,
expired, exhausted, ack accepted) and on share deletion; only the per-item `SafeItemKey` stays in memory for the
share's lifetime so a safe lock does not cut a running transfer. Nothing changes on the wire.

Server impact: none. Web impact: `/securite` paragraph (§13).

## 3. native-3 — `item` container, item bundles, unknown types

Normative text: `oneSafe6_common/share-protocol/AMENDMENT-item.md` (accepted as is). Summary of what reaches the wire (inside the
encrypted payload; the server never sees it):

- `headJSON (item) = {"v":2,"type":"item","size":<n>}`; content = `UTF8(itemJSON)`,
  `itemJSON = {"v":1,"name":…[,"icon":<b64 PNG|JPEG ≤ 65 536 B>],"fields":[{"label","kind","value","secret"}…]}`,
  ≤ 1 048 576 bytes, ≤ 1024 fields. ~~Item containers travel in **server mode** only~~ — r5: server **or** Direct
  mode (SPEC §20).
- Item with attachments = a `file` container whose content is a STORE zip:
  `{"v":2,"type":"file","name":"<item>.zip","mime":"application/zip","size":<n>,"itemBundle":true}` (`itemBundle`
  appended after `size`, written only when true). Server **or** Direct mode.
- A head with a valid `v`/`size` and a string `type` other than `text`/`file`/`item` → decoder error
  **`unsupported_type`** (not `bad_container`); the recipient keeps its session and sends no ack.
- ~~**Direct mode carries `file` containers only**~~ — **superseded by amendment r5 (2026-10-19, SPEC §20):** Direct
  carries `text`, `item` and `file` containers (record 0 = container head). The recipient keeps a `text` (≤ 26 214 400
  B, the server-mode limit) or an `item` (≤ 1 048 576 B) in a bounded memory sink, without the "Enregistrer" click and
  without any disk write, and posts the ack only after the verified final record (an item: after it parsed);
  anything else → `integrity`, an over-cap size → `size_mismatch` (SPEC §3.3 step 6, §3.6). Both apps may keep
  sending `file` (possibly with `itemBundle`); an app recipient that does not support a Direct `text`/`item` yet
  aborts with `integrity` before any ack, so no read is burnt.

Server impact: none (stored blobs are opaque; `validateStoredBlob` is unchanged; 25 MiB server limit unchanged).
Web impact (§17.2): `crypto.js` decodes `item`, `itemBundle`, `unsupported_type`; `receive.js` renders items and the
bundle notice (server and Direct); vectors test.

## 4. native-4 — App identification, upgrade gate, compatibility (no rollout flag)

### 4.1 `X-Share-App` (request header, apps only)

```
X-Share-App: <platform>/<build>
platform = "android" | "ios"
build    = 1*32 ( ALPHA / DIGIT / "." / "_" / "-" )      ; Android: versionCode (decimal); iOS: CFBundleVersion
```

As implemented: sent on **every** REST call (`defaultRequest` of the Ktor client) and on **every** WebSocket upgrade
(`KtorSignalingTransport`), on both endpoints. Never sent by the web pages (a browser cannot add it to a WebSocket
upgrade, and the pages do not add it to `fetch`).

Server parsing (one `onRequest` hook for every `/api/*` route, REST and WS upgrades alike):

| Header | Result |
|---|---|
| absent | web request: behaviour unchanged |
| present and matches the grammar | app request: `req.app = {platform, build}` |
| present but malformed | `400 {error, code:"bad_app"}` (no client sends this) |

`build` comparison (`compareBuild`): split on `.`; compare component by component, numerically when both components
are all digits, else as ASCII strings; a missing component counts as `0`.

### 4.2 Gate (apps only, before the route's own checks)

1. **Upgrade.** `minClient[platform]` set and `compareBuild(build, minClient) < 0` → **HTTP `426`**
   `{error, code:"upgrade_required"}` on every `/api/*` route except `/api/health`, **including** `/api/config` (the
   app's first call: the Share screen shows "mettez à jour" at once) and both WebSocket upgrades (answered before
   the `101`, like the other `preValidation` refusals). The status line MUST keep Node's default reason phrase
   `Upgrade Required` (the OkHttp WebSocket client only exposes `Expected HTTP 101 response but was '426 Upgrade
   Required'`, which the app matches; its REST probe is the fallback). No `Upgrade` response header is sent.
   The app shows the update message on the Share screens only; the safe stays usable.

~~2. Platform off → 503 `app_disabled`; 3. `internal` = `on` server-side, beta code as the real gate.~~ Removed
(*No gate*): there is no per-platform flag and no beta code; app access is always on. `X-Share-App` is not
authenticated anyway, so the flag never was a security boundary.

### 4.3 `GET /api/config` additions

```jsonc
{
  …r3 fields unchanged (build, sig, p2p, serverMaxBytes, serverTtlHours, serverDefaultTtlHours, p2pTtlHours,
                        p2pDefaultTtlHours, maxClaims, swSink, abuseContact, sourceRepos),
  "minClient":  { "android": "<build>" | null, "ios": "<build>" | null },   // below → 426 (§4.2)
  "softClient": { "android": "<build>" | null, "ios": "<build>" | null },   // below → apps MAY suggest an update
  "linkBase": "https://share.example.com",                                  // = PUBLIC_URL (links are <linkBase>/s/<id>#<K1>)
  "appP2pTtlHours": [1, 2, 8],                                              // Direct lifetimes offered by apps (native-7)
  "protocols": { "share": [2], "item": [1], "client": [2], "sig": [1], "osp": [1] }   // accepted versions (§4.5)
}
```

`platforms` was removed with the per-platform flags (*No gate*); `p2p` stays as the constant `"on"` (deprecated)
because the apps' parser (`ApiShareConfig.p2p: String`, no default) requires it — a later client release may stop
reading it, then it can go. All additions are ignored by the current apps (`ignoreUnknownKeys = true`);
the apps already read `p2p`, `serverMaxBytes`, `serverTtlHours`, `serverDefaultTtlHours`, `p2pTtlHours`,
`p2pDefaultTtlHours`, `maxClaims`, `abuseContact` (all present today, keep them).

### 4.4 Configuration (env, backend)

| Variable | Default | Meaning |
|---|---|---|
| `APP_ANDROID_MIN_CLIENT` / `APP_IOS_MIN_CLIENT` | `''` (none) | `minClient` (grammar of `build`, else startup error) |
| `APP_ANDROID_SOFT_CLIENT` / `APP_IOS_SOFT_CLIENT` | `''` (none) | `softClient` |
| `LEGACY_COOKIE_UNTIL` | `''` → `2026-11-15T00:00:00Z` | end of the legacy `osv_<nonce>` cookie read (§11; ISO 8601, else startup error) |

`APP_ANDROID_MODE` / `APP_IOS_MODE` are removed (*No gate*): a leftover value is ignored with a startup warning;
compose, `.env.example` and the `oss deploy` template no longer carry them. App access is on everywhere (dev, demo,
production) as soon as the host serves; on `onesafe-share.com` the host vhost is the switch.

### 4.5 Compatibility window (12 months)

Installed apps live much longer than a web page, so for every version a native client announces:

| Version | Today | Rule |
|---|---|---|
| REST client generation `X-Share-Client` | `2` | when `3` ships, the server keeps accepting `2` for ≥ 12 months after the first store release that sends `3` |
| signaling `sig` (§4.2) | `SIG_ACCEPTED = [1]` | the previous `sig` stays accepted ≥ 12 months (replaces "24 h" of §4.2 whenever apps are `on`) |
| OSP `vmin` (§3.2) | 1 | clients (web and apps) keep `vmin` ≤ the previous major for ≥ 12 months (peer-to-peer; the server does not see it) |
| `share-v2` run header / container `v` / item JSON `v` | 2 / 2 / 1 | recipients keep decoding the previous version ≥ 12 months |

`/api/config.protocols` lists what the server accepts. After the window, `minClient` is raised (→ 426). A security
or crypto defect may raise `minClient` at once (global force-upgrade, A14).

## 5. native-5 — Bearer recipient session

Native clients keep no cookies (OkHttp has no cookie jar; on iOS a cookie would land in `NSHTTPCookieStorage`, on
disk, outside the safe). The recipient session is therefore a bearer token:

### 5.1 Issuance — `POST /api/shares/:id/verifications`

App request → the `201` body gains `"sessionToken": "<b64url 32 B>"` — the very token whose sha256 is stored in
`verification.session_token_hash` (no schema change) — and the server **MUST NOT** send `Set-Cookie`. Web request →
unchanged (cookie, no `sessionToken` member). The app refuses a `201` without `sessionToken`
(`UNEXPECTED_RESPONSE`).

```jsonc
{ "nonce": "<32 hex>", "address": "verify+<nonce>@<VERIFY_DOMAIN>", "subject": "…", "body": "…",
  "expiresInSeconds": 1200, "claimWithinSeconds": 3000 | 1500,
  "webmail": "gmail" | "outlook" | "microsoft365" | null,
  "sessionToken": "<b64url 32 B>" }           // app requests only
```

### 5.2 Use

`Authorization: Bearer <sessionToken>` (scheme case-insensitive, one space, token `^[A-Za-z0-9_-]{43}$`) is accepted
on every route that `loadOwnedVerification` guards: `GET /api/verifications/:nonce/status`, `GET …/events`,
`POST …/claim`, `POST …/ack`, `POST …/resume`, and the recipient WebSocket upgrade
`GET /api/verifications/:nonce/signal`.

- When an `Authorization` header is present it is the **only** credential considered (a cookie is ignored); a
  malformed header or a token that does not match → `403 {error, code:"session_invalid"}`.
- Validity is the verification row's (status, `deadline_at`, share state), exactly as for the cookie; the cookie's
  `Max-Age` has no bearer equivalent. Claim and re-claim with a bearer **never** set a cookie.
- **Recipient WebSocket**: a bearer-authenticated upgrade is **not** Origin-checked (a browser cannot attach
  `Authorization` to a WebSocket upgrade, so cross-site WebSocket hijacking needs the cookie path, which keeps the
  exact `Origin === PUBLIC_URL` check). Native clients send no `Origin`. Then `hello{}` within 5 s as today.
- **Sender WebSocket**: unchanged (`hello{secret}`; `Origin` checked only when present — native clients send none).
- The `Authorization` header is never logged (same rule as `X-Sender-Secret`).
- Apps send `X-Share-Client: 2` on claim and ack (already). They do not call `/resume` (no U11 resume in the apps:
  a native recipient whose Direct attempt fails needs a new proof after `deadline_at`, §9).

The app stores the token encrypted in the safe (native-2) and wipes it after the ack or any terminal answer.

## 6. native-6 — Telemetry

`report` (§11.1) as the apps send it (`ClientMessage.Report`): `{outcome, code?, path, bytesDone, durationMs,
resumes, iceRestarts, client?, sink?}` — `code`, `client`, `sink` omitted when null.

| Field | Change |
|---|---|
| `client` | regex becomes `^(chromium\|firefox\|webkit\|other\|android\|ios)/(desktop\|mobile)$`. iOS sends `ios/mobile` (today rejected → the **whole report** is dropped as `bad_message`); Android sends no `client`. |
| `sink` | adds `vault` (written straight into the safe's encrypted storage). Apps also send `picker` (user-chosen external destination, > 50 MiB). Recipient only, as today. |
| `code` | adds `upgrade_required` and `fallback_failed` (app `DirectFailure` codes; normally unsent since the socket is gone, accepted for robustness). The apps' other codes are already in the set (`busy`, `p2p_disabled` (legacy, still accepted), ABORT codes, `ack_failed`, `ack_mismatch`, `ack_missing`). |

Server-side derivation for app sockets (no client change): when the upgrade carried a valid `X-Share-App`,

- the socket's telemetry build (`sender_build` / `recipient_build`) is `<platform>-<build>` (sanitized to
  `[A-Za-z0-9._-]{0,64}`), not the envelope `build` — both apps send `"build":"unknown"` (allowed by §4.2);
- a `report` without `client` stores `<platform>/mobile`;
- `POST /api/shares` (P2P) without a valid `meta.client` stores `sender_client = <platform>/mobile` on the attempt-0
  row (apps do not send `client` in `X-Share-Meta`).
- The `signaling client` log line adds `app: "<platform>/<build>"`.

`p2p_transfer.sink` comment: `picker | sw | memory | vault`. `admin.ts stats` needs no change (groups by value).

## 7. native-7 — App senders: status endpoint, per-share grace, Direct TTL

### 7.1 `GET /api/shares/:id/status` (new, rate 120 / 10 min per client key)

Sender-authenticated poll used by the apps' background refresh (Android WorkManager ≥ 15 min, iOS `BGAppRefreshTask`)
while they do not hold the signaling socket. Request header `X-Sender-Secret: <b64url 32 B>` (the same header as the
fallback PUT), no body. Evaluated in order:

| # | Condition | Result |
|---|---|---|
| 1 | `:id` not `^[A-Za-z0-9_-]{22}$` | 400 `bad_share_id` |
| 2 | unknown share | 404 `not_found` |
| 3 | lazy status (§5.5: expired, grace elapsed) ≠ `active` | `200 {status, mode, recipientWaiting:false, verifiedUntil:null}` (public through `/meta` anyway; no secret check, like close row 2) |
| 4 | `mode = 'server'` (incl. after a fallback, credentials NULL) | 409 `not_p2p` |
| 5 | header missing, malformed, or `sha256 ≠ sender_secret_hash` (timing-safe; NULL never matches) | 403 `bad_secret` |
| ok | — | `200 {"status":"active","mode":"p2p","recipientWaiting":<bool>,"verifiedUntil":"<ISO>"\|null}` |

- `recipientWaiting` = `share.claims < maxClaims` **and** (a verification of this share is `verified` with
  `deadline_at > now()`, **or** is a resumed attempt — `claimed`, `claimed_mode='p2p'`, `session_gen > claimed_gen`,
  `deadline_at > now()` — **or** a fresh recipient `p2p_conn` row exists).
- `verifiedUntil` = the latest `deadline_at` among those verifications (ISO 8601 UTC), `null` when only a socket
  qualifies or none. The apps de-duplicate their "Votre destinataire est prêt" notification on this value.
- The apps read only `recipientWaiting` and `verifiedUntil` (`ApiSenderStatus`); `status`/`mode` are additive.
- Read-only: never touches presence (`sender_left_at`), never logs the secret, never reveals the recipient address,
  the nonce or attempt counts.

### 7.2 Per-share offline grace (A12)

New columns `share.sender_app text` (`android` | `ios` | NULL = web) and `share.sender_grace_min int` (NULL = the
global `P2P_SENDER_GRACE_MIN`). An app **P2P** create stores `sender_app = platform` and
`sender_grace_min = P2P_APP_SENDER_GRACE_MIN` (default 15 min). Everywhere the grace is evaluated (`SQL_GRACE_ELAPSED`: `/meta`, verifications,
claim, resume, fallback PUT, close, sender hello step 4, recipient join; purge step 3) the interval becomes
`make_interval(mins => coalesce(s.sender_grace_min, <global>))`. Web shares are unchanged.

Consequences for an app sender: within the grace (network loss, app briefly in the background) the share stays
`active` with `presence = 'offline'`, a recipient can still prove and wait, and the app reconnects (`hello{secret}`).
Past it the share closes (`sender_offline`), as for a web page.

*Revised 2026-12-15 (was `ttlHours × 60`, the grace lasting until `expires_at`):* the oneSafe Share apps keep a Direct
share only while their send screen lives (leaving it stops the share) and cannot resume it once their process is
gone; with a grace up to the expiry, a recipient could wait up to 8 h for a sender that never comes back.

### 7.3 App Direct TTL

App P2P create: `ttlHours ∈ {1, 2, 8}` (`appP2pTtlHours`), else 400 `bad_ttl`. The apps read their Direct
lifetimes from `/api/config.appP2pTtlHours` (never `p2pTtlHours`, the web's list), default `p2pDefaultTtlHours` (2). Web P2P keeps `{1, 2, 8, 24}`; server mode unchanged for everyone.

### 7.4 `/meta.senderKind` (web recipient copy)

`GET /api/shares/:id/meta` gains `"senderKind": "app" | "web" | null` (`null` in server mode; `app` iff
`sender_app IS NOT NULL`). The web recipient uses it for the offline copy: "L'expéditeur doit rouvrir oneSafe Share pour
que le transfert démarre." (app) vs the r3 copy (web). The apps ignore it.

### 7.5 App Live size limits (2026-12-15)

The oneSafe Share apps hold a Live (Direct) file in memory: the sender reads at most 100 MiB (`LiveMaxBytes`, Android
`SendViewModel`, iOS `ShareClient`), and the iOS recipient receives at most 100 MiB. The iOS app checks
`/meta.size` before the proof and, above the limit, offers the link in the browser instead of the proof (no attempt is
spent). The Android recipient streams into a file the user picks, with no app limit. Server mode keeps its 25 MiB.

## 8. native-8 — Error codes on every error, French and English texts

### 8.1 Body

Every non-2xx JSON response of `/api/*` (REST and WebSocket upgrade refusals) is `{"error": "<text>", "code":
"<code>"}`. No route keeps a code-less body. The apps map `code` (`OSLinkShareError.Code.fromServerCode`), and fall
back on the HTTP status for an unknown or missing code (403 → session invalid, 404 → not found, 410 → gone,
413 → too large, 426 → upgrade required, 429 → too many attempts, else server error), so adding codes never breaks
them. Paths that were code-less in r3 and their codes:

| Path | HTTP | `code` |
|---|---|---|
| `loadOwnedVerification`: nonce format | 404 | `verification_not_found` |
| `loadOwnedVerification`: no cookie / no bearer, or no match | 403 | `session_invalid` |
| `GET /api/eligibility` invalid address | 400 | `bad_recipient` |
| `@fastify/rate-limit` refusal (`errorResponseBuilder`) | 429 | `rate_limited` (keeps `statusCode`) |
| unknown `/api/*` route (not-found handler) | 404 | `not_found` |
| unhandled error (error handler) | 500 | `server_error` (no detail) |
| body over a route `bodyLimit` | 413 | `too_large` (already) |

### 8.2 Language

- `Accept-Language` absent or empty → **French** (unchanged behaviour; native OkHttp sends none — the apps localize
  by `code`). Otherwise the language range with the highest `q` whose primary subtag is `fr` or `en` (ties: header
  order) → that language; no such range → **English**. The wildcard `*` ("any language") counts as **French** (the
  default) at its own `q` (`Accept-Language: *` → French; `en;q=0.5, *` → French; `*;q=0.1, en` → English). A range
  with `q=0` is "not acceptable" and never chosen (`fr;q=0` alone → English).
- Localized: every `error` text; `GET /api/eligibility` `reason`/`warning` and `POST /api/shares` `warning`
  (`checkRecipientDomain` texts); `POST …/verifications` `subject` and `body` (the proof mail: same structure, the
  `[nonce8]` tag and the anti-phishing sentence in both languages); `status`/SSE `reason` and `detail`
  (`explainRejection`, `code expiré (20 min)`, `session expirée`); the sender socket's `verification.reason` (language
  of the sender socket's upgrade request).
- Language is taken from the **requesting** client only (the recipient's browser/app for recipient routes), never
  from the share, the sender, or a URL parameter (A16). Responses with localized text carry `Content-Language` and
  `Vary: Accept-Language` (they are `no-store` anyway).
- Sender notification e-mails (`notifySender`, disabled in prod) stay French in this release.
- Codes, logs, comments: English.

### 8.3 Code table (FR = normative default of SPEC §5.12; EN new)

| HTTP | `code` | FR | EN |
|---|---|---|---|
| 400 | `bad_meta` | En-tête X-Share-Meta invalide | Invalid X-Share-Meta header |
| 400 | `bad_share_id` | shareId invalide | Invalid share id |
| 400 | `bad_nonce` | Vérification introuvable | Verification not found |
| 400 | `bad_recipient` | Adresse du destinataire invalide | Invalid recipient address |
| 400 | `bad_sender` | Adresse de l'expéditeur invalide | Invalid sender address |
| 400 | `bad_keys` | Données chiffrées invalides | Invalid encrypted data |
| 400 | `bad_ciphertext` | Format chiffré non reconnu : rechargez la page. | Unrecognized encrypted format: reload the page. |
| 400 | `bad_ttl` | Durée invalide | Invalid lifetime |
| 400 | `bad_size` | Taille déclarée invalide | Invalid declared size |
| 400 | `unexpected_body` | Corps inattendu en mode direct | Unexpected body in direct mode |
| 400 | `bad_body` | Requête invalide | Invalid request |
| 400 | `bad_app` *(new)* | En-tête X-Share-App invalide | Invalid X-Share-App header |
| 403 | `denied` | Action refusée depuis cette adresse. | Action refused from this address. |
| 403 | `bad_secret` | Clé d'expéditeur invalide | Invalid sender key |
| 403 | `ack_invalid` | Accusé de réception invalide | Invalid read receipt |
| 403 | `forbidden` | Origine refusée | Origin refused |
| 403 | `session_invalid` *(new)* | Session de vérification absente ou invalide | Missing or invalid verification session |
| 404 | `not_found` | Partage introuvable ou supprimé | Share not found or deleted |
| 404 | `verification_not_found` *(new)* | Vérification introuvable | Verification not found |
| 409 | `conflict_id` | shareId déjà utilisé | Share id already used |
| 409 | `not_verified` | Vérification non validée ou déjà utilisée | Verification not validated or already used |
| 409 | `sender_offline` | L'expéditeur n'est pas connecté. | The sender is not connected. |
| 409 | `not_joined` | Connexion au transfert absente. | Transfer connection missing. |
| 409 | `not_claimed` | Aucune tentative en cours pour cette vérification. | No attempt in progress for this verification. |
| 409 | `not_p2p` | Ce partage n'est pas en mode direct. | This share is not in Live mode. |
| 409 | `sender_online` | La page d'envoi est toujours ouverte. | The sending page is still open. |
| 409 | `reload` | Rechargez la page. | Reload the page. |
| 409 | `busy` | La réception est déjà en cours dans un autre onglet de ce navigateur. | Receiving is already in progress in another tab of this browser. |
| 410 | `gone` | Ce partage n'est plus disponible | This share is no longer available |
| 410 | `claims_exhausted` | Ce partage a atteint le nombre maximal de tentatives. | This share has reached its maximum number of attempts. |
| 410 | `verification_expired` | La vérification a expiré : recommencez. | The verification has expired: start again. |
| 413 | `too_large` | Secret trop volumineux (25 Mo max) | Secret too large (25 MB max) |
| 415 | `bad_content_type` | Corps attendu : application/octet-stream | Expected body: application/octet-stream |
| 422 | `domain_not_eligible` | (raison d'éligibilité) | (eligibility reason, localized) |
| 426 | `upgrade_required` *(new)* | Cette version de oneSafe est trop ancienne pour oneSafe Share : mettez l'application à jour. | This version of oneSafe is too old for oneSafe Share: update the app. |
| 429 | `too_many_attempts` | Trop de tentatives, réessayez dans quelques minutes | Too many attempts, try again in a few minutes |
| 429 | `rate_limited` *(new)* | Trop de requêtes, réessayez dans {n} s | Too many requests, try again in {n} s |
| 500 | `server_error` *(new)* | Erreur inattendue du serveur | Unexpected server error |

The apps know every r3 code above plus `upgrade_required`; `bad_nonce`, `forbidden`, `busy`, `bad_app`,
`session_invalid`, `verification_not_found`, `rate_limited`, `server_error` fall back on the HTTP
status (§15 C10). `beta_required`, `p2p_disabled` and `app_disabled` are no longer sent (*No gate*); the apps' existing
mappings of the first two are dead code. Signaling `error{code, msg}` and close reasons stay English machine strings (no localization).

## 9. native-9 — UX addendum U9–U11 and the apps

Already implemented server-side in r3 (`config.ts` `VERIFICATION_TTL_MINUTES = 20`, `P2P_SESSION_MINUTES = 30`,
`inbound/verify.ts` `received_at` + `deadline_at`, `routes/verifications.ts` resume and `stage`, `p2p/hub.ts`
`session_gen`): **no server work**. App interplay:

- Apps use `expiresInSeconds` (1200, proof window) and `claimWithinSeconds`; `welcome.deadline` stops the recipient's
  reconnects; a native recipient waits for an offline app sender up to `deadline_at` (proof + 30 min).
- Apps poll `status` (bearer) and ignore `stage`; they may show it later without a contract change.
- Apps do not implement U11 resume; `/resume` accepts the bearer (native-5) so they can adopt it without a server
  change. A native recipient that passed `deadline_at` needs a new proof (as a web recipient without storage).

## 10. native-10 — App links (`/.well-known`)

### 10.1 Endpoints

`GET /.well-known/apple-app-site-association` and `GET /.well-known/assetlinks.json`, answered by the **backend**
from configuration, proxied by exact nginx locations (§17.2). Response: `200`, `Content-Type: application/json`,
body < 128 KiB, **no redirect** of any kind on the HTTPS host (no trailing-slash, no host canonicalization; the
port-80 redirect of the host vhost is irrelevant, both OSes fetch over HTTPS), no extension on the AASA path. Served
only when the request `Host` (lower-cased, port stripped) equals the host of `PUBLIC_URL` and the file is
configured; otherwise `404 {error, code:"not_found"}`. Not under `/api/`: no rate limit, no `X-Share-App` gate;
the global `Cache-Control: no-store` hook may apply (both OSes accept it; Apple caches through its CDN anyway).

### 10.2 Bodies

```jsonc
// /.well-known/apple-app-site-association
{ "applinks": { "details": [ {
    "appIDs": [ <APPLINKS_IOS_APP_IDS…> ],
    "components": [ { "/": "/s/*", "comment": "oneSafe Share links" } ] } ] },
  "appclips": { "apps": [ <APPLINKS_IOS_APP_CLIP_IDS…> ] } }
// "applinks" / "appclips" are each left out when their list is empty; 404 when both are.

// /.well-known/assetlinks.json
[ { "relation": ["delegate_permission/common.handle_all_urls"],
    "target": { "namespace": "android_app", "package_name": "<package>",
                "sha256_cert_fingerprints": ["<AA:BB:…, 32 uppercase hex pairs>", …] } }, … ]
```

The apps claim exactly `/s/*` (Android `ShareLinkActivity`: `https`, `pathPrefix="/s/"`, `autoVerify="true"`, host =
per-flavor `linkShareHost`; iOS entitlements `applinks:$(LINK_SHARE_HOST)` per scheme). Nothing else on the host is
claimed: `/`, `/securite`, `/api/*` always open in the browser.

### 10.3 Values per host

| Host (`PUBLIC_URL`) | iOS app IDs | Android packages |
|---|---|---|
| `share.example.com` (demo; Android Beta flavor, iOS DEV scheme) | `VH79XGK7M2.studio.lunabee.oneSafe.ios.dev` | `studio.lunabee.onesafe.dev`, `studio.lunabee.onesafe` |
| `onesafe-share.com` (production; Android Prod flavor, iOS store scheme, both oneSafe Share apps) | `VH79XGK7M2.studio.lunabee.oneSafe.ios`, `VH79XGK7M2.studio.lunabee.oneSafeShare.ios` | `studio.lunabee.onesafe`, `studio.lunabee.onesafe.share`, `studio.lunabee.onesafe.share.dev` (debug build, oneSafe debug key) |

Since 2026-12-15 (standalone app, option A) only the oneSafe Share apps (`studio.lunabee.oneSafeShare.ios`,
`studio.lunabee.onesafe.share[.dev]`) claim `/s/*`; the oneSafe app no longer does. Its IDs may stay listed (harmless:
an ID no installed app claims changes nothing), but only the oneSafe Share IDs matter.

Since 2026-12-16 the iOS oneSafe Share app ships an App Clip (`studio.lunabee.oneSafeShare.ios.Clip`, entitlement
`appclips:onesafe-share.com`): a recipient without the app opens a stored share in it. It is listed in `appclips.apps`
from `APPLINKS_IOS_APP_CLIP_IDS`. An App Clip has no path filter in the file: which URLs invoke it is set in App Store
Connect (App Clip experience, URL prefix `https://onesafe-share.com/s/`).

Fingerprints are **configuration placeholders** until Lunabee provides them (Play Console "App signing key
certificate" SHA-256, plus the upload/beta keystore when the beta is side-loaded):

| Variable | Format | Demo value | Production value |
|---|---|---|---|
| `APPLINKS_IOS_APP_IDS` | comma list of `<TeamID>.<bundleId>` | `VH79XGK7M2.studio.lunabee.oneSafe.ios.dev` | `VH79XGK7M2.studio.lunabee.oneSafe.ios,VH79XGK7M2.studio.lunabee.oneSafeShare.ios` |
| `APPLINKS_IOS_APP_CLIP_IDS` | comma list of `<TeamID>.<bundleId>` | empty | `VH79XGK7M2.studio.lunabee.oneSafeShare.ios.Clip` |
| `APPLINKS_ANDROID` | comma list of `<package>=<FP>[\|<FP>…]` | `studio.lunabee.onesafe.dev=${ANDROID_SHA256_DEV},studio.lunabee.onesafe=${ANDROID_SHA256_RELEASE}` | `studio.lunabee.onesafe=${ANDROID_SHA256_RELEASE},studio.lunabee.onesafe.share=${SHARE_SHA256_RELEASE},studio.lunabee.onesafe.share.dev=${ANDROID_SHA256_DEV}` |

Validation at startup: app ID `^[A-Z0-9]{10}\.[A-Za-z0-9.-]+$`; package `^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`;
fingerprint `^([0-9A-F]{2}:){31}[0-9A-F]{2}$`; anything else → startup error. Empty variable → that file answers 404.

## 11. native-11 — `__Host-` verification cookie

- Name `__Host-osv_<nonce>` when `PUBLIC_URL` is `https://`; plain `osv_<nonce>` otherwise (dev over http: the
  prefix requires `Secure`).
- Attributes: `Secure`, `HttpOnly`, `SameSite=Strict`, **`Path=/`** (required by the prefix; the per-nonce name keeps
  sessions apart), no `Domain`. `Max-Age` unchanged (3000 s at creation; `max(60, share TTL left)` after a claim).
- A successful ack clears the cookie (`Max-Age=0`, same name and attributes) so the jar does not grow with one cookie
  per share opened.
- Cutover: `loadOwnedVerification` reads `__Host-osv_<nonce>` first, then the legacy `osv_<nonce>` (set with
  `Path=/api/verifications/<nonce>`) for 8 days after the deploy (longest claimed-cookie life = 168 h share TTL), then
  the legacy read is removed. New cookies are only ever set with the prefix.
- The end of that window is `LEGACY_COOKIE_UNTIL` (backend env, ISO 8601 date; empty or unset → the built-in
  default `2026-11-15T00:00:00Z` in `backend/src/config.ts`; an unparsable value → startup error). From that instant
  only `__Host-osv_<nonce>` is read (over http both names are `osv_<nonce>`, so nothing changes in dev). Set it to
  deploy date + 8 days when the r4 deploy happens later than planned; the legacy read code can be removed after it.
- Native clients are unaffected (bearer). Web JS is unaffected (HttpOnly). The recipient WebSocket upgrade now also
  carries the cookie at `Path=/` (same check).

## 12. native-12 — Domains and cutover

- Production: `onesafe-share.com` (`PUBLIC_URL`) + `verify.onesafe-share.com` (`VERIFY_DOMAIN`, MX to the
  inbound SMTP). Demo stays `share.example.com` + `verify.example.com`, a separate deployment and database: a link
  only opens on the host that created it, and demo links never open in the store apps (A6). `linkBase` = `PUBLIC_URL`.
- `VERIFY_DOMAIN_ALIASES` (new, comma list, default empty): extra domains whose `verify+<nonce>@<alias>` proofs the
  inbound accepts (SMTP `RCPT TO` check and `extractNonce`); the advertised address (`address`, `/meta.
  verifyAddressDomain`) and the DKIM `mta` stay `VERIFY_DOMAIN`. Use: moving a deployment to a new verify domain —
  keep the old one as an alias for ≥ 1 h (20-min proof window + margin), then remove it.
- `PUBLIC_URL_ALIASES` (new, comma list of exact origins, default empty): extra origins accepted by the WebSocket
  `Origin` checks (sender when present, recipient cookie upgrades) while a deployment answers on two hosts during a
  move; `PUBLIC_WS_ORIGIN` (CSP `connect-src`) lists every `wss://` origin, space-separated. App links (§10) are
  served on the `PUBLIC_URL` host only; cookies are host-only (`__Host-`), so a session never crosses hosts.

## 13. native-13 — "Pourquoi c'est sûr"

- Canonical URL `<linkBase>/securite` for the web pages **and** the apps' disclosure screen (A3). Same URL for EN
  (the page picks its language from the browser, §17.2). Android uses `/securite`; iOS opens the base URL (§15 C7).
- Content addition (web, meaning normative; wording revised 2026-12-15 for the standalone app, SPEC §18 `application`):
  an `#application` section "Dans l'application oneSafe": the app uses
  the same protocol and the same server; it opens share links itself when installed; the content goes from
  decryption straight into the safe's encrypted storage (never in plaintext on disk); the keys and the recipient
  session the app keeps while a share is in progress are encrypted with the safe's keys and erased at the end; the
  app sends the same anonymous outcome report as the web (no address, file name or content). The `serveur` table
  adds "le type d'application (web, Android, iOS) et sa version" to "Voit".

---

## 14. Wire reference — what the apps send and expect (as implemented)

Base URL = flavor/scheme constant (`https://share.example.com` | `https://onesafe-share.com`), paths under
`<base>/api/`. Every request: `X-Share-App`; Ktor `expectSuccess=false`, `followRedirects=false` (a redirect is an
error), connect 15 s, socket 60 s. JSON parsed with `ignoreUnknownKeys`.

| Call | Request (exact) | Success read | Errors handled |
|---|---|---|---|
| config | `GET /api/config` | `p2p`, `serverMaxBytes`, `serverTtlHours`, `serverDefaultTtlHours`, `p2pTtlHours`, `p2pDefaultTtlHours`, `maxClaims`, `abuseContact` | 426 |
| eligibility | `GET /api/eligibility?email=` | `{ok, warning?, reason?}` | 400 → bad recipient |
| create | `POST /api/shares`, `X-Share-Meta: b64url(JSON)` with keys **in this order** `mode, shareId, recipientEmail, senderName?, k2 (b64), ackCommit (b64), ttlHours, declaredSize?, betaCode?` (nulls omitted; no `senderEmail`, no `client`; `betaCode` ignored, *No gate*); server mode body `application/octet-stream` stored blob, P2P no body | `shareId, mode, expiresAt, recipient, warning?, senderSecret?, cancelToken?` (b64url) | `code` |
| meta | `GET /api/shares/:id/meta` | `sender{name,email}?, recipient, expiresAt, status, mode, presence?, size?, claimsLeft, verifyAddressDomain` | `code` / 404 |
| verification | `POST /api/shares/:id/verifications` (no body) | `nonce, address, subject, body, expiresInSeconds, claimWithinSeconds, sessionToken` (**required**) | `code` |
| status | `GET /api/verifications/:nonce/status`, `Authorization: Bearer` | `status ∈ pending\|verified\|claimed\|consumed\|rejected\|expired`, `reason?`, `detail?` | 403 → session invalid |
| claim | `POST /api/verifications/:nonce/claim`, `Authorization: Bearer`, `X-Share-Client: 2`, streamed body | headers `X-Share-Id`, `X-Share-Recipient` (URL-decoded), `X-Share-K2` (b64, padding optional), `X-Share-Mode` | `code` |
| ack | `POST /api/verifications/:nonce/ack`, `Authorization: Bearer`, `X-Share-Client: 2`, `application/json` `{"ackToken":"<b64url>"}` | 2xx | `code` |
| close | `POST /api/shares/:id/close`, `application/json` `{"senderSecret"\|"cancelToken": b64url, "reason": "stop"\|"pagehide"\|"reload"\|"delivered"}` | `{status}` | `code` |
| fallback | `PUT /api/shares/:id/ciphertext`, `X-Sender-Secret: b64url`, `application/octet-stream` | 2xx | `code` |
| sender status | `GET /api/shares/:id/status`, `X-Sender-Secret: b64url` | `recipientWaiting`, `verifiedUntil?` | logged, ignored |
| sender WS | `wss://<host>/api/shares/:id/signal`, `X-Share-App`, no Origin; first frame `hello{"secret": b64url}` | §4.4 types | close codes §4.8; HTTP 426 → upgrade |
| recipient WS | `wss://<host>/api/verifications/:nonce/signal`, `X-Share-App`, `Authorization: Bearer`, no Origin; `hello{}` | §4.4 types; `welcome.deadline` | 4408, 4409 `busy`, 4410, 4426/426 → upgrade |

Signaling envelope sent by the apps: `{"sig":1,"build":"unknown","seq":n,"t":…,"b":{…}}` (key order as shown; `build`
always `unknown` today), ≤ 7000 B; reconnect on 1001/1005/1006/1011/1012/1013 with 1-2-4-8-15 s ±20 %; REST probe
after 3 failed opens. Client types and bodies exactly §4.3 (`candidate` sends `sdpMid`, `sdpMLineIndex`,
`usernameFragment` as `null` when absent; `bye{reason:"stop"}` only on "Arrêter" — an app going to background is
OFFLINE, never `bye`).

## 15. Conflicts found and resolutions

| # | Conflict | Resolution (least client change) | Who changes |
|---|---|---|---|
| C1 | Telemetry `client`: iOS sends `ios/mobile`, which the r3 regex rejects, so the **whole** iOS report is dropped (`bad_message`); Android sends no `client` | widen the regex to `android\|ios`; derive `<platform>/mobile` from `X-Share-App` when absent (§6) | server; Android MAY send `android/mobile` |
| C2 | Envelope `build`: both apps send `"unknown"` (both pass `build = null`), so telemetry builds are useless | server stores `<platform>-<build>` from the upgrade's `X-Share-App` for app sockets (§6) | server |
| C3 | `report.code` / `sink`: apps may send `upgrade_required`, `fallback_failed`, and `sink: vault` — not in the r3 sets (report dropped) | add them (§6) | server |
| C4 | Beta code: neither app ever sends `betaCode` (`NewShare.betaCode` is never set; A14 beta screen not built, issue 12), so under `P2P_MODE=internal` every app **Direct** create gets 403 `beta_required` | **Resolved (*No gate*, 2026-10-14): no gate.** `P2P_MODE` and the beta code are removed; Direct create needs no code for any client, a sent `betaCode` is ignored. No beta-code screen in the apps; `NewShare.betaCode` is dead and may be dropped | none |
| C5 | Apps do not read `platforms`/`minClient`/`softClient`/`linkBase`/`protocols` (only `p2p`), nor know `app_disabled` | **Resolved (*No gate*, 2026-10-14): no gate.** No per-platform flag, `platforms` and `app_disabled` removed; `p2p` stays the constant `"on"` (deprecated; no current client reads it). The server publishes `minClient`/`softClient`/`linkBase`/`protocols` additively and **enforces** `minClient` (426, already handled by the apps); apps MAY read `softClient` later | none |
| C6 | Proof webmail links: both apps offer Gmail/Outlook unconditionally and ignore the `webmail` hint of `POST …/verifications`, against U1 ("never offer a provider the server did not hint") | no server change (`webmail` already returned). **Revised 2026-12-15:** the oneSafe Share apps offer no webmail link at all, only the mail app (`mailto:` / `ACTION_SENDTO`); the hint is not used | clients |
| C7 | "Pourquoi c'est sûr": Android opens `<base>/securite`, iOS (`LinkShareDisclosureView`) opens `<base>/` | `/securite` is canonical (already served) | iOS (one line) |
| C8 | iOS Ktor Darwin uses `NSURLSession` with the shared cookie storage: a `Set-Cookie` on `POST …/verifications` or claim would persist the session secret on disk outside the safe | server never sets the cookie for app requests (§5.1, §5.2); iOS MAY also disable cookies on its session | server |
| C9 | `__Host-` prefix (A6) requires `Path=/`, the r3 cookie uses `Path=/api/verifications/<nonce>` | `__Host-osv_<nonce>` at `Path=/`, cleared on ack, legacy name read for 8 days (§11) | server |
| C10 | 403 session failures and several other errors carry no `code` in r3; apps rely on status fallbacks | every error gets a `code` (§8); unknown codes keep falling back, so no client change; apps MAY add `session_invalid`, `rate_limited` | server |
| C11 | Sender status: the apps read only `{recipientWaiting, verifiedUntil}` | server returns those plus additive `status`, `mode` (§7.1) | server |
| C12 | Direct containers: the web OSP recipient refuses non-`file` heads; native-3 could suggest `item` in Direct | Direct carries `file` only (both apps already comply) (§3) | none |
| C13 | Direct TTL: apps offer 1/2/8 h client-side; server allowed 24 h | server enforces `{1,2,8}` for app P2P creates (§7.3) | server |
| C14 | Recipient wait copy (A12) needs to know the sender is an app; no field existed | `/meta.senderKind` (§7.4) | server + web |
| C15 | The apps send no `Accept-Language` (OkHttp) / the OS one (iOS): server texts would be French on Android | apps localize by `code` (A16); absent header → French as before (§8.2) | none |
| C16 | Client README lists U9–U11 as pending; they are implemented in r3 | nothing to do; apps do not use `/resume` (bearer accepted if they do) | none |

No conflict between the two apps on the REST/signaling wire itself: both go through the same KMP `remote`/`signaling`
modules; they differ only in the telemetry `client` (C1) and the security-page link (C7).

## 16. Rollout order

1. Backend: native-4 … native-8, native-10 … native-12 (all backward compatible with the web; app access is always on, *No gate*:
   the production host is the switch). Web: native-3 rendering, EN locale, `senderKind` copy, `/securite`,
   nginx `.well-known`. One deploy of both (the web change only reads additive fields).
2. Demo host: demo `APPLINKS_*` with real fingerprints, check
   `apple-app-site-association` through Apple's CDN (`https://app-site-association.cdn-apple.com/a/v1/share.example.com`)
   and Android `adb shell pm get-app-links`.
3. Production host `onesafe-share.com` + `verify.onesafe-share.com` deployed before the first store build that
   claims links (A6); production `APPLINKS_*` (no flag to flip: app access is always on).
4. Clients (issue 12): read `softClient`, iOS `/securite` link (no beta-code screen, no platform flag, no webmail link).

---

## 17. Server implementation checklist

Two agents: **backend** owns `backend/**` and `docs/**`; **web** owns `web/**`, `deploy/**`, `docker-compose*.yml`,
`.env.example`, README. Each task names its file(s). Unit = one PR-sized commit; order inside a list is the
recommended order.

### 17.1 Backend agent (`backend/**`, docs)

**Config — `backend/src/config.ts`**

- [ ] `apps: { android: {minClient, softClient}, ios: {…} }` from `APP_*_MIN_CLIENT`, `APP_*_SOFT_CLIENT`
      (validation §4.4, startup error otherwise). No `mode` (*No gate*).
- [ ] `p2p.appTtlHours: [1, 2, 8]`.
- [ ] `verifyDomainAliases: string[]` (`VERIFY_DOMAIN_ALIASES`), `publicUrlAliases: string[]` (`PUBLIC_URL_ALIASES`,
      exact `https?://host[:port]` origins).
- [ ] `appLinks: { iosAppIds: string[], iosAppClipIds: string[], android: {package, fingerprints[]}[] }`
      (`APPLINKS_IOS_APP_IDS`, `APPLINKS_IOS_APP_CLIP_IDS`, `APPLINKS_ANDROID`, validation §10.3).
- [ ] `cookieName(nonce)` helper: `__Host-osv_<nonce>` on https, `osv_<nonce>` on http; `legacyCookieReadUntil`
      (deploy + 8 days, hard-coded date constant or env `LEGACY_COOKIE_UNTIL`).

**New module — `backend/src/app.ts`** (app identification)

- [ ] `parseAppHeader(value) → {platform, build} | 'bad' | null` (grammar §4.1), `compareBuild(a, b)`.
- [ ] Fastify `onRequest` hook (registered in `server.ts` before the routes, applies to WS upgrades): on `/api/*`
      except `/api/health`: malformed → 400 `bad_app`; below `minClient` → 426 `upgrade_required` (default reason
      phrase); set `req.shareApp`. (No `isAppDisabled` / 503 `app_disabled`, *No gate*.)

**Errors and language — new `backend/src/i18n.ts`, `routes/shares.ts`, `server.ts`**

- [ ] `lang(req)` (§8.2) and `API_ERRORS` as `{fr, en}` per code incl. the new codes (§8.3); `sendError(reply, status,
      code, req)` picks the text, sets `Content-Language` + `Vary: Accept-Language`.
- [ ] `server.ts`: rate-limit `errorResponseBuilder` adds `code: 'rate_limited'` (localized text, keep `statusCode`);
      `setNotFoundHandler` for `/api/*` → 404 `not_found`; `setErrorHandler` → 500 `server_error` (keep the
      `rawBodies` handlers' behaviour).
- [ ] `routes/shares.ts` eligibility 400 → `sendError(…, 'bad_recipient')`; `checkRecipientDomain` `reason`/`warning`
      (`eligibility.ts`) and `explainRejection` (`inbound/explain.ts`) gain an `en` variant chosen by `lang(req)`.

**Shares — `backend/src/routes/shares.ts`**

- [ ] Create: app → P2P `ttlHours ∈ config.p2p.appTtlHours` else 400 `bad_ttl`; insert `sender_app`,
      `sender_grace_min = P2P_APP_SENDER_GRACE_MIN` (P2P only); attempt-0 `sender_client` = valid `meta.client` ??
      `<platform>/mobile`; `CLIENT_RE` widened (§6).
- [ ] `/meta`: `senderKind` (§7.4).
- [ ] New `GET /api/shares/:id/status` (§7.1), rate 120 / 10 min, `X-Sender-Secret`, never logged.

**Verifications — `backend/src/routes/verifications.ts`**

- [ ] `loadOwnedVerification`: bearer first (§5.2), else `__Host-` cookie, else legacy cookie until the cutover date;
      404 `verification_not_found`, 403 `session_invalid` (with `code`). Return which credential was used.
- [ ] Create: app → `sessionToken` in the 201, **no** `Set-Cookie`; localized `subject`/`body` (§8.2). Web → cookie `__Host-osv_<nonce>`, `Path=/`.
- [ ] Claim / resume: bearer requests never set a cookie; cookie re-set uses the new name/path.
- [ ] Ack: clear the cookie (`Max-Age=0`) on success for cookie sessions.
- [ ] `computeStatus` `reason`/`detail` localized.

**Signaling — `backend/src/routes/signal.ts`, `p2p/protocol.ts`, `p2p/telemetry.ts`, `p2p/conn.ts`, `p2p/hub.ts`**

- [ ] Recipient `preValidation`: `Authorization` present → bearer check, **no Origin check**; else exact Origin
      (`publicUrl` or an alias) + cookie as today. Sender: Origin, when present, may also be an alias.
- [ ] Both upgrades: remember `conn.app = {platform, build}` from `req.shareApp`.
- [ ] `protocol.ts`: `CLIENT_RE` `(chromium|firefox|webkit|other|android|ios)`, sink `vault`, `REPORT_CODES` +
      `upgrade_required`, `fallback_failed`; `Report['sink']` type.
- [ ] `signal.ts`/`telemetry.ts`: for app sockets store build `<platform>-<build>` and default `client`
      `<platform>/mobile`; add `app` to the `signaling client` log line.
- [ ] Sender `verification.reason` localized with the sender upgrade's `Accept-Language` (store `conn.lang`).
- [ ] Grace: hello step 4 and recipient join use the per-share grace (via `SQL_GRACE_ELAPSED`).

**DB and purge — `backend/src/schema.sql`, `backend/src/db.ts`, `backend/src/purge.ts`**

- [ ] DDL (idempotent): `ALTER TABLE share ADD COLUMN IF NOT EXISTS sender_app text;`
      `ALTER TABLE share ADD COLUMN IF NOT EXISTS sender_grace_min int;` and the `p2p_transfer.sink` comment.
- [ ] `SQL_GRACE_ELAPSED`: `make_interval(mins => coalesce(s.sender_grace_min, <global>))`.
- [ ] Purge step 3 uses it; its mail text uses the share's grace minutes.

**Config route — `backend/src/server.ts`**

- [ ] `/api/config` additions (§4.3).
- [ ] `/.well-known/apple-app-site-association`, `/.well-known/assetlinks.json` routes (§10), Host check against
      `PUBLIC_URL`, `application/json`, 404 `not_found` otherwise.

**Inbound — `backend/src/inbound/smtp.ts`, `inbound/verify.ts`**

- [ ] Accept `RCPT TO` and `extractNonce` for `VERIFY_DOMAIN` ∪ `VERIFY_DOMAIN_ALIASES`; `mta` unchanged.

**Admin — `backend/src/p2p/admin.ts`**: no change (new values group naturally). `stats` doc example adds
`android/mobile`, `ios/mobile`.

**Server acceptance — `backend/src/dev/e2e.ts`** (+ `signal-client.ts`: optional `Authorization`, `X-Share-App`
headers, no Origin). New cases, numbered after r3's 36:

- [ ] 37 **App header**: `X-Share-App: android/42` → `/api/config` 200 with `minClient`, `softClient` (no `platforms`),
      `linkBase`, `appP2pTtlHours`, `protocols`; `X-Share-App: tablet/1` → 400 `bad_app`; with
      `APP_ANDROID_MIN_CLIENT=100` (or a test override) `android/99` → 426 `upgrade_required` on `/api/config`, on a
      create and on a WS upgrade (HTTP 426 before 101, status line `426 Upgrade Required`); `android/100` → 200;
      `/api/health` never 426.
- [ ] 38 **No gate** (replaces "platform off"): an instance with leftover `P2P_MODE=off` / `APP_IOS_MODE=off` →
      `config.p2p = "on"`, no `platforms`; web and `ios/1` Direct creates 201, `ios/1` verification, both upgrades
      (`welcome`), P2P claim 200, resume never 503.
- [ ] 39 **Bearer session (server mode)**: app verification creation → 201 with `sessionToken`, **no** `Set-Cookie`;
      dev proof; status with `Authorization: Bearer` → `verified`; claim (bearer + `X-Share-Client: 2`) → 200 blob,
      no `Set-Cookie`; ack → 200; a wrong bearer with a valid cookie → 403 `session_invalid`; no credential → 403
      `session_invalid`; bad nonce format → 404 `verification_not_found`.
- [ ] 40 **Bearer recipient WS**: P2P share, app recipient upgrade with bearer and **no Origin** → `welcome`; same
      without bearer and without Origin → HTTP 403 `forbidden`; cookie + wrong Origin still refused; peer-ready +
      turn-creds; P2P claim with bearer → `X-Share-Mode: p2p`.
- [ ] 41 **Sender status**: wrong secret 403 `bad_secret`; fresh P2P share → `{recipientWaiting:false,
      verifiedUntil:null}`; after a dev proof → `recipientWaiting:true`, `verifiedUntil` = `deadline_at` (± 1 s);
      after the claim and the recipient socket closed → false; claims = 3 → false; after a fallback PUT → 409
      `not_p2p`; closed share → 200 `{status:'closed', recipientWaiting:false}` without a secret.
- [ ] 42 **Per-share grace**: app P2P create (ttl 2) → `sender_grace_min = P2P_APP_SENDER_GRACE_MIN`,
      `/meta.senderKind = 'app'`; sender socket dropped, `sender_left_at` moved back inside the app grace →
      `purgeOnce` → still `active`, a recipient can prove and wait; past it → `closed` (`sender_offline`), as a web
      share; app P2P create with `ttlHours: 24` → 400 `bad_ttl`.
- [ ] 43 **App telemetry**: app sender + recipient sockets; recipient `report{outcome:'done', client:'ios/mobile',
      sink:'vault'}` is stored; a sender report without `client` stores `sender_client = 'android/mobile'`;
      `*_build` = `android-42` / `ios-<build>` whatever the envelope `build`.
- [ ] 44 **Error codes and language**: one request per new code path (§8.1) has a `code`; `Accept-Language: en` →
      English `error` text and `Content-Language: en`; absent → French; `de` → English; verification creation with
      `en` → English `subject` containing `[<nonce8>]`.
- [ ] 45 **`__Host-` cookie** (only when `PUBLIC_URL` is https in the test env; else asserts the plain name):
      `Set-Cookie` name, `Path=/`, `Secure`, no `Domain`; a legacy-named cookie is still accepted; ack clears it.
- [ ] 46 **App links**: with `APPLINKS_*` set → both files 200, `application/json`, exact bodies (§10.2), no
      redirect, also through `http://web`; wrong `Host` → 404; unset → 404.
- [ ] 47 **Verify alias**: `VERIFY_DOMAIN_ALIASES=old.test` → a dev proof addressed to `verify+<nonce>@old.test` →
      `verified`.
- [ ] Update case 6 (`/api/config` shape) and case 9 (cookie name/path).

**Docs**: SPEC already integrated (this change); README (web agent) gets the new env vars.

### 17.2 Web agent (`web/**`, `deploy/**`, compose, README)

**Crypto — `web/public/crypto.js`** (unfrozen for this round, additive only)

- [ ] `parseContainerHead`: `type 'item'` → `{v:2, type:'item', size}`; `file` keeps `itemBundle` (`true` → flag,
      absent/`false` → plain, other → `bad_container`); a valid head with an unknown **string** `type` →
      `ShareFormatError('unsupported_type')`; missing/non-string type stays `bad_container` (AMENDMENT-item §3).
- [ ] `parseItem(bytes)` → `{name, icon?, fields[]}` (AMENDMENT-item §1.2–§1.3: ≤ 1 MiB, ≤ 1024 fields, unknown
      members ignored, attachment kinds or `file` in an `item` → `bad_container`, icon PNG/JPEG magic ≤ 65 536 B).
- [ ] `packContainerHead` unchanged (the web never sends items).

**Engine — `web/public/p2p/osp.js`, `p2p/session.js`** (minimal)

- [ ] Recipient `onRecordZero`: carry `itemBundle` into `this.meta` and the `offer` event (still `file` only).

**Recipient page — `web/public/receive.js`, `s.html`, `app.css`**

- [ ] Server mode `item`: render title, icon (`Blob` of the sniffed type, `URL.createObjectURL`, never HTML/SVG),
      one row per field (label, value masked per §1.3 with reveal + copy, `note` keeps line breaks); then ack as for
      text. No field value in URL, title, logs or telemetry.
- [ ] Bundle notice (server and Direct, `itemBundle: true`): "Ce fichier contient un fichier texte avec les valeurs
      en clair (mots de passe compris). Supprimez-le après usage." next to the download.
- [ ] `unsupported_type`: "Ce contenu nécessite une version plus récente : mettez à jour oneSafe ou ouvrez le lien
      dans un navigateur." (keep the session, no ack); `bad_container` copy unchanged.
- [ ] Offline sender copy by `/meta.senderKind` (`app`: "L'expéditeur doit rouvrir oneSafe pour que le transfert
      démarre.").
- [ ] DOM contract for e2e-browser: `#item-view`, `#item-name`, `#item-icon`, `.item-field[data-kind][data-masked]`,
      `.item-reveal`, `.item-copy`, `#bundle-note`, `#unsupported-type`.

**EN locale — `web/public/i18n.js` (new), every page and module that renders text**

- [ ] FR + EN dictionaries for `index.html`, `s.html`, `securite.html`, `create.js`, `receive.js`, `securite.js`,
      `ui.js`, §9.10 copy and `p2p/errors.js` messages; language from `navigator.languages` (first `fr`/`en`, else
      `en`), never from the URL or the share; `<html lang>` set at load; no inline script (CSP).
- [ ] Server `error` texts already arrive in the page's language (the browser sends `Accept-Language`).

**`/securite` — `web/public/securite.html`, `securite.js`**

- [ ] `#application` section and the "Voit" addition (§13), FR + EN.

**Tests — `web/test/`**

- [ ] `item.test.mjs` over `vectors/item-v1.json`: `items[]` (decrypt `blobHex` with the `inputs`, check
      `payloadHex`, `parseContainerHead` → `item`, `parseItem` equals `item`); `heads[]` (`headJson` → `result`:
      `item` / `itemBundle` / `file` / `unsupported_type` / `bad_container`); `itemDecode[]` (`json` → `ok` or the
      error); `bundles[]` (`headJson` parses with `itemBundle: true`; encrypting the payload with the fixed salt gives
      `blobSha256`). `bundleReader` is native-only (the web never parses the zip).
      `web/test/tools/item_v1_vectors.py` stays byte-identical to the monorepo copy (A13 drift check).

**nginx — `web/default.conf.template`**

- [ ] Two exact locations before `location /`:
      `location = /.well-known/apple-app-site-association { proxy_pass http://backend:3000; proxy_set_header Host
      $host; proxy_set_header X-Forwarded-For $remote_addr; proxy_set_header X-Forwarded-Proto $scheme; }` and the
      same for `= /.well-known/assetlinks.json`. No `add_header`, no `expires`, no redirect.
- [ ] `deploy/nginx-demo.conf`: nothing to add (443 `location /` proxies everything); do not add a
      `/.well-known/` redirect on 443. New production vhost `deploy/nginx-onesafe-share.com.conf` (same shape,
      hosts `onesafe-share.com` / `verify.onesafe-share.com`, own certificate).

**Compose / env / README**

- [ ] backend env: `APP_*_MIN_CLIENT`, `APP_*_SOFT_CLIENT`, `APPLINKS_IOS_APP_IDS`, `APPLINKS_IOS_APP_CLIP_IDS`,
      `APPLINKS_ANDROID`, `VERIFY_DOMAIN_ALIASES`, `PUBLIC_URL_ALIASES` (`docker-compose.yml`,
      `docker-compose.prod.yml`, `.env.example`, `oss deploy` prod template backfill).
- [ ] README: native clients section (bearer, `X-Share-App`, upgrade gate, app links, fingerprints to fill), env table.

**Browser e2e — `e2e-browser/`**

- [ ] `@pr`: server-mode `item` share (created through the API with an `item` container built in the test from
      `i-basic.itemJson` with `crypto.js` `encryptStored`) renders masked fields, reveal and copy; a server-mode file
      share whose head carries `"itemBundle":true` shows `#bundle-note`; a head with `"type":"future"` shows
      `#unsupported-type` and sends no ack; EN locale (`locale: 'en-US'`) shows English texts on both pages;
      `senderKind: app` copy (share created with an `X-Share-App` header from the test).

## 18. Open points (do not block)

- Real SHA-256 signing fingerprints (Play App Signing + beta keystore) — Lunabee.
- Production deployment (`onesafe-share.com`, `verify.onesafe-share.com`, MX, certificate, vhost).
- `softClient` UX in the apps (issue 12); sender notification e-mails in English (mail disabled in prod).
- Apps: webmail hint (C6), iOS `/securite` (C7), optional
  `client: "android/mobile"` and a real `build` in the envelope.
