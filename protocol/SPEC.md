# OneSafe Share — P2P ("Direct") mode, release 1a — implementation contract

Status: **binding contract for release 1a** (revision `1a-r3`, 2026-10-13 — `r2` applied the spec review:
fingerprint strictness, renegotiation binding, ack-token `done`, join/claim races, reconciliation, TURN/relay caps,
fallback hygiene, sink robustness; `r3` applies the **UX addendum** U1, U4–U12, see §18 and its changelog §18.0;
`r4` (2026-10-14) applies the **native clients amendment** native-1 … native-13, see §19 and
`oneSafe6_common/share-protocol/AMENDMENT-native.md`, which is authoritative for every native-client detail, plus
`oneSafe6_common/share-protocol/AMENDMENT-item.md` for the `item` container; `r5` (2026-10-19) lets Direct carry `text` and `item`
containers too, see §20).
Inputs: `decisions/p2p-decisions.md` (20 locked decisions, wins on conflict), `decisions/p2p-ux-addendum.md` (U-items;
where an item amends a decision — U9 proof window, U10 verified deadline, U11 re-claim without a new proof — the
addendum wins for that point only), `decisions/p2p-research.md`, `decisions/p2p-research-branches.json`, plus the
orchestrator's correction (ack **commitment**, §2.9).
This file is the single source of truth for byte formats, wire messages, endpoints, close codes, env vars,
DDL and module APIs. A stage that must deviate updates this file in the same change and says so.

Conventions:

- MUST / MUST NOT / SHOULD / MAY as in RFC 2119.
- `KiB` = 1024 B, `MiB` = 1024² B, `GiB` = 1024³ B. All integers on the wire are **big-endian**.
- `b64` = RFC 4648 §4 base64 **with** padding (as today for K2). `b64url` = RFC 4648 §5 base64url **without** padding.
- `hex` = lowercase hexadecimal.
- `‖` = byte concatenation. `UTF8(s)` = UTF-8 bytes of string `s`. `u8/u16/u32(n)` = big-endian unsigned integer.
- User-facing copy is **French** (vouvoiement, same tone as today). Code, comments, logs, error `code`s: English.

---

## 0. Scope of release 1a

In scope (decision 20, "1a"):

- `share-v2` streaming AEAD for **both** modes (server and P2P); v1 removed, pre-v2 rows purged once (§7.2).
- One-read + **ack commitment** model for both modes; max 3 claims per share; `maxReads` fixed to 1.
- Signaling over WebSocket (`@fastify/websocket`), cross-instance relay via Postgres `NOTIFY` per share channel.
- OSP/1 over one WebRTC DataChannel, key confirmation bound to both DTLS fingerprints.
- Recipient sinks: Chromium desktop `showSaveFilePicker` → service-worker download under `/dl/` (Firefox desktop/Android,
  Android Chrome, Brave) → memory sink (1 GiB desktop / 256 MiB mobile). **Safari / all iOS browsers use the memory sink in 1a.**
- coturn on **3478 udp/tcp only**, TURN REST credentials, relay-room cap.
- In-place fallback "Déposer sur le serveur à la place" (≤ 25 MiB).
- ~~Feature flag `P2P_MODE=off|internal|on` (+ beta code)~~ (removed, see *No gate* below), IP denylist, abuse contact,
  operator tooling, telemetry.
- Bug fixes listed in §14.

Out of scope (1b / separate projects) — MUST NOT be implemented now: iOS service-worker sink, "Masquer mon IP"
(forced relay toggle), WebKit CI job, legal/privacy page + DPO sign-off, TURN/TLS on 443
(`turns:`), multi-file, recipient reload-resume, multi-PeerConnection striping, worker-hosted OSP engine.

**Amendment native (r4).** The oneSafe 6 apps (Android, iOS) are full senders and recipients of the same protocol
(share-v2 + signaling + OSP/1 + WebRTC + TURN; A1, A2). They identify themselves with `X-Share-App` and use a bearer
recipient session; the web behaviour is unchanged unless a section says otherwise. Contract:
`AMENDMENT-native.md`; summary in §19.

**No gate (2026-10-14, product decision).** Direct mode and native app access are **always on**. `P2P_MODE`
(`off`/`internal`/`on`), `P2P_BETA_CODE`, the beta-code check (403 `beta_required`), 503 `p2p_disabled` / 4403
`p2p_disabled`, the per-platform flags `APP_ANDROID_MODE` / `APP_IOS_MODE` and 503 `app_disabled` are removed; a
leftover variable is ignored with a startup warning, a `betaCode` sent by an older client is ignored. `/api/config`
drops `platforms` and keeps `p2p` as the constant `"on"` (deprecated; no current client reads it). Still in
force: 400 `bad_app`, 426 `upgrade_required` (`APP_*_MIN_CLIENT`) and `APP_*_SOFT_CLIENT` (compatibility, not
gating). Operator kill switches: `P2P_IP_DENYLIST`, `oss share-close <id>`, empty `TURN_URLS` (STUN only), or taking
the service down (§8.3). Sections below are updated in place; history in `decisions/p2p-decisions.md`.

---

## 1. End-to-end flows

### 1.1 Actors and secrets

| Secret | Size | Created by | Lives in | Never goes to |
|---|---|---|---|---|
| K1 | 32 B | sender browser | link fragment `#b64url(K1)`; recipient tab `sessionStorage['k1:<shareId>']`; sender JS memory | server |
| K2 | 32 B | sender browser | server (`share.k2_wrapped`, KEK-wrapped); released by `claim` | — |
| senderSecret | 32 B | server (P2P create) | sender JS memory only (never storage, never URL) | logs; NULLed server-side on fallback (§5.9) |
| cancelToken | 32 B | server (P2P create) | sender tab `sessionStorage` (reload marker) | logs; NULLed server-side on fallback (§5.9) |
| ackToken | 32 B | derived (§2.9) | recipient memory; server stores only `sha256(ackToken)` | logs, OSP frames, telemetry, URLs, browser storage; signaling only in the server's `done` to the sender (§4.4) |
| verification cookie `__Host-osv_<nonce>` (r4; `osv_<nonce>` over http dev) | 32 B | server | HttpOnly cookie, `Path=/` (r4, required by the prefix; was `/api/verifications/<nonce>`), `Max-Age` 3000 s at creation, share TTL after a claim (§18.5), cleared on ack | JS, browser storage (the page may store the **nonce**, never the cookie, §18.6) |
| `sessionToken` (r4, apps only) | 32 B | server (same value as the cookie would hold) | app, encrypted in the safe, sent as `Authorization: Bearer` | logs, URLs, cookies |

**Amendment native-2 (r4).** The table above describes the web. Native apps MAY persist K1, K2, senderSecret,
cancelToken, transferId and the recipient `sessionToken` **encrypted under the safe's key hierarchy**, wiped on any
terminal state; the ackToken is never persisted and K2 is never stored by a recipient (`AMENDMENT-native.md` §2).
**Amendment native-5 / native-11 (r4):** bearer session for apps and the `__Host-` cookie, `AMENDMENT-native.md`
§5 and §11.

### 1.2 P2P sequence (normative ordering)

```
Sender tab                         Server (REST + WS + NOTIFY)                   Recipient tab
----------                         ---------------------------                   -------------
POST /api/shares (mode p2p, no body) ─▶ store share, K2, ackCommit, hashes
◀─ 201 {senderSecret, cancelToken}
WS /api/shares/:id/signal  hello{secret} ─▶ presence=online
◀─ welcome
                                                                     GET /meta (mode, presence, size)
                                                                     capability check (sink vs size)
                                                                     POST /verifications → DKIM mail → verified
◀─ verification{pending|verified}     (live attempts)
                                    WS /api/verifications/:nonce/signal  ◀── cookie + Origin (preValidation)
                                    check 1: verified, deadline, share active
                                    hello{} ─▶ welcome
◀─ peer-ready + turn-creds            ── both present ──                  peer-ready + turn-creds ─▶
create RTCPeerConnection NOW (no IP left before DKIM)
offer ─────────────────────────────▶ relay (sanitized) ─────────────────────────▶ answer
◀─────────── candidates (trickle, sanitized, both ways) ───────────▶
════════════════ DataChannel "osp" (negotiated id 0) opens ════════════════
HELLO ─────────────────────────────────────────────────────────────────▶
◀───────────────────────────────────────────────────────────────── HELLO
                                    POST /verifications/:nonce/claim ◀── check 2 (live sender + joined socket)
◀─ claimed                          ── 200, X-Share-K2, X-Share-Mode: p2p ──▶
CONFIRM (HMAC, both DTLS fps) ◀──────────────────────────────────────▶ CONFIRM   (each verifies the other)
MANIFEST (transferId, run header) ─────────────────────────────────────▶
◀───────────────────────────────────── START{fromRecord:0} + ACK{0, credit 1}
DATA 0 (record 0 = encrypted container head + first bytes) ────────────▶ decrypt record 0
                                                                     show "Enregistrer {nom} ({taille})"
                                                                     click → sink chosen (user gesture)
◀───────────────────────────────────── ACK{1, 1+256}
DATA 1..N-1 (credit window, ACK every 16 written records) ─────────────▶ write to sink
DATA N-1 (FINAL) ──────────────────────────────────────────────────────▶ verify final record, write it
◀───────────────────────────────────── ACK{N, N}   (sender: finalizing)
                                                                     decoder.finish(), sink.close() (commit)
◀─────────────────────────────────────────────────────────────── COMPLETE
                                    POST /verifications/:nonce/ack {ackToken} ◀── sha256 == ackCommit ?
                                    share exhausted, K2 NULL, notify 'done'
◀─ done{ackToken} → sender checks it → done           done{} ─▶ (both: then WS close 1000)
```

Rules:

- The sender MUST NOT create its `RTCPeerConnection` before receiving `peer-ready`.
- The recipient MUST claim only after the DataChannel is open; claim before CONFIRM (CONFIRM needs K2).
- No bulk DATA (index ≥ 1) flows before the recipient's explicit "Enregistrer" click (credit = 1 until then).
  r5: this gate applies to `file` containers; a `text` or `item` container is received without a click (§3.3 step 6).
- The read is counted **only** when the server accepts the ackToken (or, without an ack, when the sender closes a
  share it has proof of delivery for, §3.3 step 8). Failure before that never burns the read.
- The sender reaches `done` only on a `done` carrying the valid ackToken, or 60 s after an in-band COMPLETE
  (close `delivered`); a bare server `done` is never trusted (§3.3 step 8).

### 1.3 Server-mode sequence

```
Sender: keys → container → encryptStored (mode 0) → POST /api/shares (octet-stream body, X-Share-Meta)
Recipient: /meta → verification → claim → 200 body = stored blob, X-Share-K2, X-Share-Mode: server
           decryptStored → parse container → show text / offer file → POST /ack {ackToken}
Server: claim does NOT consume the read; ack → exhausted (ciphertext + K2 NULL);
        no ack within 10 min of the last claim → purge sets exhausted, ciphertext + K2 NULL.
```

### 1.4 In-place fallback (decision 12)

When P2P fails, `declaredSize ≤ 25 MiB` and no `auth_failed` occurred (§3.5), the sender page offers "Déposer sur le
serveur à la place": it encrypts a stored blob (**mode byte 0**, fresh salt) with the same shareId/K1/K2,
`PUT /api/shares/:id/ciphertext` (sender secret), the share switches to `mode='server'` and loses its sender
credentials, the server sends `mode-changed` to both sockets and closes them, and the recipient's still-valid verified
session claims normally (no new proof), §5.9.

- After a P2P failure the recipient engine stays in `failed{awaitingFallback:true}` with its signaling socket open
  (§3.5), so it sees `mode-changed` and reaches `switched` without a new proof.
- A recipient session that **never claimed** can pick up the fallback only before its verified deadline
  (`deadline_at`, = proof + 30 min for a session proven on a Direct share, §18.5); after that it needs a new proof. A
  session that claimed (P2P) stays valid while the share is active (§5.7 fallback re-claim).
- Once the PUT has returned 200 the sender page disarms its close-on-exit machinery (§9.6): closing the tab after a
  fallback never destroys the server copy.

---

## 2. `share-v2` format

### 2.1 Constants

| Name | Value |
|---|---|
| `MAGIC` | `0x4F 0x53` (ASCII "OS") |
| `FORMAT_VERSION` | `0x02` |
| `HEADER_BYTES` | 24 |
| `RECORD_BYTES` (plaintext record size, R) | **65 472** (= 64 KiB − 64) |
| `TAG_BYTES` | 16 |
| `RECORD_CT_BYTES` (ciphertext of a full record) | 65 488 |
| `MODE_SERVER` / `MODE_P2P` | `0x00` / `0x01` |
| `MAX_CONTAINER_HEAD_JSON` | 4096 B |
| Cipher | AES-256-GCM, 96-bit nonce, 128-bit tag, **empty AAD** |
| KDF | HKDF-SHA-256 |

The record size is not negotiated and appears nowhere on the wire; changing it requires a new `FORMAT_VERSION`.

### 2.2 Cleartext run header (24 B)

```
 offset  0      2      3      4               8                                24
        +------+------+------+---------------+--------------------------------+
        | 'O' 'S' | 0x02 | 0x00 | 00 00 00 00 |          salt (16 B)          |
        +------+------+------+---------------+--------------------------------+
          magic   ver   flags   reserved        fresh CSPRNG bytes per run
```

- `flags` MUST be `0x00`; `reserved` MUST be four `0x00`. Decoders reject anything else (`bad_header`).
- `version` ≠ `0x02` → `unsupported_version`.
- The header is authenticated through the HKDF `info` (§2.3), not by AAD.
- **A run** = one encryption session with one salt. Every (re)start of an encryption (each stored blob, each P2P
  `MANIFEST`) is a new run with a new salt generated **inside** the encoder.

### 2.3 Run key

```
ikm  = K1 (32 B) ‖ K2 (32 B)
salt = header[8..24]                         (16 B)
info = UTF8("share-v2")                       8 B   73 68 61 72 65 2d 76 32
     ‖ 0x00                                   1 B
     ‖ mode                                   1 B   0x00 server | 0x01 p2p
     ‖ u16(len(S)) ‖ S                        2+22 B  S = UTF8(shareId)
     ‖ u16(len(E)) ‖ E                        2+n B   E = UTF8(recipient.trim().toLowerCase())
     ‖ header                                 24 B  (the full cleartext header of this run)
runKey = HKDF-SHA-256(ikm, salt, info, L = 32)  → AES-256-GCM key
```

`info` length = 60 + n. Implementations derive with `deriveBits` (so vectors can expose `runKey`) then import as AES-GCM.

Recipient normalization is exactly: ECMAScript `String.prototype.trim()` then `String.prototype.toLowerCase()`
(locale-independent, full Unicode default case mapping), **no** Unicode normalization (no NFC/NFKC). `n = len(E)` is the
**UTF-8 byte count**, never the UTF-16 length. The server stores the recipient normalized with the same JS code
(`routes/shares.ts`), and the recipient takes `E` from the claim's `X-Share-Recipient` header (percent-encoded, §5.7).
Phase 4 (Swift/Kotlin) MUST reproduce this exactly; the non-ASCII vector `p-1-utf8-recipient` (§2.10) pins it.

### 2.4 Records and nonces

Payload `P` of length `L` (bytes) is split into `N = max(1, ⌈L / 65472⌉)` records:

- records `0 … N−2` carry exactly 65 472 plaintext bytes;
- record `N−1` (the **final** record) carries `L − (N−1)·65472` bytes: in `[1, 65472]` when `L > 0`,
  and **0 only when `L = 0`** (then `N = 1`). A payload that is an exact multiple of R ends with a **full** final record.

Nonce of record `i` (12 B):

```
 0                                           11   12
+---------------------------------------------+----+
|  i as an 88-bit big-endian unsigned integer  | F  |     F = 0x01 for the final record, 0x00 otherwise
+---------------------------------------------+----+
```

`ct_i = AES-256-GCM-Encrypt(runKey, nonce_i, aad = empty, pt_i)` (= `pt_i ‖ tag`, length `len(pt_i) + 16`).
Implementations MUST support `i ≤ 2³² − 1` (OSP uses u32 indices).

### 2.5 Container (payload of both modes)

```
P = u32(h) ‖ headJSON (h bytes, UTF-8) ‖ content
headJSON (file) = {"v":2,"type":"file","name":<string>,"mime":<string>,"size":<content bytes>}
headJSON (text) = {"v":2,"type":"text","size":<content bytes>}
```

- Encoders MUST emit keys in exactly that order via `JSON.stringify` (vectors are byte-exact).
- `h ≤ 4096`. Sender truncates `name` to 255 UTF-16 code units and `mime` to 127 (a longer or empty mime becomes
  `application/octet-stream`). Text content is `UTF8(text)`.
- Decoders: `4 + h ≤ len(pt_0)` (the head is always entirely inside record 0, since `h ≤ 4096 < R`),
  `v === 2`, `type ∈ {"file","text"}`, `size` a safe non-negative integer, and at end of stream
  `L − 4 − h === size`; otherwise `bad_container`.
- `name`/`mime` are untrusted: the recipient sanitizes the name (§9.6) and **never** uses the declared mime for a
  download (`application/octet-stream` always).
- Record 0 therefore holds the encrypted metadata plus the first content bytes.

**Amendment native-3 (r4)** — normative text `oneSafe6_common/share-protocol/AMENDMENT-item.md`, vectors `web/test/vectors/item-v1.json`
(generator `web/test/tools/item_v1_vectors.py`):

```
headJSON (item)        = {"v":2,"type":"item","size":<content bytes>}         content = UTF8(itemJSON), ≤ 1 MiB
headJSON (item bundle) = {"v":2,"type":"file","name":<string>,"mime":"application/zip","size":<n>,"itemBundle":true}
```

- Decoders accept `type ∈ {"file","text","item"}`; `itemBundle` (file only, written only when `true`) absent/`false`
  → plain file, `true` → bundle notice, any non-boolean → `bad_container`.
- A head that passes every other check but whose `type` is a **string** other than those three → `unsupported_type`
  (not `bad_container`): the recipient keeps its session and sends no ack. A missing or non-string `type` stays
  `bad_container`.
- ~~Direct mode carries `file` containers only~~ — **amendment r5 (§20):** Direct carries `text`, `item` and `file`
  containers (record 0 = container head, as for files); the recipient keeps `text`/`item` content in a bounded memory
  sink (§3.3 step 6, §3.6).
- The server never parses containers: nothing changes in `validateStoredBlob` or the 25 MiB limit.

### 2.6 Stored blob (server mode)

`blob = header (24 B) ‖ ct_0 ‖ ct_1 ‖ … ‖ ct_{N−1}`, encrypted with **mode 0**. Length `S(L) = 24 + L + 16·N(L)`.

Server-mode size budget: content ≤ 25 MiB = 26 214 400 B → `L ≤ 26 218 500` → `N ≤ 401` →
`S ≤ 26 224 940` ≤ `config.maxCiphertextBytes` = 25 MiB + 64 KiB = **26 279 936** (unchanged; both nginx layers
already allow 26m). The server enforces `byteLength ≤ 26 279 936`; the client enforces content ≤ 26 214 400.

Server structural check (no key needed), `validateStoredBlob(buf)` → ok | error code:

1. `len ≥ 40` else `bad_ciphertext`;
2. header magic/version/flags/reserved exact (§2.2) else `bad_ciphertext`;
3. `C = len − 24`, `r = C mod 65488`: valid iff `C == 16` or `r == 0` or `r ≥ 17`; else `bad_ciphertext`.

### 2.7 Decoder rules (all implementations)

| Situation | Result |
|---|---|
| Stored blob shorter than 40 B, or a trailing partial record (`1 ≤ r ≤ 15`, e.g. 1 byte appended or cut mid-record) | `truncated` |
| Bad magic / flags / reserved | `bad_header` |
| Version ≠ 2 | `unsupported_version` |
| Any GCM failure (wrong key, mode, shareId, recipient, header tamper, reorder, drop, truncation exactly at a record boundary, ≥ 17 appended bytes, appended record) | `auth` |
| Final record of 16 B (empty) while `N > 1` (`r == 16`, e.g. 16 bytes appended) | `empty_final` |
| Record-level API: a record after the final one | `trailing_data` |
| Record-level API: `finish()` without a final record | `truncated` |
| Record-level API: index ≠ expected next index | `bad_index` |
| Record-level API: non-final ciphertext ≠ 65 488 B, or final ∉ [16, 65 488] (16 only at index 0) | `bad_length` |
| Container violations (§2.5) | `bad_container` |
| Valid head with an unknown string `type` (r4, amendment native-3) | `unsupported_type` |
| Encoder misuse (seal after final, non-sequential index, wrong plaintext length) | `state` |

Stored blob: structural checks first (`C = len − 24`, `r = C mod 65488`: `C < 16` or `1 ≤ r ≤ 15` → `truncated`;
`r == 16 ∧ C > 16` → `empty_final`), then the record ending at EOF is decrypted with `F = 1`, every earlier one with
`F = 0`. Appending ≥ 17 bytes or a whole record shifts the structure so the true final record is decrypted with `F = 0`
→ `auth`. Vectors MUST cover +1 byte, +16, +17, +1 duplicated record, truncation at a boundary, truncation mid-record.

### 2.8 Key confirmation (P2P only)

```
confirmKey = HKDF-SHA-256(ikm = K1 ‖ K2, salt = UTF8(shareId), info = UTF8("share-v2-confirm"), L = 32)   → HMAC-SHA-256 key
```

MAC input — fixed 127 bytes:

```
 off len  field
   0  12  UTF8("OSP1-confirm")
  12   1  0x00
  13   1  author role: 0x01 = sender, 0x02 = recipient   (role of the party that SENDS this CONFIRM)
  14  32  sender DTLS certificate fingerprint, sha-256, raw bytes
  46  32  recipient DTLS certificate fingerprint, sha-256, raw bytes
  78  16  transferId (raw 16 B; on the wire it is 32 hex chars)
  94   1  negotiated OSP version (0x01)
  95  32  transcriptHash (below)
 127
transcriptHash = SHA-256( u32(len(HELLO_s)) ‖ HELLO_s ‖ u32(len(HELLO_r)) ‖ HELLO_r )
                 HELLO_s / HELLO_r = the sender's / recipient's HELLO frame exactly as on the wire (2-byte frame header
                 included); the u32 length prefixes make the split unambiguous for any parser
mac = HMAC-SHA-256(confirmKey, input)   (32 B, sent as b64url in CONFIRM)
```

**Roles.** A side MACs its own CONFIRM with its **local** role byte and verifies the peer's CONFIRM with the role
**opposite to its local role** (the sender verifies with `0x02`, the recipient with `0x01`). The role byte is **never**
taken from the peer's HELLO. A peer HELLO whose `role` is not the expected opposite role → `ABORT{protocol}`.
Comparison via `crypto.subtle.verify('HMAC', …)`.

**Fingerprint parsing** (`parseSdpFingerprint(sdp)`, applied to the local and the remote description alike): split the
SDP into lines (`\r\n` or `\n`) and consider **every** line that starts with `a=fingerprint:` (case-insensitive), at
session or media level. Each such line MUST match
`/^a=fingerprint:sha-256 ([0-9A-F]{2}(?::[0-9A-F]{2}){31})\r?$/i` (exactly 32 pairs), and all of them MUST carry the
same value (compared as bytes). Any of these fails closed with `ShareFormatError('fingerprint')`: zero lines, another
algorithm (e.g. an added `sha-512` line), a malformed line, or two distinct values. The engine maps a `fingerprint`
error to `ABORT{auth_failed}` (§3.5: no retry, no fallback). Rationale: browsers may check DTLS against **any** listed
digest (Firefox) or the last/media-level one (libwebrtc), so ignoring a line would let a MITM server add its own
certificate next to the real one.

**Source of the fingerprints.** Read from `pc.currentLocalDescription.sdp` / `pc.currentRemoteDescription.sdp`, and
only while `pc.signalingState === 'stable'` (during a renegotiation `localDescription`/`remoteDescription` return the
**pending** description). The sender uses (local, remote) as (sender, recipient); the recipient uses (remote, local).

**Binding is fixed per `pc` generation.** `channelBinding` is captured when CONFIRM runs for a `pc` generation and
never changes for that generation:

- Before every `setRemoteDescription` on a generation whose CONFIRM was sent or verified (tier-1 offers/answers, any
  renegotiation), the engine runs `parseSdpFingerprint` on the **incoming** SDP. If it fails or differs from
  `channelBinding.remote`, the SDP is **not** applied, the `pc` is closed and the session aborts with
  `ABORT{auth_failed}` (no tier-2 retry, `canFallback = false`).
- After every `setLocalDescription` on such a generation, the local fingerprint MUST equal `channelBinding.local`, with
  the same reaction.
- If the DTLS transport (`pc.sctp?.transport`, an `RTCDtlsTransport`, where available) leaves `connected` after
  CONFIRM (to `new`, `connecting`, `failed` or `closed`), that is a tier-2 event (new PC, new HELLO/CONFIRM), never a
  silent continuation.
- Optional hardening (SHOULD, where `pc.sctp.transport.getRemoteCertificates` exists): require
  `SHA-256(DER of the first remote certificate) === channelBinding.remote`; a mismatch is `auth_failed`.

A server that substitutes or adds fingerprints makes the two MAC inputs differ (or fails parsing) → `auth_failed`;
it never receives ciphertext.

### 2.9 Ack token and commitment (both modes) — orchestrator correction

```
ackToken  = HKDF-SHA-256(ikm = K1 ‖ K2, salt = UTF8(shareId), info = UTF8("share-v2-ack"), L = 32)
ackCommit = SHA-256(ackToken)                                   (32 B)
```

- Sender sends `ackCommit` (b64) at creation; the server stores it in `share.ack_commit`.
- After the recipient has decrypted **and verified the final record** (P2P: and closed the sink successfully;
  server mode: decrypted the whole blob and parsed the container), it derives `ackToken` and POSTs it (b64url) on its
  verified, cookie-bound session (§5.8). The server compares `SHA-256(ackToken)` with `ack_commit` in constant time.
- The server never has K1, so it cannot forge or verify anything but the commitment. Same mechanism in both modes.
- After accepting it, the server forwards the token to the P2P sender in `done{ackToken}` (§4.4); the sender compares it
  with its own `deriveAckToken` (constant time), which proves the recipient finished. That is the token's only other
  appearance: it MUST NOT appear in OSP frames, other signaling messages, telemetry, logs, URLs or browser storage.

### 2.10 Test vectors — `web/test/vectors/share-v2.json`

Generated by `node web/test/gen-vectors.mjs` (deterministic; overwrites the file), checked by
`web/test/crypto.test.mjs` (`node --test "web/test/**/*.test.mjs"` — the quoted glob is required: on Node 22 a
directory argument fails, and the bare default pattern would also run `gen-vectors.mjs`) and by the e2e TypeScript
mirror (§12.3). Test files end in `.test.mjs`; helpers and `gen-vectors.mjs` MUST NOT.
The generator may pass a fixed `salt` to the encoder (the only legitimate use of that option, §9.1) and may
compute raw records with WebCrypto directly to craft negative cases.

r4 (amendment native-3): `web/test/vectors/item-v1.json` (item JSON, heads, item bundles, bundle reader) is generated
by the independent Python reference `python3 -I web/test/tools/item_v1_vectors.py > web/test/vectors/item-v1.json`
(same fixed inputs as `share-v2.json`; needs the `cryptography` package) and checked by `web/test/item.test.mjs`.
Both files are copies of the monorepo's canonical `oneSafe6_common/share-protocol/` and stay byte-identical (A13).

Fixed inputs:

| Field | Value |
|---|---|
| `k1` | bytes `0x00 … 0x1f` |
| `k2` | bytes `0x20 … 0x3f` |
| `shareId` | `oneSafeShareVector0001` (22 chars) |
| `recipient` (raw) | `" Alice.Test@Dev.TEST "` → normalized `alice.test@dev.test` |
| `recipientUtf8` (raw) | `" Łukasz.Élan@Dev.TEST "` → normalized `łukasz.élan@dev.test` (20 UTF-16 units, **22** UTF-8 bytes) |
| `salt` (run A) | bytes `0x40 … 0x4f` |
| `salt` (run B, resume) | bytes `0x50 … 0x5f` |
| payload pattern | `byte[j] = j % 251` |
| confirm fps | sender `0xa0 … 0xbf`, recipient `0xc0 … 0xdf`; transferId `0xe0 … 0xef` |

JSON schema (all byte strings in `hex`):

```jsonc
{
  "format": "share-v2",
  "vectorsVersion": 1,
  "constants": { "headerBytes": 24, "recordBytes": 65472, "tagBytes": 16, "magic": "4f53", "formatVersion": 2 },
  "inputs": { "k1": "…", "k2": "…", "shareId": "…", "recipient": " Alice.Test@Dev.TEST ",
              "recipientNormalized": "alice.test@dev.test",
              "recipientUtf8": " Łukasz.Élan@Dev.TEST ", "recipientUtf8Normalized": "łukasz.élan@dev.test",
              "saltA": "…", "saltB": "…", "payloadPattern": "byte[j] = j % 251" },
  "positive": [
    { "name": "p-0",  "mode": 0, "salt": "<saltA>", "payloadLength": 0,
      "header": "…", "info": "…", "runKey": "…", "records": 1,
      "nonceFirst": "…", "nonceLast": "…",
      "blobLength": 40, "blobSha256": "…", "blobHex": "…"   // blobHex only when blobLength ≤ 2048
    }
    // required names: p-0, p-1, p-R-1 (65471), p-R (65472), p-R+1 (65473), p-2R (130944),
    //                 p-3R+17 (196433), p-1-mode1 (L=1, mode 1),
    //                 p-1-utf8-recipient (L=1, mode 0, recipient = inputs.recipientUtf8; `info` and `runKey` exposed,
    //                 `info` length = 60 + 22 = 82)
  ],
  "containers": [
    { "name": "c-text", "head": {"type":"text"}, "text": "top secret",
      "headJson": "<utf8 of the JSON>", "payloadHex": "…", "blobSha256": "…", "blobHex": "…", "mode": 0, "salt": "<saltA>" },
    { "name": "c-file", "head": {"type":"file","name":"contrat signé.pdf","mime":"application/pdf"},
      "contentLength": 100, "payloadHex": "…", "blobSha256": "…", "blobHex": "…", "mode": 0, "salt": "<saltA>" }
  ],
  "resume": [
    { "name": "r-p2p-from-2", "mode": 1, "salt": "<saltB>", "payloadLength": 196433, "startIndex": 2,
      "header": "…", "records": [ { "index": 2, "final": false, "ctSha256": "…" },
                                  { "index": 3, "final": true,  "ctSha256": "…", "ctLength": 33 } ] }
  ],
  "negative": [
    { "name": "n-append-byte",      "base": "p-2R",    "mutation": { "op": "append", "hex": "00" },             "error": "truncated" },
    { "name": "n-append-16",        "base": "p-2R",    "mutation": { "op": "append", "hex": "00…00 (16 B)" },   "error": "empty_final" },
    { "name": "n-append-17",        "base": "p-2R",    "mutation": { "op": "append", "hex": "00…00 (17 B)" },   "error": "auth" },
    { "name": "n-append-record",    "base": "p-2R",    "mutation": { "op": "duplicateLastRecord" },             "error": "auth" },
    { "name": "n-trunc-boundary",   "base": "p-2R",    "mutation": { "op": "dropLastRecord" },                  "error": "auth" },
    { "name": "n-trunc-mid",        "base": "p-R+1",   "mutation": { "op": "truncate", "length": 65522 },       "error": "truncated" },
    { "name": "n-swap-records",     "base": "p-3R+17", "mutation": { "op": "swapRecords", "i": 0, "j": 1 },     "error": "auth" },
    { "name": "n-drop-record-0",    "base": "p-3R+17", "mutation": { "op": "dropRecord", "i": 0 },              "error": "auth" },
    { "name": "n-flip-tag",         "base": "p-1",     "mutation": { "op": "xor", "offset": 39, "mask": "01" }, "error": "auth" },
    { "name": "n-flip-salt",        "base": "p-1",     "mutation": { "op": "xor", "offset": 8, "mask": "01" },  "error": "auth" },
    { "name": "n-reserved",         "base": "p-1",     "mutation": { "op": "xor", "offset": 4, "mask": "01" },  "error": "bad_header" },
    { "name": "n-flags",            "base": "p-1",     "mutation": { "op": "xor", "offset": 3, "mask": "01" },  "error": "bad_header" },
    { "name": "n-magic",            "base": "p-1",     "mutation": { "op": "xor", "offset": 0, "mask": "01" },  "error": "bad_header" },
    { "name": "n-version",          "base": "p-1",     "mutation": { "op": "set", "offset": 2, "hex": "03" },   "error": "unsupported_version" },
    { "name": "n-wrong-mode",       "base": "p-1",     "decryptWith": { "mode": 1 },                            "error": "auth" },
    { "name": "n-wrong-recipient",  "base": "p-1",     "decryptWith": { "recipient": "bob@dev.test" },          "error": "auth" },
    { "name": "n-wrong-shareid",    "base": "p-1",     "decryptWith": { "shareId": "oneSafeShareVector0002" },  "error": "auth" },
    { "name": "n-wrong-k1",         "base": "p-1",     "decryptWith": { "k1": "ff…ff" },                        "error": "auth" },
    { "name": "n-empty-final",      "crafted": "N=2: full record 0 + encrypted empty final record 1", "blobHex": "…", "error": "empty_final" }
  ],
  "recordApi": [
    { "name": "ra-after-final",   "error": "trailing_data" },
    { "name": "ra-no-final",      "error": "truncated" },
    { "name": "ra-skip-index",    "error": "bad_index" },
    { "name": "ra-short-nonfinal","error": "bad_length" }
  ],
  "confirm": [
    // positive: same inputs, both roles → two different inputs/macs
    { "name": "cf-role1", "role": 1, "confirmKey": "…", "fpSender": "…", "fpRecipient": "…", "transferId": "…",
      "version": 1, "helloSender": "<frame hex>", "helloRecipient": "<frame hex>",
      "transcriptHash": "…",            // length-framed, §2.8
      "input": "<127 B>", "mac": "…", "macB64url": "…", "verify": true },
    { "name": "cf-role2", "role": 2, /* same fields */ "verify": true },
    // negative: verifyConfirmMac over the cf-role2 mac with one input changed → false
    { "name": "cf-neg-role-byte",   "base": "cf-role2", "verifyWith": { "role": 1 },                       "verify": false },
    { "name": "cf-neg-fp-swapped",  "base": "cf-role2", "verifyWith": { "swapFingerprints": true },        "verify": false },
    { "name": "cf-neg-transfer-bit","base": "cf-role2", "verifyWith": { "transferIdXor": { "offset": 15, "mask": "01" } }, "verify": false },
    { "name": "cf-neg-hello-order", "base": "cf-role2", "verifyWith": { "swapHellos": true },              "verify": false }
  ],
  "fingerprints": [
    // parseSdpFingerprint(sdp) → hex of the 32 B, or the error code. FP = 32 pairs of uppercase hex (0xa0…0xbf).
    { "name": "fp-session-only", "sdp": "<v=0 … session-level a=fingerprint:sha-256 FP, no media-level line>", "fp": "a0…bf" },
    { "name": "fp-media-only",   "sdp": "<… only a media-level a=fingerprint:sha-256 FP>",                     "fp": "a0…bf" },
    { "name": "fp-duplicated",   "sdp": "<… the same FP at session and media level>",                         "fp": "a0…bf" },
    { "name": "fp-lowercase",    "sdp": "<… a=fingerprint:SHA-256 with lowercase hex pairs>",                 "fp": "a0…bf" },
    { "name": "fp-plus-sha512",  "sdp": "<… sha-256 FP + a=fingerprint:sha-512 <64 pairs>>",                   "error": "fingerprint" },
    { "name": "fp-two-values",   "sdp": "<… sha-256 FP at session level + a different sha-256 at media level>", "error": "fingerprint" },
    { "name": "fp-31-pairs",     "sdp": "<… a=fingerprint:sha-256 with 31 pairs>",                             "error": "fingerprint" },
    { "name": "fp-none",         "sdp": "<… no a=fingerprint line>",                                          "error": "fingerprint" }
  ],
  "ack": { "ackToken": "…", "ackTokenB64url": "…", "ackCommit": "…", "ackCommitB64": "…" }
}
```

All SDP strings in `fingerprints` use CRLF line endings and are complete minimal data-channel SDPs (the same skeleton
the e2e relay tests use).

As generated (additions to the schema above, all optional for readers that do not need them): every positive,
container and resume entry carries its raw `recipient`; the resume entry also exposes `runKey`; `n-empty-final` carries
`mode`, `salt`, `blobLength`, `blobSha256`. Extra entries: `n-trunc-header`, `n-flip-body`, `ra-empty-final-at-1`,
`ra-wrong-final-flag`, `ra-reorder`. Each `recordApi` entry is machine-readable: `base` (a positive entry, mode 0) and
`ops`, replayed on `createDecoder` with the base blob's header: `{open, record, final}` calls
`decoder.open(open, <ciphertext of record "record" of the base blob>, final)`, `{finish: true}` calls
`decoder.finish()`; every op but the last succeeds and the last one fails with `error`.

The `helloSender`/`helloRecipient` frames in the vector are `[0x01][0x00] ‖ UTF8(JSON)` of
`{"proto":"OSP","vmin":1,"vmax":1,"role":"sender","caps":[],"rand":"<b64url 0x00…0x0f>","transferId":"e0e1…ef"}` and
`{"proto":"OSP","vmin":1,"vmax":1,"role":"recipient","caps":[],"rand":"<b64url 0x10…0x1f>"}`.

The spec + vectors MUST be frozen before phase 4 (native peer). Any change after 1a ships = new version byte.

---

## 3. OSP/1 — transfer protocol (transport-agnostic)

### 3.1 Frame layout

```
+--------+--------+-------------------------------+
| type u8| flags u8| body                         |
+--------+--------+-------------------------------+
```

| Type | Name | Direction | Body | Flags |
|---|---|---|---|---|
| `0x01` | HELLO | both | JSON | 0 |
| `0x02` | CONFIRM | both | JSON | 0 |
| `0x03` | MANIFEST | sender → recipient | JSON | 0 |
| `0x04` | START | recipient → sender | JSON | 0 |
| `0x05` | COMPLETE | recipient → sender | JSON | 0 |
| `0x06` | ABORT | both | JSON | 0 |
| `0x10` | DATA | sender → recipient | binary: `u32 index ‖ ciphertext` | bit0 = `FINAL` |
| `0x11` | ACK | recipient → sender | binary: `u32 nextNeeded ‖ u32 creditLimit` (8 B) | 0 |

- JSON bodies are `UTF8(JSON.stringify(obj))`, no BOM, ≤ 8192 B.
- Unknown type `≥ 0x80` → ignore. Unknown type `< 0x80`, unknown flag bits, malformed body, frame in the wrong
  direction or state → `ABORT{code:"protocol"}`.
- Max frame = 2 + 4 + 65 488 = **65 494 B** (fits RFC 8841's 64 K default). `transport.maxFrame < 65494` →
  `ABORT{code:"unsupported"}`.

### 3.2 Bodies

```jsonc
HELLO    { "proto": "OSP", "vmin": 1, "vmax": 1, "role": "sender"|"recipient", "caps": [],
           "rand": "<b64url 16 B>",                      // fresh per HELLO
           "transferId": "<32 hex>" }                    // sender only; constant for the whole sender session
CONFIRM  { "mac": "<b64url 32 B>" }                      // §2.8
MANIFEST { "transferId": "<32 hex>", "run": "<b64url of the 24-B run header>", "recordSize": 65472,
           "totalRecords": N, "payloadLength": L,
           "entries": [ { "id": 0, "firstRecord": 0, "records": N } ] }   // length 1 in 1a
START    { "fromRecord": k }
COMPLETE { "records": N, "bytes": <content size> }
ABORT    { "code": "<abort code>", "msg": "<optional, ≤ 200 printable ASCII chars, English>" }
```

ABORT `msg` is a fixed English string chosen by the engine for debugging (e.g. `"confirm mismatch"`); it is
**never** an exception message, a file name, a path or any decrypted metadata, it is never sent over signaling
(§3.7) and never rendered in the UI (§9.9).

`caps` is empty in v1; unknown caps are ignored. Version: `v = min(vmaxS, vmaxR)`, require `v ≥ max(vminS, vminR)`,
else `ABORT{version}`. v1 only: `v = 1`.

### 3.3 State machine per DataChannel (per PeerConnection)

1. On channel open both sides send HELLO. Timeout for the peer's HELLO: **10 s** → `timeout`. A peer HELLO whose
   `role` is not the opposite of the local role → `ABORT{protocol}` (§2.8).
2. Recipient: if it does not hold K2 yet, it claims now (§5.7; retries 409 `sender_offline`/`not_joined` every 2 s,
   15 tries max → `claim_failed`). A claim answered with `X-Share-Mode: server` (the sender's fallback PUT won the
   race) ends the P2P attempt: the engine discards that response, closes the PC and enters `switched`; the UI then
   claims in server mode with the same nonce (idempotent, §5.7 row 2a).
   The sender sends its CONFIRM as soon as it holds both HELLOs; the recipient sends its CONFIRM once it holds both
   HELLOs **and** K2. The recipient **buffers one** peer CONFIRM that arrives before K2 and verifies it once K2 is in
   hand. Each side verifies the peer's CONFIRM before accepting any other frame (anything but CONFIRM/ABORT before
   that → `protocol`). Timeout for the peer's CONFIRM: **45 s** (`CONFIRM_TIMEOUT_MS`) — sender: from holding both
   HELLOs, restarted when the signaling `claimed` event arrives; recipient: from holding both HELLOs and K2. 45 s exceeds
   the recipient's claim budget (15 × 2 s + RTTs). Mismatch → `ABORT{auth_failed}`, which ends the session (§3.5).
3. Sender (after verifying recipient CONFIRM) creates a **new encoder** (new salt) and sends MANIFEST. A sender in
   `finalizing` or `done` never sends a MANIFEST: a channel that reaches this step then gets `ABORT{closed}`.
4. Recipient checks `MANIFEST.transferId === HELLO.transferId` and `recordSize === 65472` (else `protocol`). For any
   MANIFEST after the first one of a `transferId`, it checks that `recordSize`, `payloadLength`, `totalRecords` and
   `entries` equal the first MANIFEST's values (else `size_mismatch`) and that the `run` salt differs from every earlier
   run of this `transferId` (else `protocol`: a reused salt with restarted nonces would be GCM nonce reuse). It then
   builds a decoder for `run` and decides the start:
   - fresh (no state for this `transferId` in this page, or previous state aborted): `START{fromRecord:0}` then
     `ACK{nextNeeded:0, creditLimit:1}`;
   - resume (same `transferId`, sink still open, consent given): `START{fromRecord:nextNeeded}` then
     `ACK{nextNeeded, creditLimit: nextNeeded + 256}`; any decrypted-but-unwritten record ≥ `fromRecord` is discarded.
   Exactly one START per MANIFEST; a second START → `protocol`.
   The `nextNeeded` field of every ACK is `min(records written, next index expected in this run)`: an ACK never
   acknowledges a record the current run has not delivered (case: "Enregistrer" clicked while the channel was down, so
   record 0 is written from an earlier run while the fresh run restarts at 0; the re-sent record 0 is decrypted and
   dropped). A sender receiving an ACK whose `nextNeeded` exceeds what it sent in the run → `protocol`. (Engine stage.)
5. Sender sends `DATA` for indices `fromRecord, fromRecord+1, …` strictly sequentially, only while
   `index < creditLimit` and `index < N`; the record with index `N−1` carries `FINAL`. The recipient computes
   `final = (index === totalRecords − 1)` from the authenticated MANIFEST and passes **that** to `decoder.open`; a DATA
   `FINAL` bit that disagrees → `ABORT{protocol}`.
6. Recipient, on record 0 of a fresh run: decrypt, parse container head, check (§3.6), emit `offer`
   (UI shows "Enregistrer"). On `accept()`: open the sink, write record 0's content part, `ACK{1, 1+256}`.
   If record 0 is the final record (`N = 1`, incl. an empty file), `accept()` writes the content part and runs step 8
   immediately (`ACK{1, 1}`, finish, close, COMPLETE, ack POST); the sender goes from `awaiting-accept` straight to
   `finalizing` on that ACK.
   **r5 — `text` and `item` containers:** no `offer`, no `ready` state, no `accept()`. Nothing is written to disk, so no
   user gesture is needed: the recipient opens a memory sink bounded by the declared size (§3.6) itself, writes
   record 0's content part and sends `ACK{1, 1+256}` at once (the regular window: "full credit" without the click),
   or runs step 8 when `N = 1`. Step 8 then hands the content to the page instead of a download. The read is still
   counted only by the ack, posted after the verified final record (for an `item`, after `parseItem` accepted the
   content: a malformed item → `ABORT{integrity}`, no ack). CONFIRM, the credit window, ACK cadence, resume tiers,
   timeouts (minus `ACCEPT_TIMEOUT_MS`, never armed) and the sender side are unchanged.
7. Recipient writes every record in order; after every **16** records whose `sink.write()` resolved it sends
   `ACK{nextNeeded, creditLimit = nextNeeded + 256}` (plus a 250 ms timer fallback while ≥ 1 written record is unacked;
   count-based is primary because hidden-tab timers are clamped).
8. Final record (recipient): verify it, check sizes, write it, send `ACK{nextNeeded:N, creditLimit:N}` as soon as the
   write resolved (**before** `sink.close()`, which can take minutes for a large picker file), then `decoder.finish()`,
   `sink.close()` (commit), then `COMPLETE`, enter `finalizing`, derive ackToken and POST the ack (retry on network
   error or 5xx: 5 tries, backoff 1/2/4/8/16 s), then enter `done` whatever the ack outcome (the file is complete and
   verified); an ack that finally fails is only reported (`report{outcome:'done', code:'ack_failed'}`).

   Sender: `ACK{nextNeeded:N}` → `finalizing` (progress timer disarmed, no tier-1/tier-2 recovery, `peer-ready`
   ignored, no new MANIFEST). It reaches `done` by exactly one of:
   - (a) a signaling `done{ackToken}` whose token equals `deriveAckToken(K1, K2, shareId)` (constant-time compare) →
     `done{acked:true}`. Valid in any non-terminal state after `claimed`: only a recipient holding K1‖K2 that finished
     can produce it, and the server cannot forge it. A `done` with a missing or wrong token is ignored (state kept,
     `report` code `ack_mismatch`).
   - (b) `COMPLETE{records:N}` received in-band and no valid `done` within **60 s** (`FINALIZE_TIMEOUT_MS`; the
     recipient's ack retries take at most 31 s) → `POST /api/shares/:id/close {senderSecret, reason:'delivered'}`
     (§5.10: status `exhausted`, `close_reason='sender_delivered'`, K2 and hashes NULL). Response `changed:true` →
     `done{acked:false}` (`report` code `ack_missing`); `changed:false` with status `exhausted` → `done{acked:true}`
     (the ack won the race); any other answer or a network failure → `done{acked:false}` (delivery is proven in-band).
   - (c) COMPLETE received while signaling is gone because the share expired (§4.12) → `done{acked:false}`.
   - (d) a 4410 `exhausted` close on reconnect (§4.8) → `done{acked:true}` unless this sender itself sent the
     `delivered` close.

   If the DataChannel is lost in `finalizing` before COMPLETE, the sender waits `FINALIZE_TIMEOUT_MS` more for a valid
   `done`, then enters `failed{code:'timeout'}` (§3.5 rules).

### 3.4 Flow control constants

| Constant | Value | Where |
|---|---|---|
| `BUFFERED_LOW` (`dc.bufferedAmountLowThreshold`) | 1 048 576 (1 MiB) | sender pipe |
| `HIGH_WATER` | 4 194 304 (4 MiB): `send()` waits for `bufferedamountlow` when `bufferedAmount > HIGH_WATER` | sender pipe |
| `READ_AHEAD` | 4 records read + encrypted ahead | sender |
| `CREDIT_WINDOW` | 256 records (≈ 16 MiB) | recipient |
| `ACK_EVERY` | 16 records (after `sink.write` resolved) | recipient |
| `ACK_TIMER_MS` | 250 | recipient |
| `SW_BATCH_BYTES` | ≥ 1 MiB per postMessage to the service worker | recipient (sw sink) |

Timeouts (all in `p2p/constants.js`):

| Constant | Value | Rule |
|---|---|---|
| `HELLO_TIMEOUT_MS` | 10 000 | §3.3 step 1 |
| `CLAIM_RETRY_MS` / `CLAIM_RETRIES` | 2 000 / 15 | §3.3 step 2 |
| `CONFIRM_TIMEOUT_MS` | 45 000 | §3.3 step 2 (sender timer restarted on `claimed`) |
| `CONNECT_TIMEOUT_MS` | 30 000 | §3.5 (test hook, §9.8) |
| `PROGRESS_TIMEOUT_MS` | 120 000 | §3.5 (test hook, §9.8) |
| `ACCEPT_TIMEOUT_MS` | 1 800 000 (30 min) | §3.5: `awaiting-accept`/`ready` without the "Enregistrer" click |
| `FINALIZE_TIMEOUT_MS` | 60 000 | §3.3 step 8 |
| `TURN_REFRESH_MARGIN_S` | 180 | §4.4 `turn-creds` |
| `SW_STARTED_TIMEOUT_MS` | 10 000 | §9.5 |
| `SW_PING_MS` | 10 000 | §9.5 |

Receiving an index `≥ creditLimit` or `≠ expected` → `ABORT{protocol}`; index `≥ N` → `ABORT{integrity}`.
Counters: record indices u32; byte counts JS Numbers (never 32-bit byte offsets).

### 3.5 Resume tiers and give-up

| Tier | Trigger | Action |
|---|---|---|
| 1 — ICE restart | `iceConnectionState` `disconnected` > 3 s, or `failed`; or signaling `resync` while `connecting`/`reconnecting`; or recipient `renegotiate{tier:1}` | Sender (always the offerer) calls `pc.restartIce()` and sends a new offer with the **same** `pc` generation. DTLS/SCTP and the DataChannel survive (Chrome/Firefox); nothing at OSP level, **provided the fingerprint check of §2.8 passes** on every description applied. |
| 2 — PC rebuild | DataChannel `close`, `connectionState` `failed`/`closed`, the DTLS transport leaving `connected` after CONFIRM (§2.8), or no recovery 15 s after a tier-1 attempt | Both close the PC; sender builds a new PC with generation `pc+1` and sends a new offer. OSP restarts at HELLO (same `transferId`), new CONFIRM (new fingerprints), new MANIFEST (**new run, new salt**), `START{fromRecord = recipient nextNeeded}`. |

- Before `restartIce()`, before building a PC and before answering an offer, a side whose cached `turn-creds` expire
  in less than `TURN_REFRESH_MARGIN_S` sends `turn-refresh` and waits ≤ 2 s for the new `turn-creds` (§4.4).
- Give up after **3 tier-2 attempts** per transfer, or **120 s without progress** (`PROGRESS_TIMEOUT_MS`) →
  `ABORT{timeout}` (`relay_unavailable` instead when ICE failed and the last `turn-creds` had `relay:false`).
  Progress = sender: ACK advance; recipient: a new record written. The progress timer is armed on the sender only after
  an ACK with `creditLimit > 1` (or a START with `fromRecord > 0`), and on the recipient only after `accept()` resolved;
  it is paused in `awaiting-accept`/`ready` and during `sink.close()`, and disarmed in `finalizing`. Instead,
  `awaiting-accept`/`ready` are bounded by `ACCEPT_TIMEOUT_MS` (30 min) → `ABORT{timeout}`.
- One loss is one attempt: while a rebuild is pending (PC closed, waiting for `turn-creds`), a further loss report
  for the generation being replaced (e.g. the recipient's `renegotiate{tier:2}` caused by the sender's own close) is
  ignored; the sender acts on `renegotiate` only while it holds a PC of that generation.
- Initial connection: if the DataChannel does not open within **30 s** of `peer-ready` (`CONNECT_TIMEOUT_MS`), count it
  as a tier-2 attempt.
- A sender whose browser cannot build an `RTCPeerConnection` (missing or disabled API) aborts with
  `ABORT{unsupported}` at its first build (never left hanging): the recipient sees a fallback code.
- **`auth_failed` ends the session.** An `ABORT{auth_failed}`, sent or received, and any local `fingerprint` error
  (§2.8, mapped to `auth_failed`) trigger no tier-1 or tier-2 retry and never offer the fallback: it means either a
  mangled link (wrong K1: the stored blob would be undecryptable too) or an active MITM (which must not get the
  ciphertext by social engineering). Sender → `failed{code:'auth_failed', canFallback:false}`; recipient →
  `failed{code:'auth_failed', awaitingFallback:false}`.
- `canFallback = declaredSize ≤ 26 214 400 && no auth_failed occurred in this sender session` (the page never offers
  the fallback again after one `auth_failed`).
- **After a failure the sender stays reachable.** In `failed` the sender keeps its signaling socket (reconnecting
  silently; the state stays `failed`), its presence and its exit handlers. A `peer-ready` with a **different**
  `session` (a new recipient proof) → `connecting` with a fresh tier-2 attempt counter and the same `transferId`; a
  `peer-ready` with the same `session` (a re-join of the session that failed) is ignored. The fallback button stays
  available whenever `canFallback()` is true.
- **After a failure the recipient waits for the fallback.** When an abort with code `timeout`, `relay_unavailable`,
  `unsupported` or `version` ends the transfer before COMPLETE, the share is active and `/meta.size ≤ 26 214 400`, the
  recipient enters `failed{code, awaitingFallback:true}`: it closes the PC but **keeps** its signaling socket (re-joining
  on drops) until `mode-changed` or 4410 `mode_server` (→ `switched`), another 4410 (→ `closed`), 4408 (→ `expired`)
  or the end of its cookie. Any other code → `failed{code, awaitingFallback:false}` and signaling is closed.
- No recipient reload-resume in 1a: a recipient reload discards everything (new proof needed). `START.fromRecord`
  is kept in the protocol for later.

### 3.6 Recipient enforcement (abort codes)

After record 0: the container `type` MUST be `"file"`, `"text"` or `"item"` (r5; was `"file"` only) → else
`ABORT{integrity}` (an unknown type cannot be shown: `unsupported_type` is a server-mode outcome only);
for `text`, `size` MUST be ≤ 26 214 400 (the server-mode limit) and for `item` ≤ 1 048 576 (AMENDMENT-item §1.2)
→ else `ABORT{size_mismatch}` before any write; the memory sink refuses any byte beyond the declared size
(`size_mismatch`);
authenticated `size` MUST equal `Number(/meta.size)` (server-declared `declaredSize`; `/meta.size` is a JSON number,
§5.5, the `Number()` is belt and braces), `MANIFEST.payloadLength` MUST equal `4 + h + size`, and
`MANIFEST.totalRecords` MUST equal `recordCount(payloadLength)` → else `ABORT{size_mismatch}`. A resumed run (record 0
not re-sent) is held to the first MANIFEST's values instead (§3.3 step 4).
During transfer: total written > `size` → `size_mismatch`; any decoder error → `integrity` (or `protocol` for
`bad_index`); channel lost without final record and give-up → `timeout`. On any abort the sink is aborted and the
UI says the file is **incomplete** (never presented as complete).

### 3.7 ABORT codes

| Code | Meaning | Who |
|---|---|---|
| `user_cancelled` | user pressed cancel / Arrêter | both |
| `integrity` | AEAD/decoder failure, index ≥ N | recipient |
| `size_mismatch` | declared vs authenticated size/record count | recipient |
| `auth_failed` | CONFIRM verification failed, or a fingerprint check failed (§2.8); ends the session, no fallback (§3.5) | both |
| `claim_failed` | recipient could not obtain K2 | recipient |
| `file_unreadable` | `NotReadableError`, or `file.size`/`lastModified` changed | sender |
| `disk_full` | `QuotaExceededError` from the sink | recipient |
| `sink_error` | any other sink failure (incl. SW stream cancelled by the user) | recipient |
| `protocol` | malformed/unexpected frame | both |
| `timeout` | §3.3/§3.5 timeouts | both |
| `relay_unavailable` | ICE failed while the last `turn-creds` had `relay:false` (relay-room cap or TURN cap reached) | both |
| `version` | no common OSP version | both |
| `unsupported` | `maxFrame < 65494`, missing API | both |
| `closed` | share closed / switched to server mode / sender already `finalizing` | both |

Every ABORT is also mirrored over signaling as `abort{code}` (§4.3) — the mirror carries the `code` only, never `msg`
(the server drops any `msg` and never stores it) — and followed by `pc.close()` after 250 ms.

### 3.8 Transport interface (pipe)

```js
/**
 * @typedef {object} Pipe
 * @property {'sender'|'recipient'} role
 * @property {(frame: Uint8Array) => Promise<void>} send   resolves once queued below HIGH_WATER; rejects if closed
 * @property {(frame: Uint8Array) => void} onFrame          assigned by OSP before frames flow
 * @property {(info: {reason: string}) => void} onClose     assigned by OSP
 * @property {(reason?: string) => void} close
 * @property {{ local: Uint8Array, remote: Uint8Array }} channelBinding   sha-256 DTLS fingerprints (32 B each),
 *           read per §2.8 when CONFIRM runs and frozen for this pipe (pc generation)
 * @property {number} maxFrame                              bytes; +Infinity allowed
 */
```

`channelBinding` is fixed when CONFIRM runs for a `pc` generation; every later `setRemoteDescription` /
`setLocalDescription` on that generation goes through the §2.8 fingerprint check (mismatch → the pipe closes with
reason `auth_failed`, which OSP turns into `ABORT{auth_failed}`). In-memory test pipes expose a way to change the
remote fingerprint mid-transfer (engine test, §12.1).

WebRTC adapter (`pipe-webrtc.js`) requirements:

- `new RTCPeerConnection({ iceServers, iceTransportPolicy: 'all', bundlePolicy: 'max-bundle', rtcpMuxPolicy: 'require' })`.
- One channel `pc.createDataChannel('osp', { negotiated: true, id: 0, ordered: true })` (fully reliable),
  `binaryType = 'arraybuffer'` set explicitly, `bufferedAmountLowThreshold = 1 MiB`.
- `maxFrame = pc.sctp?.maxMessageSize ?? 65536` (`+Infinity` = unlimited; never 0).
- Path: every 2 s while open, `getStats()` → selected candidate pair → `path = 'relay'` if the local **or** remote
  candidate type is `relay`, else `'direct'`; report changes over signaling (`path`). The session sends
  `path{type:'none'}` whenever it closes, rebuilds or gives up its PeerConnection, and re-sends the current path of a
  channel that is still up on every `turn-creds` (the server forgets paths at each pairing, §4.9).
- `pc.setConfiguration({...pc.getConfiguration(), iceServers})` on each `turn-creds`.
- Listens to `pc.sctp.transport.onstatechange` where it exists (DTLS transport leaving `connected` after CONFIRM →
  tier 2, §2.8).
- `offer`/`candidate` messages received before the first `turn-creds` of the current `session` are buffered and
  processed, in order, once it arrives (§4.4).
- ~~Phase 4 (native): OSP over a QUIC stream~~ — **withdrawn by amendment native-1 (r4, A2)**: native apps use
  this same WebRTC DataChannel (`osp`, negotiated id 0, ordered, reliable) through libwebrtc (Android
  `io.github.webrtc-sdk:android` 150.x, iOS `stasel/WebRTC`), `maxFrame = 65536`, `bufferedAmountLowThreshold`
  emulated, `channelBinding` from the SDP DTLS fingerprints (§2.8). Apps apply a **NOHOST** policy: they never
  signal `host` candidates (only `srflx`/`relay` and end-of-candidates), and their SDP has non-`srflx`/`relay`
  candidate lines removed, `c=` set to `0.0.0.0`/`::`, `a=rtcp` removed and the application m-line port set to 9;
  §4.7 accepts it unchanged. No QUIC, no iroh (`AMENDMENT-native.md` §1).

---

## 4. Signaling (WebSocket)

### 4.1 Endpoints

| Path | Role | Auth | Upgrade rate limit (per IP) |
|---|---|---|---|
| `GET /api/shares/:id/signal` | sender | first frame `hello{secret}` within 5 s; `Origin` checked **if present** (must equal `PUBLIC_URL`) | 20 / min |
| `GET /api/verifications/:nonce/signal` | recipient | `preValidation`: nonce format, then **either** (r4, amendment native-5) `Authorization: Bearer <sessionToken>` hash match — **no Origin check** — **or** `Origin === PUBLIC_URL` (exact string; r4: or a `PUBLIC_URL_ALIASES` origin) and the cookie `__Host-osv_<nonce>` (legacy `osv_<nonce>` during the cutover) hash match (same as `loadOwnedVerification`); then first frame `hello{}` within 5 s | 30 / min |

**Amendment native-4 / native-5 (r4).** Both upgrades go through the `X-Share-App` gates of `AMENDMENT-native.md`
§4.2 before anything else: malformed header → HTTP 400 `bad_app`; app build below `minClient` → **HTTP 426
`upgrade_required`** (default reason phrase `Upgrade Required`, never retried by the apps); there is no platform gate
(*No gate*). Native apps send `X-Share-App` on both upgrades, no `Origin`, and the recipient's bearer token; a
bearer-authenticated upgrade is not Origin-checked (a browser cannot set `Authorization` on a WebSocket upgrade, so
the CSWSH defence of the cookie path is unchanged). The `Authorization` header is never logged.

- `preValidation` failures answer **HTTP** JSON `{error, code}`: `400 bad_share_id` / `400 bad_nonce` (format),
  `403 forbidden` (wrong or missing Origin), `403 denied` (denylisted IP); a cookie failure gets
  `loadOwnedVerification`'s own `404`/`403` (r4: with `code` `verification_not_found` / `session_invalid`, also for a
  bearer failure).
  The browser only sees close code 1006; the client's REST probe after 3 failed attempts (§4.8) turns a lasting refusal
  (expired cookie, closed share) into a final state instead of an endless reconnect loop.
- **State** refusals happen **after** the upgrade with the close codes of §4.8 so the page can show the reason.
- Text frames only; a binary frame → close 4400. No subprotocol. `perMessageDeflate: false`. `maxPayload: 8192`
  (`ws` closes larger frames with 1009 itself; the application check of §4.2 — envelope > 7000 B → 4400 `too_large` —
  therefore sees every frame of 7001–8192 B).
- Every `socket.on('message')` handler MUST be wrapped in try/catch (Node 22 crashes on unhandled rejections).
- `@fastify/websocket` registered **before** all routes, with a custom `preClose` (§4.10).
- Per-instance socket cap: 1000 concurrent → new sockets closed with 1013 `overloaded`. While the LISTEN client is down
  a join is closed with 1013 `unavailable` (§4.11).
- **Per-client caps** (so that one client cannot fill the instance cap and lock everyone out): at most **8** sockets
  whose hello has not completed (not registered yet) and at most **32** sockets in all per client → a new socket over
  either cap is closed with 1013 `overloaded` right after the upgrade. The client key (`clientKey(req.ip)`) is the IPv4
  address (an IPv4-mapped IPv6 address unwrapped) or the **IPv6 /64**; the same key drives every `@fastify/rate-limit`
  bucket (`keyGenerator`), so rotating addresses inside one /64 buys nothing. Dev loopback (`DEV_DNS_ZONE=true`) is
  exempt from both, like the rate limits.
- `ws` `closeTimeout` = **2000 ms** (default 30 s): a client that does not answer the server's close frame (hello
  timeout, protocol violation, refusal) is dropped after 2 s, so a refused or silent socket frees its slot at once.
- Secrets stay out of logs: the server MUST NOT log the body of a `hello` frame (sender secret) and never echoes it in
  an `error` or close reason (same rule as §5 for REST).

### 4.2 Envelope (both directions, JSON text frame)

```jsonc
{ "sig": 1, "build": "<string ≤ 64, [A-Za-z0-9._-]>", "seq": <int ≥ 0>, "t": "<type>", "b": { … } }
```

- `sig`: signaling protocol version. Client sends `SIG_VERSION = 1`. Server accepts the set `SIG_ACCEPTED = [1]`;
  when `sig` 2 ships, the server MUST accept `[1, 2]` for at least 24 h (max P2P TTL) — else close 4426. Rollout
  order: a client starts sending `sig` N+1 only in the release **after** every server instance accepts it (so a rolling
  deploy never pairs a new client with an old instance).
- `build`: client = `/api/config.build` read at page load; server = its `GIT_SHA`. The server logs client builds
  (`{role, build, sig}`) once per socket. Optional on client envelopes (missing → `''`); when present it MUST match
  `^[A-Za-z0-9._-]{0,64}$`. A `b` of `null` closes the socket with 4400 `bad_message`.
  r4 (amendment native-6): the apps send `"build":"unknown"`; for a socket whose upgrade carried a valid
  `X-Share-App`, the server uses `<platform>-<build>` (sanitized) as the socket's build for telemetry and adds
  `app: "<platform>/<build>"` to the log line.
- r4 (amendment native-4): when the apps are enabled, a superseded `sig` stays in `SIG_ACCEPTED` for **12 months**
  (instead of 24 h): installed apps outlive a web page (`AMENDMENT-native.md` §4.5).
- `seq`: per connection and per direction, starts at 0, +1 per message. Client→server violation → close 4400 `bad_seq`.
  Server→client: the client drops any message whose `seq` is not greater than the last one seen on that connection.
- `b` defaults to `{}`; MUST be an object. Unknown top-level keys are ignored.
- Serialized envelope MUST be ≤ **7000 B** (UTF-8) — else close 4400 `too_large`.

### 4.3 Client → server types (per-role allowlist)

| `t` | Sender | Recipient | Body | Server handling |
|---|---|---|---|---|
| `hello` | ✓ first | ✓ first | sender `{secret: b64url(32 B)}`; recipient `{}` | auth (§4.5) |
| `offer` | ✓ | ✗ | `{pc: int ≥ 0, sdp: string ≤ 6000}` | sanitize (§4.7), relay |
| `answer` | ✗ | ✓ | `{pc, sdp}` | sanitize, relay |
| `candidate` | ✓ | ✓ | `{pc, candidate: string ≤ 512 ('' = end-of-candidates), sdpMid: string ≤ 16 \| null, sdpMLineIndex: 0 \| null, usernameFragment: string ≤ 64 \| null}` | sanitize, relay |
| `renegotiate` | ✓ | ✓ | `{pc, tier: 1 \| 2}` | relay |
| `abort` | ✓ | ✓ | `{code}` (§3.7) | relay `{code}` only + telemetry; a `code` not in §3.7 is rewritten to `protocol`; any `msg` is dropped and never stored |
| `path` | ✓ | ✓ | `{type: 'direct' \| 'relay' \| 'none'}` (`none`: the side closed, rebuilt or gave up its PeerConnection) | store `p2p_conn.path` (`none` → NULL) and, for `direct`/`relay`, update `p2p_transfer.path`; written only when the value changes, ≤ 1 write per 2 s: a report inside that interval is kept and the **latest** one is written when the interval ends (never dropped); `relay` accepted only from a socket that received `relay:true` credentials (else ignored) |
| `report` | ✓ | ✓ | §11.1 (validated, invalid → `error{bad_message}`, no write) | upsert `p2p_transfer`; ≤ 4 per socket, only the first per (role, attempt, outcome) is applied |
| `turn-refresh` | ✓ | ✓ | `{}` | reply `turn-creds` (cached credentials while valid, §4.13); while paired only (else `error{not_paired}`); ≤ 1 per 30 s, extra ignored with `error{rate_limited}` |
| `bye` | ✓ | ✗ | `{reason: 'pagehide' \| 'stop'}` | close the share (§6.3), reason `sender_bye`/`sender_stop` — only if `mode='p2p'` and `status='active'`; otherwise ignored |

A type not allowed for the role, any message before a successful `hello`, or a second `hello` → close 4400.
Relay types (`offer`, `answer`, `candidate`, `renegotiate`, `abort`) are relayed only while the sending socket is
**paired** (it received `ctl paired` naming its own connId, and no later `kick`, `peer-offline` of its peer or failed
reconciliation, §4.15); otherwise → dropped, `error{peer_absent}`. The relayed `b` is **rebuilt** from the schema above
(known keys only, validated types); unknown keys never reach the peer.

### 4.4 Server → client types

| `t` | To | Body | Meaning / client reaction |
|---|---|---|---|
| `welcome` | both | `{role, connId, mode: 'p2p', expiresAt, peer: bool, deadline?: ISO}` | auth ok. `deadline` (recipient only) = the verification's `deadline_at` (§18.5), sent while the session is `verified` (unclaimed) **or** is a resumed attempt that has not claimed yet (`claimed` with `session_gen > claimed_gen`, §18.6); absent otherwise. |
| `peer-ready` | both | `{session: <16 hex>}` | both sides present. `session` = first 16 hex of `sha256(UTF8(nonce))` of the joined recipient while its `session_gen = 0`, else first 16 hex of `sha256(UTF8(nonce + ':' + session_gen))` (decimal `session_gen`, read from the verification row when the pairing is computed, §18.6). **Idempotent**: sender builds a PC only if it has none healthy **or** `session` differs from its current PC's session (then it tears the old one down). Exceptions: in `failed` only a **different** `session` starts a new PC (§3.5); in `finalizing`/`done` it is ignored. |
| `turn-creds` | both | `{iceServers: RTCIceServer[], ttl: seconds, relay: bool}` | sent right after every `peer-ready` and on `turn-refresh` (no periodic push; clients refresh on demand, §3.5). Credentials are cached per socket (§4.13). Both sides wait for the `turn-creds` that follows `peer-ready` before creating/answering a PC and **buffer** `offer`/`candidate` received before the first `turn-creds` of the current `session`, processing them in order once it arrives; later ones only call `setConfiguration`. |
| `verification` | sender | `{status: 'pending'\|'verified'\|'rejected'\|'expired', reason?: string}` | live verification attempts for this share (French `reason`, same text as `explainRejection`). Body unchanged in `r3` (no `stage`). Per sender socket and nonce, sent only when `status` differs from the last one sent to that socket for that nonce (§18.3: the `received` NOTIFY never duplicates a `pending` line). |
| `claimed` | sender | `{}` | the recipient obtained K2 (restarts the sender's CONFIRM timer, §3.3). |
| `peer-offline` | both | `{role}` | the other side's socket is gone (not closed). DataChannel may still work. |
| `resync` | both | `{}` | the server's LISTEN connection was re-established. Sent **after** the reconciliation of §4.15 (which already re-delivered any lost `done`/`closed`/`mode-changed` and re-ran pairing) → tier-1 restart if `connecting`/`reconnecting`. |
| `done` | both | sender `{ackToken: <b64url>}`, recipient `{}` | ack accepted, share exhausted. The sender checks the token (§3.3 step 8); it is the token the server just accepted (harmless: the share is already exhausted and the sender can derive it anyway). The socket then **drains**: for `DONE_GRACE_MS` (3 s) only `report` frames are still handled (any other frame and every room event except `kick` is ignored), so the client's `report{outcome:'done'}` sent once it saw the outcome is recorded; then the server closes with 1000 `done` (clients normally close first). |
| `closed` | both | `{reason}` | share closed (§6.3 reasons). Then server closes with 4410 `<reason>`. |
| `mode-changed` | both | `{mode: 'server'}` | fallback upload done. Then server closes with 1000 `mode_changed`. |
| `error` | both | `{code, msg}` | non-fatal notice (`rate_limited`, `peer_absent`, `bad_sdp`, `bad_candidate`, `not_paired`, `bad_message`). |
| relayed `offer`/`answer`/`candidate`/`renegotiate`/`abort` | peer | rebuilt per §4.3 | dropped by the receiving instance unless `from` is the connId of the paired peer (§4.6). |

Server-only types are never accepted from clients (close 4400) and never relayed.

### 4.5 Authentication and join rules

Both roles **LISTEN first, then check and insert in one locking transaction**, so no `ctl` event committed between
the checks and the subscription can be missed. Lock order everywhere (hello, claim, ack, resume, socket end,
re-registration): `verification` row, then `share` row (`FOR UPDATE`), then `p2p_conn` rows; a transaction that writes
`p2p_conn` rows and the `share` row locks the share first, even when it does not need its columns. A transaction that
still loses a deadlock or a serialization race (SQLSTATE `40P01` / `40001`, rolled back by Postgres) is run again
once (join) or up to twice (socket end, re-registration). On any refusal the LISTEN reference taken in step 0 is
released before closing.

Sender, on `hello{secret}`:

0. Lock-free pre-check (pool, no `FOR UPDATE`): no share row → 4410 `not_found`; a `p2p`, `active`, unexpired share
   whose `sender_secret_hash` does not match the secret → 4401 `bad_secret` (anything else falls through to step 1,
   which stays the authoritative check). An unauthenticated hello thus never reaches the listener connection
   (LISTEN/UNLISTEN). Then `await listenRoom(shareId)` (rejects at once while the listener is down → close 1013
   `unavailable`, §4.11).
1. Transaction, `SELECT … FROM share WHERE id = $1 FOR UPDATE`, then in order:
   1. share exists and `mode = 'p2p'` → else 4410 `mode_server` (or 4410 `not_found`);
   2. `status = 'active'` and `expires_at > now()` → else 4410 `<status>` (`closed` | `expired` | `exhausted`); status
      is public through `/meta`, so checking it before the secret leaks nothing;
   3. `sha256(b64url-decode(secret))` equals `sender_secret_hash` (timing-safe; NULL hash never matches) → else 4401
      `bad_secret`;
   4. `sender_left_at + grace < now()` and no fresh sender row → close the share in this transaction (reason
      `sender_offline`, same effects as §6.5 step 3) → 4410 `sender_offline`;
   5. delete any existing sender `p2p_conn` row for the share (remember its connId), insert the new row, then
      `UPDATE share SET sender_left_at = NULL WHERE id = $1 AND status = 'active' AND mode = 'p2p' AND expires_at > now()`
      (0 rows → 4410 with the current status).
   A `unique_violation` (a reconciliation insert raced the delete, §4.15) → the transaction is retried once; a second
   failure → close 1013 `unavailable` (the client reconnects).
2. After commit: NOTIFY `ctl kick {connId}` for the replaced row (that socket gets 4409 `replaced`), send `welcome`,
   then if a fresh recipient row exists → pairing (§4.9).

Recipient, on `hello{}` (cookie already verified in `preValidation`):

0. `await listenRoom(shareId)` (listener down → 1013 `unavailable`).
1. Transaction, `SELECT … FROM verification WHERE nonce = $1 FOR UPDATE`, then `SELECT … FROM share WHERE id = $1 FOR
   UPDATE`, then in order:
   1. share `mode = 'server'` → 4410 `mode_server`;
   2. share not active / expired / grace elapsed → 4410 `closed` | `expired` | `exhausted`;
   3. verification (`deadline_at` of §18.5; a legacy row with a NULL `deadline_at` uses `created_at + 15 min`):
      - `verified`, `now < deadline_at` and `share.claims < 3` → ok (fresh join);
      - `verified`, before the deadline, but `share.claims ≥ 3` → mark the verification `consumed` → 4410
        `claims_exhausted` (no pairing, IP exchange or TURN for a session that cannot claim);
      - `verified` past the deadline → mark `expired` → 4408 `deadline`;
      - `claimed` with `claimed_mode = 'p2p'`, `session_gen > claimed_gen` (a resumed attempt, §18.6) and
        `now ≥ deadline_at` → 4408 `deadline` (status unchanged: the row still serves the ack and the fallback re-claim);
      - `claimed` with `claimed_mode = 'p2p'`, `session_gen > claimed_gen`, before `deadline_at`, and `share.claims ≥
        3` → 4410 `claims_exhausted` (status unchanged; no pairing, IP exchange or TURN for an attempt that cannot
        claim, r3 review);
      - `claimed` with `claimed_mode = 'p2p'` otherwise → ok (re-join after a WS drop, or a resumed attempt before its
        deadline with `claims < 3`);
      - anything else → 4403 `not_verified`;
   4. a stale recipient row (`last_seen_at` older than 90 s) is deleted first; another **fresh** recipient row with a
      **different** nonce → 4409 `busy` (one recipient session at a time); same nonce → delete it (remember its connId);
   5. insert the row with `p2p_conn.session_gen` = the verification's current `session_gen` (r3, §7.2; the socket
      remembers that value for the reconciliation of §4.15); `UPDATE verification SET joined_at = coalesce(joined_at,
      now())`.
   A `unique_violation` on `p2p_conn_recipient_uq` → 4409 `busy`.
2. After commit: NOTIFY `ctl kick` for a replaced row, send `welcome`, pairing if the sender is present (§4.9).
3. While the verification is `verified` (unclaimed), a timer fires at `deadline_at` and runs
   `UPDATE verification SET status = 'expired' WHERE nonce = $1 AND status = 'verified' AND deadline_at <= now()
   RETURNING 1`. Only if a row was updated is the socket closed with 4408 `deadline`; otherwise
   the session was claimed (possibly through another instance) and the socket is kept. For a resumed attempt
   (`claimed`, `session_gen > claimed_gen`) the timer re-reads the row at `deadline_at`: still `session_gen >
   claimed_gen` → close 4408 `deadline` **without** changing the status; otherwise (claimed meanwhile) keep the socket.

### 4.6 Relay semantics

- Every relayed message goes through `NOTIFY` (also when both sockets are on the same instance — one code path).
- Each socket's NOTIFYs are **serialized** (promise chain per connection) so commit order = send order.
- Sending side: relay only while the socket is paired (§4.3); the relayed `b` is rebuilt from the §4.3 schema.
- Receiving side: each socket has **one ordered outbound queue**, and room notifications are handled strictly in
  arrival order per socket — each handler (including the `turn-creds` minting that follows `ctl paired`, with its
  relay-cap query) is awaited before the next notification is processed, so `peer-ready` → `turn-creds` → relayed
  `offer` always reach a socket in that order.
- The receiving instance delivers to its local socket of the target role for that share **only if** `from` is the
  connId of that socket's paired peer (from the last `ctl paired {senderConn, recipientConn}`); anything else (a
  replaced socket whose `kick` was lost, a swept row) is dropped. Delivered messages are re-stamped with the outbound
  `seq`, `sig`, `build`.
- `abort` is relayed as `{code}` and also recorded in telemetry. Candidates/offers for an old `pc` generation are
  ignored by clients.

### 4.7 SDP and candidate sanitization (server)

SDP (`offer`/`answer`): `≤ 6000` chars; starts with `v=0`; exactly **one** `m=` line and it matches
`/^m=application \d+ UDP\/DTLS\/SCTP webrtc-datachannel\r?$/m` (SDP lines end with CRLF); no `m=audio`/`m=video`;
every line starting with `a=fingerprint:` (case-insensitive) MUST be a `sha-256` line with 32 pairs and all values
MUST be equal, with at least one such line (the §2.8 parser rules — defence in depth only: the clients enforce it
anyway, and the attacker in that model is the server). Every `a=candidate:` line inside the SDP is checked with the
candidate rules below. Violation → message dropped, `error{bad_sdp}` (socket kept).

Candidate (`candidate` string, RFC 8839 grammar
`candidate:<foundation> <component> <transport> <priority> <address> <port> typ <type> [raddr <a> rport <p>] …`):

| Rule | Production | Dev (`DEV_DNS_ZONE=true`) |
|---|---|---|
| `transport` ∈ {udp, tcp} | ✓ | ✓ |
| `typ` ∈ {host, srflx, relay}; `prflx` rejected | ✓ | ✓ |
| `host` address MUST be an mDNS name `^[0-9a-f-]{36}\.local$` (case-insensitive) | ✓ | an IP literal is also accepted (Playwright disables mDNS); any other hostname is rejected |
| `srflx`/`relay` address MUST be an **IP literal** (`net.isIP(addr) !== 0`); a hostname is rejected (browsers resolve hostname candidates: DNS rebinding to a LAN address) | ✓ | ✓ |
| `srflx`/`relay` IPv4 (and IPv4-mapped `::ffff:0:0/96`, checked as its IPv4) MUST NOT be in 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.0.0/24, 192.0.2/24, 192.88.99/24, 192.168/16, 198.18/15, 198.51.100/24, 203.0.113/24, 224/4, 240/4 | ✓ | 10/8, 172.16/12 and 192.168/16 allowed (dev coturn relays on 172.x); every other range still rejected |
| `srflx`/`relay` IPv6 (not IPv4-mapped) MUST be in 2000::/3 and outside 2001::/32 (Teredo), 2001:db8::/32 and 2002::/16 (6to4) — this also excludes ::, ::1, 64:ff9b::/96 (NAT64), fc00::/7, fe80::/10, ff00::/8 | ✓ | ✓ |
| `raddr`/`rport` rewritten to `0.0.0.0`/`0` (every candidate type; host candidates normally have none) | ✓ | ✓ |
| ≤ 30 candidates per side per offer/answer exchange (the per-side counters of a `pc` reset whenever a new `offer` for that `pc` is relayed, so repeated tier-1 restarts keep working); ≤ 200 per socket per rolling 60 min | ✓ | ✓ |

Violation → dropped, `error{bad_candidate}`. `""` (end-of-candidates) always allowed. The same address rules apply to
`a=candidate` lines inside SDP. SDP and candidate strings MUST be printable ASCII; the rebuilt SDP keeps the original
line endings (so it can never grow past the NOTIFY cap).

### 4.8 Close codes

| Code | Reason strings | Meaning | Client reaction |
|---|---|---|---|
| 1000 | `done`, `mode_changed` | normal end | stop, no reconnect |
| 1009 | (set by `ws`) | frame > `maxPayload` | stop (bug) |
| 1012 | `restart` | server restarting (deploy) | reconnect with backoff; share **not** closed |
| 1013 | `overloaded`, `unavailable` | instance socket cap / LISTEN client down | reconnect with backoff |
| 4400 | `bad_message`, `bad_seq`, `too_large`, `not_allowed`, `rate_limited`, `too_many` | protocol violation | stop (bug); sender treats as `failed` |
| 4401 | `hello_timeout`, `bad_secret` | unauthenticated | stop |
| 4403 | `not_verified`, `forbidden` (`p2p_disabled` before *No gate*: a client still maps it to a final failure) | forbidden in current state | stop, show reason |
| 4408 | `deadline` | recipient verified window elapsed before claim | recipient state `expired` |
| 4409 | `replaced`, `busy` | newer socket for the role / another recipient session active | `replaced`: ignore if it hits a socket that is no longer the client's current one, else stop silently; `busy`: show "un autre appareil reçoit déjà ce partage" |
| 4410 | `closed`, `expired`, `exhausted`, `mode_server`, `not_found`, `claims_exhausted`, or a `closed` reason (§6.3) | share gone or not P2P | recipient: `mode_server` → `switched`; anything else → `closed{reason}`. Sender: `exhausted` → `done` (§3.3 step 8 (d)); `mode_server` → `fallback-done`; anything else → `closed{reason}` |
| 4426 | `sig_version` | unsupported `sig` | recipient: stop, "rechargez la page". Sender: state `offline` (a running DataChannel transfer continues), keep reconnecting at the 15 s cap, note "Rechargez la page après le transfert."; **never** reload automatically (the reload marker would close the share) |

r4 (amendment native-4): an app below `minClient` is refused **before** the upgrade with HTTP `426
upgrade_required` (not a close code); the apps map it, and a `4426`, to "mettez à jour oneSafe" and stop (the sender
keeps its §4.8 4426 behaviour for a running transfer).

Client reconnect policy (signal.js): reconnect on 1001, 1005, 1006, 1011, 1012, 1013 and network errors, backoff
1, 2, 4, 8, 15 s (cap 15 s, ±20 % jitter), until a final code (any other) or the session ends. On reconnect the sender
re-sends `hello{secret}` (secret from memory), the recipient `hello{}`.

- **REST probe.** After **3 consecutive attempts that never reached `open`** (HTTP refusals at upgrade surface as
  1006), the client checks its state over REST before continuing: recipient `GET /api/verifications/:nonce/status`
  then `GET /api/shares/:id/meta`, sender `GET /api/shares/:id/meta`. 403/404, or a terminal answer (verification
  `rejected`/`expired`/`consumed`; share status ≠ `active`; share `mode = 'server'`) → stop with the matching state
  (recipient `expired` / `closed` / `switched`; sender `closed` / `done` / `fallback-done` per the 4410 mapping).
  Otherwise keep the backoff (and probe again after every further 3 failed attempts).
- **Recipient deadline.** An unclaimed recipient stops reconnecting once `welcome.deadline` has passed → state
  `expired`.

### 4.9 Presence, pairing, liveness

- Presence = a sender row in `p2p_conn` with `last_seen_at > now() − 90 s`. Each instance refreshes
  `last_seen_at` of its own rows every **20 s** with
  `UPDATE p2p_conn SET last_seen_at = now() WHERE instance_id = $1 AND id = ANY($2) RETURNING id` (`$2` = the connIds
  of the live local sockets, so a row whose DELETE failed is left for the purge to sweep); every live local socket whose connId
  is missing from the result (row truncated by a Postgres crash recovery — the table is UNLOGGED — or swept by §6.5
  step 1 during a DB outage) is **re-registered** by the reconciliation of §4.15. A heartbeat that fails (DB down) is
  simply retried at the next tick.
- Server WS pings every **25 s**; each tick: if `missed ≥ 2` → `terminate()`, else `missed++` and `ping()`; a pong
  resets `missed = 0`. A terminated or abnormally closed socket = **OFFLINE**, never CLOSED.
- Socket end (any reason except `bye`/REST close): one transaction, `SELECT 1 FROM share WHERE id = $1 FOR UPDATE`
  first (lock order §4.5; it also serializes the two releases of one share), then delete its row, reset the peer's
  `path`, and for the sender set `sender_left_at = now()` (if no other sender row); after commit NOTIFY
  `ctl peer-offline {role:'sender', connId}`; for the recipient NOTIFY `ctl peer-offline {role:'recipient', connId}`.
  A release that still fails is not marked done, so a later call can run it again; otherwise the presence sweep
  (§6.5 step 1) removes the row. A receiving instance forwards it and unpairs only when `connId` is its
  socket's paired peer, or when `connId` is absent (purge sweep, §6.5): a late peer-offline from a replaced socket never
  unpairs its replacement. Clients receive `peer-offline{role}`.
- Pairing: after any join (and on reconciliation, §4.15), if both a fresh sender row and a fresh recipient row exist,
  and (r3) the recipient row's `session_gen` equals its verification's current `session_gen` (a row of an older
  generation never pairs, §18.6), NOTIFY `ctl paired {session, senderConn, recipientConn}`; every instance holding a socket of that share records the
  peer's connId (§4.6) and sends `peer-ready{session}` then `turn-creds` to it (in that order, §4.6).
- Relay-room cap: `relay = (n < P2P_MAX_RELAY_ROOMS)` with

  ```sql
  SELECT count(DISTINCT c.share_id) FROM p2p_conn c
   WHERE c.share_id <> $1
     AND c.last_seen_at > now() - 90 s                         -- live row
     AND c.relay_issued_at > now() - TURN_TTL                  -- relay credentials still able to allocate
     AND (c.path = 'relay' OR (c.path IS NULL AND c.relay_issued_at > now() - interval '2 minutes'))
     AND EXISTS (SELECT 1 FROM p2p_conn p WHERE p.share_id = c.share_id AND p.role <> c.role
                  AND p.last_seen_at > now() - 90 s)           -- the other side is present too
  ```

  A room counts as soon as it was handed relay credentials, until it reports a path; `path = 'relay'` is only accepted
  from sockets that got `relay:true` (§4.3). If false, `turn-creds` carries STUN servers only and `relay: false`.
  Whenever a socket is given `relay:true` (fresh or cached credentials), its row's `relay_issued_at = now()`.
  The path follows the live pairing, not the socket's lifetime: it is reset to NULL (row and the socket's last
  written path) when a pairing starts (`applyPairing`, before `peer-ready`) and when it ends (`peer-offline` handling,
  an unpairing reconciliation, and, for every row of the share, the release of a socket's row); clients report
  `none` when their PeerConnection closes, fails or is given up, and re-report a live channel's path on `turn-creds`.
  Consequences: a room whose peer left, or that reported `none` (a failed transfer whose two sockets stay open), stops
  counting at once; a dishonest client cannot hold a room by reporting `relay` alone, nor longer than its relay
  credentials (renewing them needs `turn-refresh`, while paired, ≤ 1 per 30 s, and the per-share mint cap of §4.13:
  at most about `TURN_MAX_MINTS_PER_ROLE × (TURN_TTL − 180 s) + TURN_TTL` per role). Trade-off: an honest relayed
  transfer longer than `TURN_TTL` that never refreshes stops counting while still relayed (coturn's quotas and
  `max-bps` stay the hard bound). This cap manages capacity for **honest** clients; the abuse bound is coturn's quotas
  and `max-bps` plus the per-share credential cap (§4.13). No per-actor cap (per recipient address or sender IP)
  (the beta code that bounded 1a is gone, *No gate*): the per-IP REST limits, `P2P_IP_DENYLIST` and coturn's quotas
  are the bound; revisit if relay abuse shows up in `p2p_transfer`.
- After `ctl done` the socket drains (§4.4 `done`, `DONE_GRACE_MS` = 3 s) instead of closing at once, so the last
  `report` of either side is not lost; the recipient branch of the reconciliation (§4.15 step 1) drains the same way.

### 4.10 Shutdown (`preClose`)

Close every local socket with **1012 `restart`**, delete this instance's `p2p_conn` rows, set `sender_left_at = now()`
for shares whose sender row was deleted, NOTIFY `ctl peer-offline {role, connId}` for each deleted row (peers on other
instances), terminate sockets that have not finished the close handshake after 2 s, close the ws server, call `done()`.
**Never close a share** on shutdown.

### 4.11 NOTIFY relay (server ↔ server)

- Channel per share: `p2p_` + first 32 hex chars of `sha256(UTF8(shareId))` (lowercase → safe unquoted identifier,
  no case folding issue, raw shareId never in `pg_listening_channels`).
- `LISTEN`/`UNLISTEN` issued on the single listener client, **reference-counted** per channel; a join awaits its
  `LISTEN` **before** its checks (§4.5). While the listener is down (`isListenerUp() === false`, including its
  reconnect backoff) `listenRoom` **rejects immediately** instead of waiting; the join is closed with 1013
  `unavailable` and the client retries with its backoff.
- `ctl` bodies: `paired {session, senderConn, recipientConn}`, `peer-offline {role, connId?}` (§4.9), `claimed {}`,
  `done {ackToken}` (the instance forwards the token to its sender socket only), `closed {reason}`,
  `mode-changed {}`, `kick {connId}`. (`verification` is reserved and unused: the sender's live
  `verification{status, reason?}` events come from the existing `verification` channel through `onAnyVerification`;
  each instance pushes `pending`, `verified`, `rejected` and `expired` to its local sender sockets.)
- Payload (JSON text, MUST be < 7900 B; client envelopes ≤ 7000 B leave room for the wrapper):

```jsonc
{ "v": 1,
  "k": "relay" | "ctl",
  "to": "sender" | "recipient" | "both",
  "from": "<connId>",            // relay only
  "t": "<type>",                 // relay: client type; ctl: paired | peer-offline | claimed | done | closed | mode-changed | kick | verification
  "b": { … } }
```

`ctl kick {connId}` → the instance holding that connection closes it with 4409 `replaced`.

### 4.12 Expiry or close during a transfer

- `closed{reason:'expired'}` while `transferring`/`finalizing`: both engines MAY finish the transfer over the open
  DataChannel (K2 already released); the recipient's ack then gets 410 and is ignored; the sender treats COMPLETE as
  `done{acked:false}`. `closed{reason:'sender_delivered'}` is ignored by a recipient in `finalizing` (its file is
  complete; it goes on to `done`). Any other `closed` reason → both abort (`closed`), except a recipient in
  `finalizing`, which still finishes (its file is already complete and verified).

### 4.13 TURN REST credentials

```
expiry     = floor(now_ms / 1000) + TURN_TTL            (default 900 s)
username   = `${expiry}:${randomHex(16)}`               (32 hex chars; no email, no shareId)
credential = base64( HMAC-SHA1( key = UTF8(TURN_SECRET) as-is, msg = UTF8(username) ) )
iceServers = [ { urls: STUN_URLS } ]                                 if STUN_URLS non-empty
           + [ { urls: TURN_URLS, username, credential } ]           if TURN_URLS non-empty and relay allowed
```

- Minted per share and role (distinct username per role), only after pairing, never sent through NOTIFY.
- **Cached per share and role.** The last username minted for a role is stored on the share row
  (`turn_user_sender` / `turn_user_recipient`, §7.2); the credential is recomputed from it (HMAC). A `turn-creds`
  (after `peer-ready`, on `turn-refresh`, after a reconnect, a restart or a resync) reuses that username, whichever
  socket of the role asks, while at least `TURN_REFRESH_MARGIN_S` (180 s) of validity remain, so a role mints at most
  one new username per `TURN_TTL − 180 s` however often its socket is replaced. The socket keeps a local copy
  (`conn.turn`) only to skip the database. The `relay` decision (§4.9) is re-evaluated on every `turn-creds`; going
  from `relay:false` to `relay:true` reuses a fresh stored username or mints (counted below).
- **Capped per share.** At most `TURN_MAX_MINTS_PER_ROLE` (default **3**) new usernames per role over the share's life,
  decided under the share row lock (`SELECT turn_user_<role>, turn_mints_<role> … FOR UPDATE`, then
  `UPDATE share SET turn_mints_<role> = turn_mints_<role> + 1, turn_user_<role> = $2`). Since reconnects reuse the
  stored username, the cap is only reached by transfers outliving several `TURN_TTL − 180 s` windows.
  Past the cap, `turn-creds` carries STUN servers only with `relay:false`, and an info line
  `{ share: shareHash, role, event: 'turn_cap' }` is logged. Allocations outlive their credentials in coturn, so an
  ongoing relayed transfer is unaffected; only new allocations (ICE restart, rebuild, new session) need a mint.
- Log line at info: `{ share: shareHash, role, turnUser: username }` (the IP is in the upgrade request log).
- **Allocation bound.** One share can hold at most `2 × TURN_MAX_MINTS_PER_ROLE × TURN_USER_QUOTA` coturn
  allocations (defaults 2 × 3 × 12 = 72), whether or not its clients keep refreshing them after the credentials
  expired (a refresh reuses the session's HMAC key); `max-allocate-lifetime=600` ends the allocations nobody
  refreshes. Compare with `TURN_TOTAL_QUOTA`: the prod `.env.prod` template sets **800** (840 relay ports), so one
  share is ≤ 9 % of the server's allocations; the compose default stays 120 (decision 16). Abuse through many shares
  is an accepted residual risk (research risk 5), handled by monitoring, `oss share-close`, `P2P_IP_DENYLIST` and a
  coturn restart as the manual kill.
- The key is the **string** `TURN_SECRET` (hex text), not its decoded bytes (coturn uses `strlen(secret)`).
- `TURN_URLS` non-empty with an empty `TURN_SECRET` → startup error.

### 4.14 Abuse controls on signaling

Per socket token bucket: capacity 50, refill 20 msg/s; empty → close 4400 `rate_limited`. Max 2000 relayed messages
per socket, and max **3000 client messages of any type** per socket → 4400 `too_many`. Per-type caps on the
non-relayed types that write to the DB: `report` ≤ 4 per socket, `path` only on change and ≤ 1 write per 2 s (latest
kept, §4.3), `turn-refresh`
≤ 1 per 30 s (§4.3, §4.13); candidates §4.7. Hello timeout 5 s → 4401 `hello_timeout` (dropped 2 s later if the
client does not answer the close, §4.1). Per-client socket caps and the IPv6 /64 rate-limit key: §4.1.
`P2P_IP_DENYLIST` checked in `preValidation` of both endpoints (HTTP 403).

### 4.15 Instance reconciliation (heartbeat and `resync`)

`reconcile(socket)` brings one live local socket back in line with the database. It runs for every live local socket
when `onResync` fires (the listener reconnected: `ctl` events committed meanwhile were lost), and for each socket whose
row the heartbeat found missing (§4.9). It is serialized with the socket's notification queue (§4.6). Steps:

1. Re-read `share(status, mode, close_reason, expires_at)`. If the share is no longer an active P2P share, emit what the
   lost `ctl` would have produced and close the socket, then stop:
   - status `exhausted`: recipient → `done{}` + drain then 1000 `done` (§4.9); sender → close 4410 `exhausted` (the token is gone; the
     sender maps the code per §4.8 / §3.3 step 8 (d));
   - any other non-active status → `closed{reason: close_reason}` + 4410 `<close_reason>`;
   - `mode = 'server'` → `mode-changed` + 1000 `mode_changed`.
2. Check that the socket's `p2p_conn` row exists. If not, re-register it in one transaction:
   `INSERT … ON CONFLICT DO NOTHING`; sender: if the partial unique index is held by another connId → close the local
   socket 4409 `replaced`; else `UPDATE share SET sender_left_at = NULL WHERE id = $1 AND status = 'active' AND
   mode = 'p2p'`; recipient: if the slot is held by another connId → close 4409 (`replaced` for the same nonce, else
   `busy`); the recipient's verification is re-evaluated with the §4.5 step 3 rules (deadline, resumed attempt, cap)
   and the socket is closed with the same code on refusal; a recipient socket whose remembered `session_gen` (§4.5
   step 5) differs from the verification's current one → close 4409 `replaced` (a resume happened, §18.6). A
   re-inserted row (with the socket's remembered `session_gen`) also NOTIFYs `ctl paired` (when both rows exist), so
   a peer unpaired by the purge's `peer-offline` re-pairs too.
3. Re-run the pairing check (§4.9) from the two rows: when both fresh rows exist and the recipient row's
   `session_gen` equals the verification's (r3), record the peer's connId (§4.6) and send `peer-ready{session}` +
   `turn-creds` to this socket again (clients treat both as idempotent; cached credentials, §4.13). A recipient
   socket whose row carries an older `session_gen` is never paired: it is closed 4409 `replaced`.
4. On `onResync` only, and only after steps 1–3 for that socket: send `resync`.

---

## 5. REST API

Error body (new and changed paths): `{ "error": "<French message>", "code": "<code>" }`. Existing error paths
that only send `{error}` MAY keep it; every code listed below MUST be sent with `code`.
All `/api/*` responses keep `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.

**Amendment native-8 (r4)** supersedes the previous paragraph: **every** non-2xx JSON response of `/api/*` (REST
and WebSocket upgrade refusals, rate-limit 429, unknown route 404, unhandled 500) carries `{error, code}`; the
`error` text is French or English from the request's `Accept-Language` (absent → French; otherwise the
highest-weighted `fr`/`en` range, `*` counting as French; none → English), with `Content-Language` and `Vary: Accept-Language`. The same
language applies to the eligibility `reason`/`warning`, the create `warning`, the verification `subject`/`body`, the
status `reason`/`detail` and the sender socket's `verification.reason`. New codes and the EN texts: §5.12 and
`AMENDMENT-native.md` §8.

**Amendment native-4 (r4).** Native apps send `X-Share-App: android/<versionCode>` | `ios/<CFBundleVersion>` on every
request (grammar `^(android|ios)/[0-9A-Za-z._-]{1,32}$`). An `onRequest` hook on `/api/*` (except `/api/health`)
answers 400 `bad_app` for a malformed value and **426 `upgrade_required`** for a build below
`minClient[platform]`. There is no per-platform rollout flag (*No gate*). Requests without the header are web requests: unchanged. `AMENDMENT-native.md` §4.

Secrets stay out of logs: the server MUST NOT log the request bodies of `/ack` and `/close`, the `X-Share-Meta`
(carries K2 and `ackCommit`) or `X-Sender-Secret` headers, nor (§4.1) the body of a signaling `hello` frame; error
responses never echo them.

### 5.1 `GET /api/config` (rate 120/min)

```json
{
  "build": "3f2a9c1d0e7b",
  "sig": 1,
  "p2p": "on",                       // deprecated constant (*No gate*); no current client reads it
  "serverMaxBytes": 26214400,
  "serverTtlHours": [1, 2, 4, 8, 12, 24],
  "serverDefaultTtlHours": 24,
  "p2pTtlHours": [1, 2, 8, 24],
  "p2pDefaultTtlHours": 2,
  "maxClaims": 3,
  "swSink": true,
  "abuseContact": "abuse@example.org" | null,
  "sourceRepos": ["https://github.com/LunabeeStudio/oneSafe-share", "https://github.com/LunabeeStudio/oneSafe6_SDK_Android",
                  "https://github.com/LunabeeStudio/oneSafe6_iOS"],  // r3, §18.9; [] when SOURCE_REPOS is set empty
  // r4, amendment native-4 (additive; the apps read p2p, serverMaxBytes, *TtlHours, maxClaims, abuseContact today;
  // `platforms` was removed with the per-platform flags, *No gate*):
  "minClient":  { "android": "<build>" | null, "ios": "<build>" | null },
  "softClient": { "android": "<build>" | null, "ios": "<build>" | null },
  "linkBase": "https://share.example.com",          // = PUBLIC_URL
  "appP2pTtlHours": [1, 2, 8],                      // Direct lifetimes for app senders (§5.3)
  "protocols": { "share": [2], "item": [1], "client": [2], "sig": [1], "osp": [1] }
}
```

An app below `minClient` gets 426 on this route too (its first call). Compatibility window for every listed
protocol version: 12 months (`AMENDMENT-native.md` §4.5).

### 5.2 `GET /api/health`

`200 {"ok": true, "sha": GIT_SHA, "listener": true}`; `503 {"ok": false, "sha": GIT_SHA, "listener": false}` while
the LISTEN client is down (DB query errors keep propagating as 500).

### 5.3 `POST /api/shares` (rate 30/h, both modes)

Header `X-Share-Meta: b64url(UTF8(JSON))`:

```jsonc
{
  "mode": "server" | "p2p",          // default "server"
  "shareId": "<22 chars [A-Za-z0-9_-]>",
  "recipientEmail": "…",
  "senderEmail": "…",                // optional
  "senderName": "…",                 // optional, ≤ 80 after trim; r3: Unicode Cc and Cf characters removed first (below)
  "k2": "<b64 32 B>",
  "ackCommit": "<b64 32 B>",         // §2.9, REQUIRED in both modes
  "ttlHours": 2,
  "declaredSize": 123456789,         // p2p: REQUIRED content size (bytes); server: optional content size
  "client": "chromium/desktop"       // optional, p2p telemetry (§11.1 `client` regex; anything else → stored as NULL)
}
```

Unknown fields (`iv`, `maxReads`, and since *No gate* `betaCode`, …) are ignored.

`senderName` (r3 review, both modes): every character of Unicode general category `Cc` or `Cf` (`/[\p{Cc}\p{Cf}]/gu`:
CR/LF and other controls, bidi controls U+202A–U+202E and U+2066–U+2069, U+200E/U+200F, zero-width characters) is
removed, then the value is trimmed and cut to 80 characters; empty after that → `null`. The stored value feeds the
verification `subject` (the anti-phishing line the recipient confirms, now one click from a webmail compose URL,
§18.2), `/meta.sender` and the sender page.

Server mode: `Content-Type: application/octet-stream`, body = stored blob (§2.6). Checks: body is a Buffer (415
`bad_content_type`); `byteLength ≤ 26 279 936` (413 `too_large`); `validateStoredBlob` (400 `bad_ciphertext`);
`ttlHours` integer in [1, 24] (400 `bad_ttl`); `declaredSize` absent or integer in [0, 26 214 400] (400 `bad_size`).
Inserted with `mode='server'`, `max_reads=1`, `iv=NULL`.

P2P mode: **no body** (no `Content-Type`, `Content-Length: 0`; a zero-length body of any type counts as no body;
any non-empty body → 400 `unexpected_body`). Checks in order:
client IP in `P2P_IP_DENYLIST` → 403 `denied`;
`ttlHours ∈ {1,2,8,24}` (400 `bad_ttl`); `declaredSize` safe integer ≥ 0 (400 `bad_size`). The server generates
`senderSecret = randomB64Url(32)` and `cancelToken = randomB64Url(32)`, stores their sha256, `sender_left_at = now()`
(a tab that never connects is reaped by the grace), `ciphertext = NULL`, `iv = NULL`, `max_reads = 1`, and inserts the
share's telemetry row `p2p_transfer(share_hash, attempt = 0, sender_client = client, declared_bytes = declaredSize)`
(so shares whose sender tab dies before any claim — e.g. iOS tab discards — are measurable, §11.2).

Common checks: shareId (400 `bad_share_id`), recipient (400 `bad_recipient`), sender email (400 `bad_sender`),
`k2`/`ackCommit` decode to 32 B (400 `bad_keys`), eligibility (422 `domain_not_eligible`, unchanged), duplicate id
(409 `conflict_id`).

Response `201`:

```jsonc
{ "shareId": "…", "mode": "server" | "p2p", "expiresAt": "<ISO>", "recipient": "<masked>",
  "policy": …, "warning": "…" | null,
  "senderSecret": "<b64url 32 B>",   // p2p only, returned once
  "cancelToken": "<b64url 32 B>",    // p2p only, returned once
  "senderWebmail": "gmail" | "outlook" | "microsoft365" | null }   // r3, both modes: webmailFor(senderEmail), null without senderEmail (§18.2); the sender page does not depend on it (it uses /api/eligibility)
```

**Amendment native-4 / native-6 / native-7 (r4), app requests only** (valid `X-Share-App`):

- The apps' `X-Share-Meta` holds, in this order, `mode, shareId, recipientEmail, senderName?, k2, ackCommit,
  ttlHours, declaredSize?, betaCode?` (absent members omitted; never `senderEmail`, never `client`). A `betaCode`
  is ignored (*No gate*): an app Direct create needs no code.
- P2P: `ttlHours ∈ {1, 2, 8}` (`config.p2p.appTtlHours`, else 400 `bad_ttl`); the row stores `sender_app =
  <platform>` and `sender_grace_min = P2P_APP_SENDER_GRACE_MIN` (default 15, §6.3); the attempt-0
  `sender_client` = a valid `meta.client`, else `<platform>/mobile`.
- No platform gate (*No gate*). Server mode otherwise unchanged.

### 5.4 `GET /api/eligibility`

Unchanged checks; the `200` bodies gain `webmail` (r3, §18.2), computed for the queried address whatever the verdict:
`{ "ok": true, "warning": "…" | null, "webmail": … }` / `{ "ok": false, "reason": "…", "webmail": … }` with
`webmail ∈ "gmail" | "outlook" | "microsoft365" | null`. The `400` (invalid address) is unchanged.

### 5.5 `GET /api/shares/:id/meta` (rate 120/min, unauthenticated)

```jsonc
{
  "sender": { "name": …, "email": … } | null,
  "recipient": "<masked>",
  "expiresAt": "<ISO>",
  "status": "active" | "exhausted" | "expired" | "closed",
  "mode": "server" | "p2p",
  "presence": "online" | "offline" | "closed" | null,  // p2p only; null in server mode
  "size": 123456 | null,      // coalesce(declared_size, octet_length(ciphertext)), MUST be a JSON number:
                              // node-pg returns int8 as a string → select `…::float8` or apply Number() (values < 2^53).
                              // p2p: exact. server: display only, null under 64 KiB, else rounded up to 64 KiB
                              // (an exact size would give away a shared password's length before any proof)
  "readsLeft": 0 | 1,         // compat: 1 iff status = active
  "claimsLeft": 0 | 1 | 2 | 3,
  "verifyAddressDomain": "verify.example",
  "senderKind": "app" | "web" | null   // r4, amendment native-7: p2p only (`app` iff share.sender_app IS NOT NULL); the web recipient's offline copy
}
```

Lazy status: `active` and `expires_at < now()` → `expired`; P2P `active` with no fresh sender row and
`sender_left_at + grace < now()` → `closed`. `presence = 'closed'` iff status is `closed`; else `online` iff a fresh
sender row exists; else `offline`. No timestamps (coarse presence only). 404 `not_found` unchanged.

### 5.6 `POST /api/shares/:id/verifications` (rate 20/10 min; unchanged limits)

Refusals: 404 `not_found`; share not `active` / expired / P2P grace elapsed / `claims ≥ 3` → 410 `gone`
(`claims_exhausted` when the cap is the reason);
10 attempts / share / 10 min → 429 `too_many_attempts`. A P2P sender being offline does **not** block.

Cookie `osv_<nonce>` as today (`HttpOnly`, `SameSite=Strict`, `Secure` on https, `Path=/api/verifications/<nonce>`;
r4: `__Host-osv_<nonce>`, `Path=/` on https, web requests only — amendment native-11)
with `maxAge = 3000` (r3: 50 min = 20-min proof window + 30 min after the proof, §18.5). After insert:
`notifyVerification(nonce)` (feeds the sender's live `verification` events). Response `201` (r3 values):

```jsonc
{ "nonce": "<32 hex>", "address": "verify+<nonce>@<VERIFY_DOMAIN>", "subject": "…", "body": "…",
  "expiresInSeconds": 1200,                 // proof window, verificationTtlMinutes × 60
  "claimWithinSeconds": 3000 | 1500,        // upper bound from creation: (20 + 30) min on a P2P share, (20 + 5) min in server mode
  "webmail": "gmail" | "outlook" | "microsoft365" | null,    // webmailFor(share.recipient_email), §18.2; read by the native apps only (r5-7)
  "sessionToken": "<b64url 32 B>" }        // r4, amendment native-5: app requests only (valid X-Share-App)
```

**Amendment native-5 (r4).** For an app request the server returns `sessionToken` (the token whose sha256 is
`session_token_hash`) and **MUST NOT** send `Set-Cookie` (on iOS a cookie would be persisted by `NSURLSession`
outside the safe). The app then sends `Authorization: Bearer <sessionToken>` on status, events, claim, ack, resume and
the recipient WebSocket (§4.1). Web requests: cookie as below, renamed `__Host-osv_<nonce>` with `Path=/` (amendment
native-11, §18.5). `subject`/`body` are localized (amendment native-8; the `[nonce8]` tag and the anti-phishing
sentence in both languages).

### 5.7 `POST /api/verifications/:nonce/claim` (rate 30/min)

Request header `X-Share-Client: 2` (sent by every v2 client, `api.js`, and by the apps). Cookie checks as today
(404/403); r4 (amendment native-5): or `Authorization: Bearer` — then the success path **never** sets a cookie. A
request
without `X-Share-Client: 2` → 409 `reload` ("Rechargez la page."), checked **before any state change** (a cached
pre-v2 page must not burn a claim). Then, in one transaction (`FOR UPDATE` on verification then share):

`deadline_at` and the generations `session_gen` / `claimed_gen` are defined in §18.5–§18.6 (a NULL `claimed_gen` reads
as 0; a NULL `deadline_at` as `created_at + 15 min`).

| Order | Condition | Result |
|---|---|---|
| 1 | verification `verified` and `now ≥ deadline_at` | mark `expired` → 410 `verification_expired` |
| 1r | **resumed attempt past its deadline**: `claimed` ∧ share `mode='p2p'` ∧ `session_gen > claimed_gen` ∧ `now ≥ deadline_at` | 410 `verification_expired` (status unchanged) |
| 2a | **same-session re-claim**: verification `claimed` ∧ `session_gen = claimed_gen` ∧ `claimed_at > now() − serverAckWindowMinutes` (10 min) ∧ share active (server mode also needs `ciphertext IS NOT NULL`; P2P goes through rows 5p–7p) | the same 200 for the share's **current** mode; `claims` unchanged; `last_claim_at = coalesce(last_claim_at, now())` (only set when the fallback PUT reset it, so the 10-min unacked purge still applies); `claimed_mode` set to the current mode (a lost response or a mode switch never locks the recipient out) |
| 2r | **resumed re-claim (U11)**: `claimed` ∧ `claimed_mode='p2p'` ∧ share `mode='p2p'` ∧ `session_gen > claimed_gen` ∧ `now < deadline_at` | continues with rows 3–7p exactly like a fresh claim of a `verified` session (it **counts**) |
| 2 | status not `verified`, and not rows 2a/2r, and not the fallback re-claim case (`claimed` ∧ `claimed_mode='p2p'` ∧ share `mode='server'`, any age) | 409 `not_verified` |
| 3 | share missing / not active / expired / closed | verification `consumed` → 410 `gone` |
| 4 | `claims ≥ 3` (not for row 2a or the fallback re-claim) | `verified`: verification `consumed` → 410 `claims_exhausted`; row 2r: status unchanged → 410 `claims_exhausted` |
| 6p | P2P: no fresh sender row | 409 `sender_offline` (verification untouched) |
| 7p | P2P: no fresh recipient row with this nonce **and** `p2p_conn.session_gen = verification.session_gen` (r3: the joined socket belongs to the attempt being claimed, §18.6) | 409 `not_joined` (verification untouched) |
| 5s | server: `ciphertext IS NULL` | verification `consumed` → 410 `gone` |

Success (both modes): verification `status='claimed'`, `claimed_at=now()` (every success except row 2a, which leaves
it so its 10-min window never slides; the fallback re-claim sets it, so a lost response right after it is still served
by row 2a), `claimed_mode=<mode>`,
`claimed_gen=session_gen` (fresh claim, row 2r and the fallback re-claim, which closes a resumed attempt so a lost
response right after it is still served by row 2a; row 2a leaves it);
share `claims += 1` (except row 2a and the fallback re-claim); `last_claim_at = now()` for a fresh claim and row 2r;
row 2a and the fallback re-claim set `last_claim_at = coalesce(last_claim_at, now())` (the fallback PUT reset it to
NULL, so the first post-fallback re-claim of any verification starts the 10-min unacked window of §6.5 step 4 and
later re-claims never extend it). **P2P only**:
upsert the `p2p_transfer` row `(share_hash, attempt=claims)` with `declared_bytes` (server-mode claims never create
`p2p_transfer` rows; the attempt-0 row comes from the P2P create, §5.3). The **read is not consumed**. Cookie re-set (same attributes) with
`maxAge = max(60, ceil((expires_at − now)/1000))`. P2P: NOTIFY `ctl claimed` → sender (not for row 2a).

All response header values (below) are computed **inside** the transaction, before COMMIT, so a header error can never
burn a claim; every value is ASCII.

Response `200`:

| Header | Value |
|---|---|
| `X-Share-Id` | shareId |
| `X-Share-Recipient` | `encodeURIComponent(stored recipient)` (already trimmed/lowercased; may contain non-ASCII); the client applies `decodeURIComponent` before using it as `E` (§2.3) |
| `X-Share-K2` | b64(K2) |
| `X-Share-Mode` | `p2p` \| `server` |

Server mode: `Content-Type: application/octet-stream`, body = stored blob. P2P: empty body. **No** `X-Share-Iv`,
**no** `X-Share-Reads-Left`. The "share ouvert" sender e-mail moves to the ack.

### 5.8 `POST /api/verifications/:nonce/ack` (rate 30/min)

Body `application/json` `{ "ackToken": "<b64url 32 B>" }` (400 `bad_body` otherwise). Header `X-Share-Client: 2`
(else 409 `reload`, before any state change). Cookie checks as claim (r4: or bearer, amendment native-5). The body is
never logged (§5). r4 (amendment native-11): a successful ack of a cookie session clears the cookie (`Max-Age=0`).

| Condition | Result |
|---|---|
| verification `consumed` with `acked_at` set and share `exhausted` | 200 `{ok:true}` (idempotent) |
| status ≠ `claimed` | 409 `not_claimed` |
| share not `active` (expired, closed, purged) | 410 `gone` |
| `SHA-256(ackToken) ≠ ack_commit` | 403 `ack_invalid` (nothing changes) |
| ok | share `status='exhausted'`, `reads=1`, `ciphertext=NULL`, `k2_wrapped=NULL`, `sender_secret_hash=NULL`, `cancel_token_hash=NULL`, `closed_at=now()`, `close_reason='acked'`; verification `consumed`, `acked_at=now()`; P2P: telemetry outcome event `done` / `acked` (§11.1); NOTIFY `ctl done {ackToken}` (P2P); `notifySender(… 'votre partage a été ouvert' …)`; 200 `{ok:true}` |

### 5.9 `PUT /api/shares/:id/ciphertext` — in-place fallback (rate 10/h, `bodyLimit` = 26 279 936)

Headers: `X-Sender-Secret: <b64url 32 B>`, `Content-Type: application/octet-stream`; body = stored blob encrypted with
**mode 0**. Checks: denylist (403 `denied`); 404 `not_found`; `mode ≠ 'p2p'` → 409 `not_p2p`; not active/expired →
410 `gone`; secret → 403 `bad_secret`; `declared_size > 26 214 400` → 413 `too_large`; body checks as §5.3 server mode.
Effects (one transaction): `ciphertext=body`, `mode='server'`, `last_claim_at=NULL`, `sender_left_at=NULL`
(server-mode shares do not use presence), `sender_secret_hash=NULL`, `cancel_token_hash=NULL` (a server-mode share has
no sender credential: a late `pagehide` beacon or reload marker can never close it), telemetry outcome event
`fallback` / `fallback` (§11.1); then NOTIFY `ctl mode-changed` (instances send `mode-changed` and
close sockets 1000 `mode_changed`).
Response `200 {"ok": true, "mode": "server"}`. The `X-Sender-Secret` header is never logged (§5).

### 5.10 `POST /api/shares/:id/close` (rate 30/10 min)

Body JSON, sent as `application/json` **or** `text/plain` (sendBeacon): `{ "senderSecret"?: b64url, "cancelToken"?:
b64url, "reason"?: "stop" | "pagehide" | "reload" | "delivered" }` — exactly one credential, and `delivered` only with
`senderSecret` (400 `bad_body` otherwise). The body is never logged (§5).

Evaluated in this order:

| # | Condition | Result |
|---|---|---|
| 1 | unknown shareId | 404 `not_found` |
| 2 | status ≠ `active` (already closed, expired, exhausted) | 200 `{ok:true, status, changed:false}` (idempotent; status is public via `/meta`) |
| 2b | `mode = 'server'` (incl. after a fallback, whose credentials are NULL) | 409 `not_p2p` (no change) |
| 3 | credential does not match its hash (a NULL hash never matches) | 403 `bad_secret` |
| 4 | `cancelToken` while a fresh sender row exists | 409 `sender_online` |
| 5 | ok, reason `delivered` (sender holds an in-band COMPLETE but no ack arrived, §3.3 step 8) | `status='exhausted'`, `reads=1`, `close_reason='sender_delivered'`, `closed_at=now()`, `k2_wrapped=NULL`, hashes NULL; telemetry outcome event `done` / `sender_delivered` (§11.1, `abort_code='ack_missing'`); NOTIFY `ctl closed {reason:'sender_delivered'}` (a recipient still in `finalizing` ignores it, §4.12); 200 `{ok:true, status:'exhausted', changed:true}` |
| 6 | ok, other reasons | `status='closed'`, `close_reason` = `sender_stop` (secret, reason stop) \| `sender_bye` (secret, reason pagehide) \| `sender_reload` (cancel token), `closed_at=now()`, `ciphertext=NULL`, `k2_wrapped=NULL`, hashes NULL; telemetry outcome event `closed` / `close_reason` (§11.1); NOTIFY `ctl closed {reason}`; 200 `{ok:true, status:'closed', changed:true}` |

### 5.11 Existing `status` / `events` endpoints

`computeStatus` additionally expires a `verified` row past `deadline_at` (returns `rejected` with
`reason: "La vérification a expiré : recommencez."`, `detail: "session expirée"`). `claimed`/`consumed` are
returned as is. r3: a `pending` answer carries `stage` (`waiting` | `received`), the pending-expiry detail reads
`code expiré (20 min)`, and the SSE stream follows §18.3 (no-skip `received`, serialized sends with a monotonic
`stage`, de-duplication, hard stop at the end of the proof window + 1 s).
New endpoint `POST /api/verifications/:nonce/resume`: §18.6.
r4: status, events and resume accept `Authorization: Bearer` like claim (amendment native-5); `reason`/`detail` are
localized (amendment native-8). The apps poll `status` (they ignore `stage`) and do not call `resume`.

### 5.12 Error code table (French messages are normative defaults)

| HTTP | `code` | `error` |
|---|---|---|
| 400 | `bad_meta` | En-tête X-Share-Meta invalide |
| 400 | `bad_share_id` | shareId invalide |
| 400 | `bad_recipient` | Adresse du destinataire invalide |
| 400 | `bad_sender` | Adresse de l'expéditeur invalide |
| 400 | `bad_keys` | Données chiffrées invalides |
| 400 | `bad_ciphertext` | Format chiffré non reconnu : rechargez la page. |
| 400 | `bad_ttl` | Durée invalide |
| 400 | `bad_size` | Taille déclarée invalide |
| 400 | `unexpected_body` | Corps inattendu en mode direct |
| 400 | `bad_body` | Requête invalide |
| 403 | `denied` | Action refusée depuis cette adresse. |
| 403 | `bad_secret` | Clé d'expéditeur invalide |
| 403 | `ack_invalid` | Accusé de réception invalide |
| 403 | (existing) | Session de vérification absente / invalide |
| 404 | `not_found` | Partage introuvable ou supprimé |
| 409 | `conflict_id` | shareId déjà utilisé |
| 409 | `not_verified` | Vérification non validée ou déjà utilisée |
| 409 | `sender_offline` | L'expéditeur n'est pas connecté. |
| 409 | `not_joined` | Connexion au transfert absente. |
| 409 | `not_claimed` | Aucune tentative en cours pour cette vérification. |
| 409 | `not_p2p` | Ce partage n'est pas en mode direct. |
| 409 | `sender_online` | La page d'envoi est toujours ouverte. |
| 409 | `reload` | Rechargez la page. |
| 409 | `busy` | La réception est déjà en cours dans un autre onglet de ce navigateur. (r3, resume only, §18.6) |
| 410 | `gone` | Ce partage n'est plus disponible |
| 410 | `claims_exhausted` | Ce partage a atteint le nombre maximal de tentatives. |
| 410 | `verification_expired` | La vérification a expiré : recommencez. |
| 413 | `too_large` | Secret trop volumineux (25 Mo max) |
| 415 | `bad_content_type` | Corps attendu : application/octet-stream |
| 422 | `domain_not_eligible` | (unchanged, from eligibility) |
| 429 | `too_many_attempts` | Trop de tentatives, réessayez dans quelques minutes |
| 400 | `bad_app` (r4) | En-tête X-Share-App invalide |
| 400 | `bad_nonce` (WS upgrade, already) | Vérification introuvable |
| 403 | `forbidden` (WS upgrade, already) | Origine refusée |
| 403 | `session_invalid` (r4, replaces the code-less "existing" 403) | Session de vérification absente ou invalide |
| 404 | `verification_not_found` (r4) | Vérification introuvable |
| 426 | `upgrade_required` (r4) | Cette version de oneSafe est trop ancienne pour oneSafe Share : mettez l'application à jour. |
| 429 | `rate_limited` (r4, rate-limit plugin; keeps `statusCode`) | Trop de requêtes, réessayez dans {n} s |
| 500 | `server_error` (r4) | Erreur inattendue du serveur |

r4 (amendment native-8): the eligibility 400 answers `bad_recipient`; an unknown `/api/*` route answers 404
`not_found`. English texts of every code: `AMENDMENT-native.md` §8.3. The apps map the codes they know and fall back
on the HTTP status for the others.

### 5.13 `GET /api/shares/:id/status` — sender status (r4, amendment native-7; rate 120 / 10 min)

Sender-authenticated poll of the apps' background refresh. Header `X-Sender-Secret: <b64url 32 B>`, no body, never
logged. Order: bad id → 400 `bad_share_id`; unknown → 404 `not_found`; lazy status ≠ `active` → `200 {status, mode,
recipientWaiting:false, verifiedUntil:null}` (no secret check, the status is public through `/meta`); `mode='server'`
→ 409 `not_p2p`; secret missing/wrong (NULL hash never matches) → 403 `bad_secret`; else

```jsonc
{ "status": "active", "mode": "p2p",
  "recipientWaiting": true | false,     // claims < 3 and (a verified session before deadline_at, or a resumed attempt
                                        // before deadline_at, or a fresh recipient p2p_conn row)
  "verifiedUntil": "<ISO>" | null }     // latest deadline_at of those sessions
```

Read-only (never touches presence). The apps read
`recipientWaiting` and `verifiedUntil` only.

---

## 6. Lifecycle and state machines

### 6.1 Share status (`share.status`)

| Status | Meaning | Secrets |
|---|---|---|
| `active` | usable | K2 (+ ciphertext in server mode) present |
| `exhausted` | read counted (ack), P2P delivery proven in-band without ack (sender close `delivered`), or server-mode claim not acked within 10 min | ciphertext, K2, hashes NULL |
| `expired` | `expires_at` passed | NULL |
| `closed` | sender stop / bye / reload marker / offline grace elapsed / operator | NULL |

`max_reads` is always 1; `reads` becomes 1 on ack or `delivered`. `close_reason` ∈ `acked`, `sender_delivered`,
`unacked`, `expired`, `sender_stop`, `sender_bye`, `sender_reload`, `sender_offline`, `operator`.

### 6.2 Verification status

| Status | Entered when | Leaves to |
|---|---|---|
| `pending` | created (`received_at` set when a proof mail arrives, status unchanged, §18.3) | `verified`, `rejected`, `expired` (20 min) |
| `verified` | valid DKIM proof (sets `verified_at`, `deadline_at`) | `claimed`, `expired` (`deadline_at`), `consumed` (claim, resume or WS join refused: share gone / cap) |
| `claimed` | successful claim | `claimed` (counted re-claim of a resumed attempt, §18.6), `consumed` (ack accepted, share no longer active — purge, claim/resume refused because the share is gone) |
| `consumed` | terminal | — |
| `rejected` | proof refused | — |
| `expired` | deadline | — |

Deadlines (r3, §18.5): pending `created_at + verificationTtlMinutes` (**20 min**, U9); verified-unclaimed
`deadline_at = least(verified_at + 30 min, share.expires_at)` for a share in P2P mode at proof time (U10),
`least(verified_at + 5 min, share.expires_at)` in server mode, checked on WS join, on claim, on resume, lazily in status,
and by purge; claimed: valid while the share is `active` for the ack, row 2a and the fallback re-claim (server mode ends
10 min after the last claim via purge); a new counted attempt from a claimed session (U11) only before `deadline_at`.

### 6.3 P2P presence and closing

- ONLINE: fresh sender row. OFFLINE: no fresh sender row; grace = `sender_left_at + P2P_SENDER_GRACE_MIN`
  (capped by `expires_at`, since expiry wins). CLOSED: `status='closed'`.
- r4 (amendment native-7): the grace is **per share**, `coalesce(share.sender_grace_min, P2P_SENDER_GRACE_MIN)`
  minutes. App senders get `sender_grace_min = P2P_APP_SENDER_GRACE_MIN` (default 15) at creation: the oneSafe Share
  apps keep a Direct share only while their send screen lives and cannot resume it once their process is gone, so a
  share whose app stays offline closes like a web one instead of making its recipient wait until `expires_at`
  (2026-12-15; it was `ttlHours × 60`). A short loss (network, app briefly in the background) reconnects within the
  grace. Web shares are unchanged. Every grace check (`SQL_GRACE_ELAPSED`: `/meta`,
  verifications, claim, resume, fallback PUT, close, sender hello step 4, recipient join, purge step 3) uses it.
- CLOSED is reached **only** by: WS `bye` (pagehide or Arrêter), REST close with sender secret (Arrêter, sendBeacon on
  pagehide), REST close with the cancel-only token (reload marker, only without a live sender socket), offline grace
  elapsed (purge), operator close. A 1000/1001/1005/1006 close, ping timeout or 1012 restart = OFFLINE only.

### 6.4 Claims

Max 3 successful claims per share (`share.claims`), each needing a DKIM-verified session: a fresh proof, or (r3, U11,
Direct mode only) a **resumed attempt** of a session of the same browser proven less than 30 min ago (`deadline_at`,
same HttpOnly cookie, §18.6) — this amends decision 7 ("each claim needs a fresh DKIM proof") for that window only.
The same-session re-claim (§5.7 row 2a) and the fallback re-claim (§5.7 row 2) do not count; a resumed re-claim
(row 2r) does. Verification creation, the recipient WS join of an unclaimed session or of a resumed attempt (§4.5,
also on reconciliation §4.15), resume and claim refuse once the cap is reached.

### 6.5 Purge (`purgeOnce`, every 60 s, every instance) — exact order

1. Stale connections: `DELETE FROM p2p_conn WHERE last_seen_at < now() − 90 s RETURNING share_id, role`; for deleted
   sender rows `UPDATE share SET sender_left_at = now() WHERE id = ANY($1) AND sender_left_at IS NULL AND status =
   'active'` and NOTIFY `ctl peer-offline {role:'sender'}`. (A row swept while its socket is in fact still open — DB
   outage longer than ~70 s — is re-registered by its instance's next heartbeat, §4.9/§4.15, which clears
   `sender_left_at` again.)
2. Expiry (both modes): `UPDATE share SET status='expired', close_reason='expired', ciphertext=NULL, iv=NULL,
   k2_wrapped=NULL, sender_secret_hash=NULL, cancel_token_hash=NULL, closed_at=now() WHERE status='active' AND
   expires_at < now() RETURNING …` → mode-specific sender e-mail; P2P: NOTIFY `ctl closed {reason:'expired'}`;
   telemetry outcome event `expired` / `expired` (§11.1).
3. P2P grace: `UPDATE share SET status='closed', close_reason='sender_offline', k2_wrapped=NULL,
   sender_secret_hash=NULL, cancel_token_hash=NULL, closed_at=now() WHERE mode='p2p' AND status='active' AND
   sender_left_at < now() − make_interval(mins => $grace) AND NOT EXISTS (fresh sender row) RETURNING …` (r4:
   `$grace` = `coalesce(sender_grace_min, P2P_SENDER_GRACE_MIN)` per share, §6.3) → NOTIFY
   `ctl closed {reason:'sender_offline'}`, sender e-mail; telemetry outcome event `closed` /
   `sender_offline` (§11.1).
4. Server unacked: `UPDATE share SET status='exhausted', close_reason='unacked', ciphertext=NULL, k2_wrapped=NULL,
   closed_at=now() WHERE mode='server' AND status='active' AND last_claim_at < now() − interval '10 minutes'`.
5. Verifications: `pending` with `created_at < now() − verificationTtlMinutes` (20 min) → `expired`; `verified` with
   `coalesce(deadline_at, created_at + 15 min) <= now()` → `expired`; `claimed` whose share is not `active` →
   `consumed` (a claimed row is never expired: past `deadline_at` it only loses the right to start a new attempt).
6. Retention: shares not active with `closed_at` older than 7 days deleted (unchanged); `inbound_log` 30 days
   (unchanged); `p2p_transfer` with `created_at` older than 30 days deleted.

Sender e-mails (best effort, `notifySender`; outgoing mail is disabled in prod):

| Event | Subject | Body |
|---|---|---|
| ack accepted | oneSafe Share : votre partage a été ouvert | Votre partage destiné à {recipient} vient d'être ouvert (identité prouvée par e-mail signé DKIM). |
| expiry, server mode | oneSafe Share : votre partage a expiré | Votre partage destiné à {recipient} a expiré. Les données ont été supprimées. |
| expiry, P2P | oneSafe Share : votre partage direct a expiré | Votre partage direct destiné à {recipient} a expiré sans avoir été reçu. |
| P2P grace elapsed | oneSafe Share : votre partage direct a été fermé | Votre partage direct destiné à {recipient} a été fermé : la page d'envoi est restée déconnectée plus de {grace} minutes. |
| proof rejected | (unchanged, `inbound/verify.ts`) | (unchanged) |

Every UPDATE uses `RETURNING`, so each share is notified once even with concurrent purges.

---

## 7. Database

### 7.1 Status comments in the existing `CREATE TABLE`s

Update the comments only: share status `-- active | exhausted | expired | closed`; verification status
`-- pending | verified | claimed | consumed | rejected | expired`. Do not change the `CREATE TABLE` columns.

### 7.2 DDL appended to `backend/src/schema.sql` (idempotent, applied at every startup in one `pool.query`)

```sql
-- === share-v2 / P2P (release 1a) ============================================

-- One-time purge of pre-v2 shares: v1 ciphertexts cannot be read by the v2 client.
-- Runs only on a database whose share table does not have the `mode` column yet.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                  WHERE table_schema = current_schema() AND table_name = 'share' AND column_name = 'mode') THEN
    UPDATE verification SET status = 'expired' WHERE status IN ('pending', 'verified');
    UPDATE share SET status = 'expired', ciphertext = NULL, iv = NULL, k2_wrapped = NULL, closed_at = now()
     WHERE status = 'active';
  END IF;
END $$;

ALTER TABLE share ADD COLUMN IF NOT EXISTS mode               text   NOT NULL DEFAULT 'server'; -- server | p2p
ALTER TABLE share ADD COLUMN IF NOT EXISTS declared_size      bigint;       -- content bytes declared by the sender
ALTER TABLE share ADD COLUMN IF NOT EXISTS ack_commit         bytea;        -- sha256(ackToken), 32 B
ALTER TABLE share ADD COLUMN IF NOT EXISTS sender_secret_hash bytea;        -- p2p: sha256(senderSecret)
ALTER TABLE share ADD COLUMN IF NOT EXISTS cancel_token_hash  bytea;        -- p2p: sha256(cancelToken)
ALTER TABLE share ADD COLUMN IF NOT EXISTS sender_left_at     timestamptz;  -- p2p: start of the offline grace
ALTER TABLE share ADD COLUMN IF NOT EXISTS claims             int    NOT NULL DEFAULT 0;
ALTER TABLE share ADD COLUMN IF NOT EXISTS last_claim_at      timestamptz;
ALTER TABLE share ADD COLUMN IF NOT EXISTS close_reason       text;
ALTER TABLE share ADD COLUMN IF NOT EXISTS turn_mints_sender    int NOT NULL DEFAULT 0;  -- p2p: TURN usernames minted (cap TURN_MAX_MINTS_PER_ROLE)
ALTER TABLE share ADD COLUMN IF NOT EXISTS turn_mints_recipient int NOT NULL DEFAULT 0;
ALTER TABLE share ADD COLUMN IF NOT EXISTS turn_user_sender     text;  -- p2p: last TURN username minted for the role (reused while fresh)
ALTER TABLE share ADD COLUMN IF NOT EXISTS turn_user_recipient  text;
ALTER TABLE share ALTER COLUMN max_reads SET DEFAULT 1;

ALTER TABLE verification ADD COLUMN IF NOT EXISTS joined_at    timestamptz;
ALTER TABLE verification ADD COLUMN IF NOT EXISTS claimed_at   timestamptz;
ALTER TABLE verification ADD COLUMN IF NOT EXISTS claimed_mode text;        -- server | p2p
ALTER TABLE verification ADD COLUMN IF NOT EXISTS acked_at     timestamptz;

-- Live signaling sockets (presence). UNLOGGED: truncated by a Postgres crash recovery; rebuilt by instance
-- reconciliation (heartbeat) within 20 s, sockets stay open.
CREATE UNLOGGED TABLE IF NOT EXISTS p2p_conn (
  id              text PRIMARY KEY,                                -- connId, 16 random bytes hex
  share_id        text NOT NULL REFERENCES share(id) ON DELETE CASCADE,
  role            text NOT NULL,                                   -- sender | recipient
  nonce           text,                                            -- recipient: verification nonce
  instance_id     text NOT NULL,
  path            text,                                            -- direct | relay (reported; NULL = none / pairing changed)
  relay_issued_at timestamptz,                                     -- last turn-creds with relay:true
  connected_at    timestamptz NOT NULL DEFAULT now(),
  last_seen_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS p2p_conn_sender_uq    ON p2p_conn(share_id) WHERE role = 'sender';
CREATE UNIQUE INDEX IF NOT EXISTS p2p_conn_recipient_uq ON p2p_conn(share_id) WHERE role = 'recipient';
CREATE INDEX        IF NOT EXISTS p2p_conn_instance_idx ON p2p_conn(instance_id);

-- Transfer outcomes (no IP, e-mail, file name or raw shareId). Purged after 30 days.
CREATE TABLE IF NOT EXISTS p2p_transfer (
  id               bigserial PRIMARY KEY,
  share_hash       text        NOT NULL,           -- first 16 hex of sha256(shareId)
  attempt          int         NOT NULL,           -- 0 = the share itself (inserted at P2P create); n ≥ 1 = claim n
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  outcome          text,                           -- done | failed | aborted | fallback | closed | expired
  abort_code       text,                           -- abort/error code, or the close_reason for server closes
  close_reason     text,                           -- attempt-0 row only: how the share ended (§11.1)
  path             text,                           -- direct | relay | unknown
  declared_bytes   bigint,
  bytes_done       bigint,
  duration_ms      bigint,
  resumes          int         NOT NULL DEFAULT 0, -- tier-2 rebuilds
  ice_restarts     int         NOT NULL DEFAULT 0,
  sender_client    text,                           -- e.g. chromium/desktop
  recipient_client text,
  sender_build     text,
  recipient_build  text,
  sink             text                            -- picker | sw | memory
);
CREATE UNIQUE INDEX IF NOT EXISTS p2p_transfer_attempt_uq ON p2p_transfer(share_hash, attempt);
CREATE INDEX        IF NOT EXISTS p2p_transfer_created_idx ON p2p_transfer(created_at);

-- === UX addendum (revision 1a-r3, oneSafe6_common/share-protocol/SPEC.md §18) ======================
ALTER TABLE verification ADD COLUMN IF NOT EXISTS received_at timestamptz;          -- U4: a proof mail arrived (pending, before the verdict)
ALTER TABLE verification ADD COLUMN IF NOT EXISTS deadline_at timestamptz;          -- U10: set at proof; claim / join / resume before it
ALTER TABLE verification ADD COLUMN IF NOT EXISTS session_gen int NOT NULL DEFAULT 0; -- U11: bumped by /resume; input of peer-ready.session
ALTER TABLE verification ADD COLUMN IF NOT EXISTS claimed_gen int;                  -- U11: session_gen of the last counted claim
ALTER TABLE p2p_conn     ADD COLUMN IF NOT EXISTS session_gen int;                  -- U11: recipient rows: verification.session_gen at join (§4.5 step 5); sender rows NULL
-- Rows proven before r3 keep their old deadline (created_at + 15 min). Idempotent.
UPDATE verification SET deadline_at = created_at + interval '15 minutes'
 WHERE deadline_at IS NULL AND status IN ('verified', 'claimed');

-- === Native clients (revision 1a-r4, oneSafe6_common/share-protocol/AMENDMENT-native.md) =========
ALTER TABLE share ADD COLUMN IF NOT EXISTS sender_app       text;  -- android | ios (app P2P sender, X-Share-App); NULL = web
ALTER TABLE share ADD COLUMN IF NOT EXISTS sender_grace_min int;   -- per-share offline grace (minutes); NULL = P2P_SENDER_GRACE_MIN
-- p2p_transfer.sink comment becomes: picker | sw | memory | vault; *_client may be android/mobile, ios/mobile;
-- *_build of an app socket is <platform>-<build>.
```

Code touching `p2p_conn` runs after `migrate()`.

---

## 8. Configuration

### 8.1 Environment variables

| Variable | Default | Services | Meaning |
|---|---|---|---|
| `P2P_SENDER_GRACE_MIN` | `15` | backend | offline grace minutes |
| `P2P_APP_SENDER_GRACE_MIN` | `15` | backend | offline grace minutes of an app sender (stored in `share.sender_grace_min` at creation) |
| `P2P_MAX_RELAY_ROOMS` | `4` | backend | concurrent paired rooms on a `relay` path with live relay credentials before TURN is withheld (§4.9) |
| `P2P_IP_DENYLIST` | `''` | backend | comma-separated IPv4/IPv6 addresses or CIDRs (`node:net` `BlockList`); checked on P2P create, both WS upgrades, fallback PUT |
| `P2P_SW_SINK` | `on` | backend (→ `/api/config.swSink`) | `off` disables the service-worker sink (kill switch) |
| `TURN_SECRET` | `''` | backend, turn | coturn `static-auth-secret`; `openssl rand -hex 32` (hex: the coturn entrypoint evals args) |
| `TURN_URLS` | `''` | backend | comma-separated `turn:` URLs; empty = STUN only (kill switch) |
| `STUN_URLS` | `''` | backend | comma-separated `stun:` URLs |
| `TURN_TTL` | `900` | backend | credential TTL seconds (10–20 min range) |
| `TURN_MAX_MINTS_PER_ROLE` | `3` | backend | new TURN usernames per role over a share's life (§4.13); ≥ 1 |
| `TURN_MAX_BPS` | `3125000` | turn | coturn `max-bps` per session, **bytes/s** (3 125 000 B/s = 25 Mbit/s, decision 16 "25M") |
| `TURN_USER_QUOTA` | `12` | turn | coturn `user-quota` (allocations per username, decision 16) |
| `TURN_TOTAL_QUOTA` | `120` | turn | coturn `total-quota` (allocations in total, decision 16; prod template `800`, §4.13) |
| `TURN_PORT` | `3478` | turn (dev publish), `oss doctor` | |
| `ABUSE_CONTACT` | `''` | backend (→ `/api/config.abuseContact`, `null` when empty → not shown) | e-mail or URL |
| `GIT_SHA` | `dev` | backend (env), web + backend (build arg → image label `org.opencontainers.image.revision`) | shown in `/api/health`, `/api/config.build` |
| `PUBLIC_WS_ORIGIN` | `ws://localhost:8600` | web (nginx template) | explicit origin appended to CSP `connect-src`; prod `wss://share.example.com` |
| `SOURCE_REPOS` | unset → `https://github.com/LunabeeStudio/oneSafe-share,https://github.com/LunabeeStudio/oneSafe6_SDK_Android,https://github.com/LunabeeStudio/oneSafe6_iOS` | backend (→ `/api/config.sourceRepos`) | r3, U8: comma-separated `https://` URLs shown on the "Pourquoi c'est sûr" page; set but empty → `[]` (no link); ≤ 5 entries, each `^https://[A-Za-z0-9.-]+(/[A-Za-z0-9._~%/-]*)?$`, anything else → startup error (§18.9) |

Removed (*No gate*): `P2P_MODE`, `P2P_BETA_CODE`, `APP_ANDROID_MODE`, `APP_IOS_MODE`. A leftover value is not
validated and only logs `<NAME> is no longer read` at startup; compose and `oss` no longer pass or backfill them.

r4 additions (`AMENDMENT-native.md` §4.4, §10.3, §12):

| Variable | Default | Services | Meaning |
|---|---|---|---|
| `APP_ANDROID_MIN_CLIENT` / `APP_IOS_MIN_CLIENT` | `''` | backend (→ `minClient`) | builds below → 426 `upgrade_required` |
| `APP_ANDROID_SOFT_CLIENT` / `APP_IOS_SOFT_CLIENT` | `''` | backend (→ `softClient`) | advisory |
| `APPLINKS_IOS_APP_IDS` | `''` | backend | comma list `<TeamID>.<bundleId>` for `/.well-known/apple-app-site-association`; empty → 404 |
| `APPLINKS_IOS_APP_CLIP_IDS` | `''` | backend | comma list `<TeamID>.<bundleId>` of App Clips, the `appclips.apps` entry of the same file; empty → no entry |
| `APPLINKS_ANDROID` | `''` | backend | comma list `<package>=<SHA256 FP>[\|<FP>…]` for `/.well-known/assetlinks.json`; empty → 404 |
| `VERIFY_DOMAIN_ALIASES` | `''` | backend | extra verify domains accepted by the inbound during a cutover (advertised domain stays `VERIFY_DOMAIN`) |
| `PUBLIC_URL_ALIASES` | `''` | backend | extra exact origins accepted by the WebSocket Origin checks during a host move |
| `LEGACY_COOKIE_UNTIL` | `''` → `2026-11-15T00:00:00Z` | backend | ISO 8601 end of the legacy `osv_<nonce>` cookie read (amendment §11; deploy + 8 days); unparsable → startup error |

Error and server-text language (amendment §8.2): `Accept-Language` absent or empty → French; else the highest-`q`
range whose primary subtag is `fr` or `en`, the wildcard `*` counting as French (the default), `q=0` ranges never
chosen; no such range → English.

Dev `.env.example` values: `TURN_SECRET=` (generated by
`oss setup`/backfill), `TURN_URLS`/`STUN_URLS` filled by `oss setup` with the host's **LAN IPv4** (Firefox ignores
loopback ICE servers): `TURN_URLS=turn:<lan>:3478?transport=udp,turn:<lan>:3478?transport=tcp`,
`STUN_URLS=stun:<lan>:3478`. Prod `.env.prod` template:
`TURN_SECRET=$(openssl rand -hex 32)`, `TURN_URLS=turn:turn.example.com:3478?transport=udp,turn:turn.example.com:3478?transport=tcp`,
`STUN_URLS=stun:turn.example.com:3478`, `TURN_TOTAL_QUOTA=800`, `PUBLIC_WS_ORIGIN=wss://share.example.com`.

### 8.2 `config.ts` shape (backend-core)

```ts
config = {
  …existing (port, databaseUrl, publicUrl, verifyDomain, kek, mail, inbound, devDnsZone, devDkimKeyPath),
  verificationTtlMinutes: 20,          // r3 (U9): proof window, was 10
  verifiedSlackMinutes: 5,             // server mode: verified → claim within 5 min of the proof (§18.5)
  p2pSessionMinutes: 30,               // r3 (U10/U11): Direct verified session, and resumed attempts, until proof + 30 min
  verificationCookieSeconds: 3000,     // (verificationTtlMinutes + p2pSessionMinutes) × 60
  sourceRepos: string[],               // r3 (U8), SOURCE_REPOS
  maxPlaintextBytes: 25 * 1024 * 1024,
  maxCiphertextBytes: 25 * 1024 * 1024 + 64 * 1024,   // comment: v2 header 24 B + ≤ 401 tags (6416 B) + 4 KiB head fit the 64 KiB margin
  serverTtlHours: [1, 2, 4, 8, 12, 24], serverMaxTtlHours: 24,
  maxClaims: 3,
  serverAckWindowMinutes: 10,
  gitSha: string, abuseContact: string,
  p2p: { ttlHours: [1, 2, 8, 24], defaultTtlHours: 2, senderGraceMinutes, appSenderGraceMinutes,   // no mode / betaCode (*No gate*)
         maxRelayRooms, ipDenylist: net.BlockList, swSink: boolean },
  turn: { secret, urls: string[], stunUrls: string[], ttlSeconds, refreshMarginSeconds: 180,
          maxMintsPerRole /* TURN_MAX_MINTS_PER_ROLE, default 3 */ },
  // r4 (amendment native-4/-10/-12):
  apps: { android: { minClient, softClient }, ios: { minClient, softClient } },   // no mode (*No gate*)
  // p2p.appTtlHours: [1, 2, 8]
  appLinks: { iosAppIds: string[], android: { package: string, fingerprints: string[] }[] },
  verifyDomainAliases: string[], publicUrlAliases: string[],
}
// `maxReads` is removed.
```

### 8.3 No feature flag; kill switches

Direct mode and native app access are always on (*No gate*, 2026-10-14): there is no `off`/`internal`/`on` mode,
no beta code and no per-platform app flag. Every client (web, Android, iOS) can create Direct shares, verify, claim,
resume and open both WebSockets; `/api/config.p2p` is the constant `"on"` (deprecated) and `platforms` is gone. The web
page offers "Direct" for every file when the browser has WebRTC (decision 11: "Serveur" default ≤ 25 MiB, "Direct"
selectable; > 25 MiB → Direct locked). App compatibility stays: 400 `bad_app`, 426 `upgrade_required` below
`APP_*_MIN_CLIENT`, `APP_*_SOFT_CLIENT` advisory.

Operator kill switches: `P2P_IP_DENYLIST` (create, both WS upgrades, fallback PUT); `oss share-close <id>` (one
share); empty `TURN_URLS` (STUN only); taking the service down. Also `P2P_SW_SINK=off` (page unregisters `/dl/`
workers and uses picker/memory) and `sw.js` `KILL = true` (self-unregister, §9.5).

---

## 9. Web client

Plain ES modules, **relative imports only** (`./crypto.js`, `../crypto.js`), no bundler, no new dependency.
`crypto.js` and `p2p/osp.js` MUST not touch the DOM (importable by `node --test`). `p2p/sinks.js`,
`p2p/constants.js` and `p2p/api.js` MUST NOT touch `window`/`document`/`navigator` at module top level (`platform()`
and the probes are lazy), so `node --test` can import them. The engine runs on the main thread.

### 9.1 `web/public/crypto.js` exports (crypto stage)

```js
// encoding
export const randomBytes = (n) => Uint8Array
export function b64(bytes), unb64(str), b64url(bytes), unb64url(str), hex(bytes), unhex(str)
export async function sha256(bytes) → Uint8Array(32)
// constants
export const FORMAT_VERSION = 2, HEADER_BYTES = 24, RECORD_BYTES = 65472, TAG_BYTES = 16, RECORD_CT_BYTES = 65488
export const MODE_SERVER = 0, MODE_P2P = 1
export const MAX_PLAINTEXT_BYTES = 25 * 1024 * 1024
export const MAX_CONTAINER_HEAD_JSON = 4096
export class ShareFormatError extends Error { /** code ∈ §2.7 */ code }
// keys & sizes
export function newShareKeys() → { shareId: string /* b64url(16 random B) */, k1: Uint8Array, k2: Uint8Array }
export function normalizeRecipient(email) → string            // String(email).trim().toLowerCase(), no Unicode normalization (§2.3)
export function recordCount(payloadLength) → number           // max(1, ceil(L / R))
export function storedLength(payloadLength) → number          // 24 + L + 16·N
// container
export function packContainerHead(meta /* {type:'file',name,mime,size} | {type:'text',size} */) → Uint8Array  // u32 ‖ JSON
export function parseContainerHead(bytes /* starts at payload offset 0 */) → { meta, headLength /* 4 + h */ }
// streaming AEAD (run = one encoder/decoder)
export async function createEncoder({ k1, k2, shareId, recipient, mode, salt /* vectors/tests ONLY */ })
  → { header: Uint8Array(24), async seal(index, plaintext, final) → Uint8Array }
     // first seal: any index ≥ 0; then index must be previous + 1; nothing after final; length rules §2.4 (ShareFormatError 'state')
     // a `salt` that is present but not a Uint8Array of exactly 16 B → ShareFormatError('state'); absent → fresh CSPRNG salt
export async function createDecoder({ k1, k2, shareId, recipient, mode, header, startIndex = 0 })
  → { async open(index, ciphertext, final) → Uint8Array, finish() /* throws 'truncated' if no final */ }
// stored blobs (server mode and fallback, mode 0)
export async function encryptStored({ k1, k2, shareId, recipient }, source /* Blob */) → Promise<Blob>   // reads source.slice() per record
export async function decryptStored({ k1, k2, shareId, recipient }, bytes /* Uint8Array */) → Promise<Uint8Array>  // payload
export function validateStoredStructure(bytes) → void          // §2.6 checks, throws ShareFormatError
// confirm / ack
export function parseSdpFingerprint(sdp) → Uint8Array(32)       // §2.8 (every a=fingerprint line, sha-256 only, one value), throws ShareFormatError('fingerprint')
export async function confirmTranscriptHash(helloSenderFrame, helloRecipientFrame) → Uint8Array(32)   // §2.8, u32-length-framed
export function confirmInput({ role /* 'sender'|'recipient' = author of the CONFIRM */, fpSender, fpRecipient, transferId /* 32 hex */, version, transcriptHash }) → Uint8Array(127)
export async function confirmMac({ k1, k2, shareId, ...inputFields }) → Uint8Array(32)
export async function verifyConfirmMac({ k1, k2, shareId, mac, ...inputFields }) → boolean
export async function deriveAckToken(k1, k2, shareId) → Uint8Array(32)
export async function ackCommitment(k1, k2, shareId) → Uint8Array(32)      // sha256(ackToken)
```

v1 functions (`encryptShare`, `decryptShare`, `pack`, `packFile`, `packText`, `unpack`) are **removed**.
Only `web/test/**` may pass `salt` to `createEncoder`. CI guard (run from the repo root, MUST print nothing):
`grep -rnwE 'salt' web/public --include='*.js' | grep -v '^web/public/crypto.js:'` — so the whole word `salt` (code,
shorthand properties, comments) never appears in `web/public/**/*.js` outside `crypto.js`; engine/UI code and comments
say "run header" instead.

### 9.2 Engine module layout (`web/public/p2p/`, engine stage)

| File | Responsibility |
|---|---|
| `constants.js` | every constant of §3.4/§3.5/§4, `SIG_VERSION`, timeouts, and the test hook (§9.8) |
| `api.js` | `getConfig()`, `getMeta(id)`, `verificationStatus(nonce)`, `createP2PShare(meta)`, `claim(nonce)` (sends `X-Share-Client: 2`; returns `{mode, k2, recipient /* decodeURIComponent(X-Share-Recipient) */, blob?}`), `postAck(nonce, ackTokenB64url)` (sends `X-Share-Client: 2`), `closeShare(id, body)` (returns `{status, changed}`), `beaconClose(id, body)`, `putCiphertext(id, secret, blob)`; throws `EngineError` with the server `code`/`error`. The server-mode path in `receive.js` uses the same `claim()`/`postAck()` |
| `signal.js` | WS client (§9.3) |
| `osp.js` | frame codec + sender/recipient protocol state machines over a `Pipe` (no DOM) |
| `pipe-webrtc.js` | RTCPeerConnection/DataChannel adapter, fingerprints, ICE restart / rebuild, `getStats` path |
| `sinks.js` | sink selection and implementations, `sanitizeFileName`, platform detection |
| `attention.js` | wake lock, title/favicon, chime, notifications |
| `errors.js` | `EngineError` and the French `EngineError` messages of §9.10 (engine stage addition; no DOM) |
| `session.js` | `startSenderSession`, `startRecipientSession`, `recoverAfterReload` (UI entry points) |
| `../sw.js` | the `/dl/` service worker (classic script, no imports), at `web/public/sw.js` so it may take scope `/dl/` |

`osp.js` exports (engine-internal, used by engine tests): `FRAME` (type map), `encodeFrame(type, flags, body)`,
`decodeFrame(bytes)`, `runSender(opts)`, `runRecipient(opts)`, plus `FLAG_FINAL`, `encodeData(index, ct, final)`,
`encodeAck(next, limit)` and `OspError` (engine stage additions).

`pipe-webrtc.js` exports `createPeer({role, gen, iceServers, signal, on})` (one PeerConnection generation: `start()`,
`restartIce()`, `handleOffer/handleAnswer(sdp)`, `addCandidate(b)`, `setIceServers()`, `close()`, `pipe`, `path`,
`iceFailed`), `pipeFromChannel(dc, {role, maxFrame, getBinding})` (the Pipe over any RTCDataChannel-shaped object,
used by the engine tests with an in-memory channel) and `pathOf(stats)`. `api.js` also exports
`createServerShare(meta, blob)` (server-mode create, for `create.js`).

### 9.3 `signal.js`

```js
export function connectSignal({ path /* '/api/shares/<id>/signal' | '/api/verifications/<nonce>/signal' */,
                               hello /* {secret} | {} */, build,
                               probe /* async () => null | {code, reason}: §4.8 REST probe, called after every 3
                                        consecutive attempts that never opened; non-null ends the connection */,
                               deadline /* recipient, unclaimed: Date after which reconnecting stops (§4.8) */,
                               onMessage /* (t, b) => void */, onState /* ('connecting'|'open'|'reconnecting'|'closed', {code, reason}) => void */,
                               retryCode /* optional (code, reason) => boolean: extra final codes retried at the 15 s cap (sender: 4426) */ })
  → { send(t, b) → boolean, close(), setDeadline(date|null), readonly state, readonly ready }
```

`send()` only sends once `welcome` arrived on the current socket (returns false otherwise, or when the envelope would
exceed 7000 B); `onState('open')` fires on `welcome`; `close()` ends the connection without a state callback; a
synthetic final `{code: 4408, reason: 'deadline'}` is reported when the deadline stops the reconnects. (Engine stage.)

URL = `(location.protocol === 'https:' ? 'wss:' : 'ws:') + '//' + location.host + path`. Implements §4.2 envelope,
first-frame hello, `seq`, reconnect policy and REST probe §4.8, and drops non-increasing server `seq`. The session
supplies `probe` (built on `api.js`) and maps its result to states per §4.8.

### 9.4 Sinks (`sinks.js`)

```js
export const MEMORY_CAP_DESKTOP = 1024 ** 3, MEMORY_CAP_MOBILE = 256 * 1024 ** 2
export function platform(env = globalThis) → { mobile, android, appleWebKit, inAppBrowser }
export function clientClass(env = globalThis) → '<chromium|firefox|webkit|other>/<desktop|mobile>'   // §11.1 telemetry class
export function chooseSink({ size, swEnabled /* /api/config.swSink */ }, env = globalThis) → { kind: 'picker'|'sw'|'memory', maxBytes, ok: boolean }   // feature detection only
export async function probeSink({ size, swEnabled }) → { kind, maxBytes, ok }   // chooseSink + live SW check (below); what the UI uses
export function openSink(kind, { name, size }) → Promise<Sink>   // 'picker': showSaveFilePicker is the FIRST statement (no await before)
export function openContentSink(maxBytes) → Sink   // r5: text / item; kind 'memory', write beyond maxBytes → EngineError('size_mismatch'), close() → { content: Uint8Array }
export function sanitizeFileName(name) → string
/** Sink = { kind, write(u8) → Promise<void>, close() → Promise<{ url?: string }>, abort(reason) → Promise<{ leftEmptyFile?: boolean }> } */
```

`probeSink` runs during the **pre-proof** capability check (§9.9): for an `sw` candidate it registers `/sw.js`
(scope `/dl/`), waits for `registration.active` and does one `ping`/`pong` round trip through
`registration.active.postMessage` (≤ 3 s total). Any failure (registration refused — e.g. Firefox private browsing,
blocked site data —, `killed`, no `pong`) → `memory` with its cap, and `ok` is recomputed. So a recipient never spends
a proof and a claim on a sink that cannot work.

Selection (first match):

1. `picker` — `'showSaveFilePicker' in window` and not `android` and not `appleWebKit` (desktop Chromium; Brave without the
   flag falls through).
2. `sw` — `swEnabled` and `'serviceWorker' in navigator` and `isSecureContext` and not `appleWebKit` (1a: no Safari/iOS)
   and not `inAppBrowser` (Firefox desktop/Android, Android Chrome, Brave).
3. `memory` — cap `MEMORY_CAP_MOBILE` if `mobile` else `MEMORY_CAP_DESKTOP`.

`ok = size ≤ maxBytes` (`maxBytes = Infinity` for picker/sw). Detection: `mobile = navigator.userAgentData?.mobile ??
/Android|iPhone|iPad|iPod|Mobile/i.test(UA)`, plus iPadOS (`/Macintosh/` and `maxTouchPoints > 1`);
`appleWebKit = navigator.vendor === 'Apple Computer, Inc.'` (Safari and every iOS browser); `android = /Android/i`;
`inAppBrowser = appleWebKit && mobile && !/Safari\//.test(UA)` or `/FBAN|FBAV|Instagram|Line\/|GSA\//.test(UA)` or
`/; wv\)/.test(UA)` (Android WebView: usually no download handling).

Picker: `showSaveFilePicker({ suggestedName })` → `createWritable()`; `abort()` = `writable.abort()` then
`handle.remove?.()` (returns `leftEmptyFile: !handle.remove`). `AbortError` from the picker → reject
`EngineError{code:'picker_cancelled', fatal:false}`. UI warns that choosing an existing file overwrites it immediately.

Memory: parts array; `close()` → `URL.createObjectURL(new Blob(parts, { type: 'application/octet-stream' }))`, then
the sink immediately triggers the download programmatically (a hidden `<a download="<sanitized name>">` click) so the
only copy does not depend on a later click; the UI also shows the `p2p-download` link, keeps the `beforeunload` guard
until that link (or the automatic download) has fired at least once, and revokes the URL 60 s after the last click.

Content sink (r5, `text`/`item` in Direct): opened by the engine itself (no click), parts in memory, capped at the
declared size (≤ 26 214 400 for text, ≤ 1 048 576 for an item, §3.6); `close()` returns the bytes, which the page
renders as in server mode (`#secret` + copy, or `item.js`). No Blob URL, no download, nothing on disk.

`sanitizeFileName`: NFC; remove U+0000–U+001F, U+007F–U+009F, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069;
replace `/ \ : * ? " < > |` with `_`; trim spaces and dots; ≤ 200 chars (keep the extension); empty → `fichier`.

### 9.5 Service worker sink (`web/public/sw.js` + `sinks.js`)

- Register: `navigator.serviceWorker.register('/sw.js', { scope: '/dl/' })`; wait until `registration.active`.
  Before each download the page calls `await registration.update()` (`sw.js` is served with `expires -1`), so a
  `KILL`/`SW_VERSION` change reaches clients (`register()` with an unchanged URL never re-fetches the script). `sw.js`
  never calls `skipWaiting()`: a new version activates once in-flight downloads are over.
  If `/api/config.swSink === false`, unregister any registration whose scope ends with `/dl/` and use memory.
- `sw.js` constants: `SW_VERSION = 1`, `KILL = false`. With `KILL = true` the worker unregisters itself on
  `activate` and answers every `register` with `{type:'killed'}` (page falls back to memory).
- Transport: `register` and `ping` are sent with `registration.active.postMessage(…)` — an `ExtendableMessageEvent`,
  the only kind of message that extends the worker's lifetime (Firefox kills a worker ~30 s after its last functional
  event, and neither `MessagePort` messages nor a pending `respondWith` stream count). Data and acks travel over the
  `MessageChannel` whose `port2` is transferred with `register`.

| Direction | Channel | Message | Meaning |
|---|---|---|---|
| page → sw | `postMessage` | `{type:'register', id /* 32 hex random */, name /* sanitized */, size, version: 1}` + port | announce a download |
| sw → page | port | `{type:'registered', id}` / `{type:'killed'}` | handshake ack (page MUST wait for it) |
| page | — | navigate a hidden `<a href="/dl/<id>">` click (no `download` attribute) | starts the download through the worker |
| sw → page | port | `{type:'started'}` | fetch event received; page may now send chunks |
| page → sw | port | `{type:'chunk', data: ArrayBuffer}` (transferred, ≥ 1 MiB batches) | enqueue |
| sw → page | port | `{type:'ack'}` | that chunk was **consumed** by the download (see backpressure); page keeps ≤ 8 chunks unacked |
| page → sw | `postMessage` | `{type:'ping', id}` every 10 s from `register` until end/abort | keep-alive; answered `{type:'pong'}` on the download's port. `probeSink` sends `{type:'ping', id:'probe'}` with its own transferred port and gets the `pong` there |
| page → sw | port | `{type:'end'}` | `controller.close()` |
| page → sw | port | `{type:'abort'}` | `controller.error(new Error('incomplete'))` (download marked failed) |
| sw → page | port | `{type:'cancelled'}` | user cancelled the download → engine `ABORT{sink_error}` |

- Backpressure: the worker builds `new ReadableStream({start, pull, cancel}, new CountQueuingStrategy({highWaterMark:
  4}))` and sends `{type:'ack'}` for a chunk only once `pull()` is called (i.e. `desiredSize > 0`) after that chunk was
  enqueued, so an ack means the download consumer took it; the queue inside the worker stays bounded.
- Start timeout: after the anchor click the page waits ≤ 10 s (`SW_STARTED_TIMEOUT_MS`) for `{type:'started'}`;
  otherwise it switches to the memory sink when `size ≤` its cap (no byte has been written yet), else aborts with
  `sink_error`.
- Fetch handler: only for `/dl/<registered id>`; any other `/dl/` URL (unknown id after a worker restart, expired
  registration) → `new Response(null, {status: 204})` — **never** `fetch(event.request)`: a 204 aborts the navigation
  and keeps the recipient page (and its DataChannel) alive. nginx answers `/dl/` with 204 too (§10.1) for the case
  where no worker is active at all.
  Response headers: `Content-Type: application/octet-stream`;
  `Content-Disposition: attachment; filename="<ASCII fallback, non-ASCII → _>"; filename*=UTF-8''<encodeURIComponent(name)>`;
  `Content-Length: <size>`; `X-Content-Type-Options: nosniff`; `Content-Security-Policy: sandbox`;
  `Cache-Control: no-store`. Never the sender-declared mime. Truncation/failure is signalled only by `controller.error()`.
- No caching, no other fetch interception, no `clients.claim()` outside `/dl/`.

### 9.6 Session API (`session.js`) — what the UI calls

```js
export async function startSenderSession({
  file /* File */, text /* r5: string instead of file → a `text` container */, recipient /* raw input */, senderName, senderEmail, ttlHours /* 1|2|8|24 */,
  config /* GET /api/config */,   // no betaCode (*No gate*)
  on: { state(state, detail), progress(p), verification(v), error(e) },
}) → SenderSession
// SenderSession = { shareId, link, expiresAt, recipient /* masked */, warning, policy, readonly state,
//                   canFallback() → boolean, fallbackToServer() → Promise<void>, stop() → Promise<void>,
//                   suppressUnloadGuard(ms = 2000) → void /* call right before following the mailto: link (Firefox fires beforeunload on it) */ }
// Rejects with EngineError if creation fails (server `error` text as message).

export async function startRecipientSession({
  shareId, k1 /* b64url string from the fragment */, nonce, declaredSize /* /meta.size */, config,
  sink /* optional: the probeSink() result of the pre-proof check; probed again when absent */,
  on: { state(state, detail), progress(p), offer(meta), error(e), done(result) },
}) → RecipientSession
// RecipientSession = { readonly state, accept() → Promise<void> /* MUST be called synchronously from the click handler */, cancel() → Promise<void> }

export async function recoverAfterReload() → null | { shareId, recipient, cancelled: boolean }
```

- `link = location.origin + '/s/' + shareId + '#' + b64url(k1)`.
- Sender session owns: keys, `ackCommit`, the create call (`declaredSize = file.size`, `client` = §11.1 class), the
  reload marker `sessionStorage['oss.p2p.sender'] = JSON {shareId, cancelToken, recipient}`, the `beforeunload`
  guard, `pagehide` → WS `bye{pagehide}` + `navigator.sendBeacon('/api/shares/<id>/close', JSON {senderSecret,
  reason:'pagehide'})`, and `pageshow` with `persisted` → state `closed {reason:'sender_bye'}`.
- **Exit machinery is armed only while the P2P share is live**: from `creating` through `failed` and `uploading`.
  Terminal sender states are `done`, `fallback-done` and `closed`; on entering any of them the session removes the
  `pagehide`/`bye`/beacon handler, the `beforeunload` guard and the reload marker. The marker is removed as soon as the
  fallback PUT returns 200, **before** the state change. (The server enforces the same rule: §5.9 NULLs the sender
  credentials, §5.10 row 2b, §4.3 `bye` — closing the tab after a fallback never destroys the server copy.)
- Every `sessionStorage`/`localStorage` access is wrapped in try/catch (storage may be unavailable); without
  storage the reload marker is simply skipped.
- `recoverAfterReload()`: if the marker exists → `GET /meta`; it cancels **only** when `meta.mode === 'p2p' &&
  meta.status === 'active' && meta.presence !== 'online'` → `POST close {cancelToken, reason:'reload'}` → return
  `{…, cancelled: true}`. A P2P share already `closed` also returns `{…, cancelled: true}`: the marker only survives a
  page that died while the share was live, so that closure is this page's own `pagehide` beacon/`bye` (the normal
  reload case) or the offline grace. Otherwise (duplicated tab still online, share switched to server mode, delivered,
  expired) → return `null`. The marker is always removed. (Engine stage refinement: without it a plain reload, whose
  beacon closes the share first, would never show the cancellation warning.)
- Sender reads `file.slice(…)` per record; checks `file.size`/`lastModified` unchanged → else `file_unreadable`.
- `canFallback()` = `declaredSize ≤ 26 214 400 && no auth_failed occurred in this session && state ∈ {failed}`
  (§3.5); `fallbackToServer()` is refused otherwise.
- Recipient session keeps `sessionStorage['k1:<shareId>']` until `done` (receive.js removes it then). It installs
  `beforeunload` only **once the sink is open** (picker resolved / SW `started` received / memory sink chosen) and
  keeps it through `transferring`/`finalizing`; with the memory sink it stays until the download has fired at least
  once (§9.4). (Installing it earlier would make the SW download's anchor navigation show "Quitter le site ?".)
- A claim answered in server mode during `claiming` → `switched` (§3.3 step 2); `failed{awaitingFallback:true}` keeps
  signaling open (§3.5); a recipient in `finalizing` ignores `closed` (§4.12).

Sender states (exact strings):

| State | Detail | Meaning |
|---|---|---|
| `creating` | — | POST in flight |
| `waiting` | — | share live, sender online, no recipient yet |
| `offline` | — | signaling lost, reconnecting (grace running) |
| `connecting` | `{attempt}` | `peer-ready` received; ICE/DTLS/HELLO/CONFIRM |
| `awaiting-accept` | — | MANIFEST + record 0 sent; recipient choosing where to save |
| `transferring` | — | bulk DATA |
| `reconnecting` | `{tier}` | tier 1/2 resume |
| `finalizing` | `{complete: bool}` | every record acknowledged (`ACK{nextNeeded:N}`); waiting for COMPLETE and a valid `done` (§3.3 step 8) |
| `done` | `{acked: bool}` | `acked:true` after a `done` with a valid ackToken (or 4410 `exhausted`); `acked:false` after the `delivered` close or an expired share (§3.3 step 8) |
| `failed` | `{code, canFallback, final?}` | gave up (fallback offered if `canFallback`); **not terminal**: signaling stays open, a new recipient session restarts (§3.5). `final: true` → signaling itself ended for good (a final close code other than 1000/4409/4410, e.g. 4403 `forbidden`, 4400 `rate_limited`) while no transfer was running: no recipient can pair with this page any more, only the fallback or "Arrêter" remain. Without a fallback the session also drops the `beforeunload` guard (`pagehide` still closes the share) and the UI releases its wake lock |
| `uploading` | — | fallback upload in progress |
| `fallback-done` | — | share switched to server mode (terminal) |
| `closed` | `{reason}` | stopped / closed / expired / replaced (`reason` from §6.1 or `replaced`) (terminal) |

Recipient states (exact strings):

| State | Detail | Meaning |
|---|---|---|
| `joining` | — | WS connecting + hello |
| `waiting-sender` | `{deadline}` | joined, sender absent/offline |
| `connecting` | — | `peer-ready`, ICE/DTLS |
| `claiming` | — | DataChannel open, claim in flight |
| `confirming` | — | CONFIRM exchange |
| `ready` | `{name, size, mime, sink}` | record 0 decoded; `on.offer(meta)` emitted; UI shows "Enregistrer" (`file` containers only; r5: `text`/`item` go from `confirming` to `transferring` or `finalizing`) |
| `transferring` | — | |
| `reconnecting` | `{tier}` | |
| `finalizing` | — | final record written; sink closing; ack POST |
| `done` | — | `on.done({type, name, size, sink, acked, url?, content?})` (`url` for the memory sink; r5: `content` (Uint8Array) for a `text`/`item` container, shown by the page) |
| `failed` | `{code, awaitingFallback}` | aborted; file incomplete. `awaitingFallback:true` → signaling kept open, waiting for the sender's fallback (§3.5) |
| `switched` | — | share switched to server mode → UI runs the server claim with the same verified session (idempotent, §5.7 rows 2/2a) |
| `closed` | `{reason}` | sender closed / share expired / claims exhausted |
| `expired` | — | verified window elapsed before the transfer started (new proof needed) |

Events: `progress = { bytes, total, rate /* B/s, EWMA α = 0.2 over 1 s samples */, eta /* s | null */,
path /* 'direct'|'relay'|'unknown' */ }` (sender bytes = delivered per ACK, recipient bytes = written);
`EngineError = { code, message /* French */, fatal: boolean, canFallback?: boolean }`;
sender `verification = { status, reason? }`.

### 9.7 `attention.js`

```js
export function keepAwake(on) → Promise<boolean>          // Screen Wake Lock, re-acquired on visibilitychange while on
export function setAttention({ title, badge /* 'none'|'action'|'done'|'error' */ })   // title + data: SVG favicon while document.hidden
export function primeSound()                               // call synchronously inside a user gesture (submit/click)
export function setSoundEnabled(on), soundEnabled() → boolean
export function chime(kind /* 'ready'|'done'|'error' */)
export async function requestNotifications() → boolean     // from a click; false when unsupported (iOS tabs)
export function notify(text)                               // only if document.hidden and granted; never a file name or full e-mail
```

`primeSound`/`chime` use the **Web Audio API only**: the `AudioContext` is created/resumed in `primeSound()` inside the
gesture and tones are `OscillatorNode`s. No `<audio>`/`Audio` element and no `data:`/`blob:` audio source (the CSP has
no `media-src`, so they would raise `securitypolicyviolation`).

### 9.8 Test hook

The only hook in shipped code, read once in `p2p/constants.js`:

```js
const hook = globalThis.__ONESAFE_TEST__;
const T = hook && typeof hook === 'object' && Object.getPrototypeOf(hook) === Object.prototype ? hook : {};
export const CONNECT_TIMEOUT_MS  = Number.isFinite(T.connectTimeoutMs)  ? T.connectTimeoutMs  : 30_000;
export const PROGRESS_TIMEOUT_MS = Number.isFinite(T.progressTimeoutMs) ? T.progressTimeoutMs : 120_000;
```

Never read from URL, storage or postMessage (CI grep guard: `__ONESAFE_TEST__` only in `web/public/p2p/constants.js`).
Everything else (forced relay, tamper, teardown, picker stub) is done by wrapping platform APIs from Playwright
`addInitScript`.

### 9.9 UI requirements (ui stage)

`index.html` / `create.js`:

- Load `/api/config` at start (keep `build`). `create.js` imports `./crypto.js`, `./p2p/session.js`,
  `./p2p/attention.js`.
- Remove "Lectures autorisées". Server mode: `newShareKeys` → container (text or file) → `encryptStored` →
  `ackCommitment` → POST (`ackCommit`, `declaredSize`, no `iv`/`maxReads`).
- "Mode d'envoi" radiogroup shown for files **and text** (r5; was files only) when `typeof RTCPeerConnection === 'function'` (Direct is always
  offered by the service, *No gate*; Tor Browser, `media.peerconnection.enabled=false` and some webviews have no WebRTC: a Direct share
  created there could never connect and would burn the recipient's proof): "Serveur" (default ≤ 25 MiB) /
  "Direct". File > 25 MiB → Direct selected and locked with a `role=status` explanation (replaces today's error).
  Text: "Serveur" by default, "Direct" selectable (same TTL choices as a file); a text over 25 MiB is refused in both
  modes (`tx.textTooLong`). Without WebRTC files > 25 MiB stay refused, with the `unsupported` text (§9.10).
- Direct: TTL select 1 h / 2 h (default) / 8 h / 24 h with the hint "(et tant que cette page reste ouverte)". The
  "Code d'accès bêta" field of 1a is removed (*No gate*); a stale `localStorage['oss.betaCode']` is no longer read.
- `primeSound()` synchronously at the top of the submit handler (before any await). Keep the `File` reference before
  `form.reset()`. Mobile sender with a file > 1 GiB: confirmation showing the estimated duration first.
- P2P status card: state text, `<progress>` + text line (bytes, rate, ETA, path "Connexion directe" / "Via le relais
  oneSafe (toujours chiffré de bout en bout)"), live verification attempts, "Arrêter le partage" (confirm), fallback
  button only when `failed` and `canFallback()` (never after `auth_failed`, which shows its own message and no
  button), the `failed` note about the recipient's time limit, wake-lock note, sound toggle, opt-in notification
  button, privacy notice (`#p2p-privacy`, §9.10 `privacy (sender)`: the IP notice lives here, not in the create
  form's Direct hint), abuse contact (`config.abuseContact` when non-null). One active P2P share per tab: "Nouveau
  partage" becomes a `target=_blank` link to `/` while a share is active. Web Share (`navigator.share`) offered before
  mailto on mobile; on mobile, after Web Share/mailto, a `role=status` step "revenez sur cette page" (§9.10
  `come back`) is shown.
- On load: `recoverAfterReload()` → if `cancelled`, show the cancellation warning with "Recréer un partage pour {email}".

`s.html` / `receive.js`:

- Imports `./crypto.js`, `./p2p/session.js`, `./p2p/sinks.js`, `./p2p/api.js`.
- Status mapping: `exhausted` → "Ce partage a déjà été ouvert et a été supprimé." · `expired` → "Ce partage a expiré."
  · `closed` → "L'expéditeur a fermé sa page : ce partage n'est plus disponible. Demandez-lui de vous renvoyer le fichier."
- Meta rows: "Mode" (Direct / Serveur), presence for P2P (poll `/meta` every 10 s on the intro), size, claims left.
- When `/meta.mode === 'p2p'`, the privacy notice (§9.10 `privacy`) and the abuse contact are shown on the intro next
  to the proof button, **before** any proof is requested (the recipient's IP reaches the sender right after
  `verified`).
- P2P pre-proof capability check: `await probeSink({size, swEnabled})` (§9.4) before the proof button is enabled;
  `!ok` → blocking warning, proof button disabled. iOS hint for downloads. In-app browser: the fragment already left
  the address bar (K1 only survives in this tab's sessionStorage), so the app's "open in browser" menu would carry an
  incomplete link: the hint asks to copy the **full link** (shown read-only, rebuilt as `origin + pathname + '#' + K1`,
  with a "Copier le lien complet" button; async clipboard, else the text is selected) into Safari, Chrome or Firefox.
  Copy that may follow a Web Share says "le lien reçu", never "reçu par e-mail".
- After `verified`: server mode → claim (`api.js`), `decryptStored`, `parseContainerHead`, show text or file (Blob type
  `application/octet-stream`, name sanitized), then `postAck`; P2P → `startRecipientSession`, render states, the
  "Enregistrer {nom} ({taille})" button calls `session.accept()` synchronously (files; r5: a `done` carrying `content`,
  i.e. a `text`/`item`, is shown exactly as in server mode — `#secret` + copy, or the item view — with no download
  and no second ack, the engine posted it); `switched` → run the server-mode claim
  with the same nonce; `failed{awaitingFallback:true}` → the "awaiting fallback" copy, page kept open.
- OSP/signaling ABORT `msg` is **never** rendered; every UI text comes from the `code` tables of §9.10.
- K1 stays in `sessionStorage` until done.
- Accessibility: one `role=status` region per page (and `role=status` on `#created-warning`), `role=alert` for errors,
  focus moved to the section heading (`tabindex=-1`) on each section change, `<progress>` with text announced at
  25/50/75/100 %, `prefers-reduced-motion` for `.spinner`, presence never shown by colour alone, "Recommencer la
  vérification" offered ≥ 20 s before the window ends.
- No `dl.html` page: `/dl/*` without a worker answers 204 (§9.5, §10.1) so the recipient page never navigates away.
- r3 additions on both pages (webmail links, proof progress, stepper, transfer animation, "Pourquoi c'est sûr" link,
  remember-me, session resume): §18.2–§18.10; DOM ids §18.11.
- r4 additions (amendment native-3/-7/-8; checklist `AMENDMENT-native.md` §17.2), recipient page only — the web
  sender never creates items:
  - server-mode `item` container: item name, optional icon (PNG/JPEG magic only, `Blob` URL, never HTML/SVG), one row
    per field (label, value masked when `secret` or a masked kind, reveal + copy; `note` keeps line breaks), then
    the ack as for text; no field value in the URL, the title, logs or telemetry (`AMENDMENT-item.md` §1.4);
  - `itemBundle: true` (server or Direct): the download plus "Ce fichier contient un fichier texte avec les valeurs en
    clair (mots de passe compris). Supprimez-le après usage." (the engine forwards `itemBundle` in its `offer`);
  - `unsupported_type`: "Ce contenu nécessite une version plus récente : mettez à jour oneSafe ou ouvrez le lien dans
    un navigateur." (session kept, no ack);
  - offline Direct sender with `/meta.senderKind === 'app'`: "L'expéditeur doit rouvrir oneSafe pour que le
    transfert démarre.";
  - English locale on every page (`index.html`, `s.html`, `securite.html`, `fonctionnement.html`): language from `navigator.languages`
    (first `fr`/`en`, else English), never from the URL; `<html lang>` set accordingly; server texts follow through
    `Accept-Language`.

### 9.10 Recommended French copy (UI may refine wording, not meaning)

| Key | Text |
|---|---|
| mode help | Serveur : le contenu chiffré est déposé sur notre serveur (25 Mo max). Direct : il passe directement de votre navigateur à celui du destinataire, sans limite de taille pour un fichier ; gardez cette page ouverte jusqu'à la fin. |
| locked | Fichier de plus de 25 Mo : envoi en direct uniquement. |
| sender `waiting` | En attente du destinataire. Gardez cette page ouverte : le contenu part directement de votre navigateur. |
| sender `offline` | Connexion perdue, reconnexion… |
| verification pending / verified / rejected | Le destinataire confirme sa boîte e-mail… / Le destinataire a confirmé sa boîte e-mail. / Une tentative d'ouverture a échoué : {motif} |
| sender `connecting` | Connexion directe en cours… |
| sender `awaiting-accept` | Connecté. Le destinataire choisit où enregistrer le fichier… |
| `transferring` | Envoi en cours… / Réception en cours… — {x} sur {y} · {débit}/s · encore {durée} |
| `reconnecting` | Connexion interrompue, reprise en cours… |
| sender `finalizing` | Fichier transmis, en attente de la confirmation du destinataire… |
| sender `done` (`acked:true`) | Fichier remis. Le partage est terminé, vous pouvez fermer cette page. |
| sender `done` (`acked:false`) | Fichier transmis ; le destinataire n'a pas confirmé la réception. Le partage est terminé, vous pouvez fermer cette page. |
| sender `failed` | La connexion directe a échoué. · button: Déposer sur le serveur à la place · Le même lien continuera de fonctionner. · note (r3): Déposez-le rapidement : si le destinataire n'avait pas encore commencé la réception, il n'aura pas à renvoyer d'e-mail de confirmation pendant les 30 minutes qui suivent sa preuve d'identité. |
| sender `failed` (`auth_failed`) | La connexion n'a pas pu être authentifiée : le transfert a été bloqué par sécurité. Vérifiez que le destinataire a ouvert le lien complet, sans modification. (no fallback button) |
| sender `fallback-done` | Fichier déposé sur le serveur. Le destinataire peut l'ouvrir avec le même lien ; vous pouvez fermer cette page. |
| come back (mobile) | Revenez sur cette page après avoir envoyé le lien : le fichier part d'ici. |
| sender 4426 | Rechargez la page après le transfert. |
| Arrêter | Arrêter le partage · confirm: Arrêter le partage ? Le lien ne fonctionnera plus. |
| closed reasons | sender_stop: Partage arrêté. · expired: Le partage a expiré. · sender_offline: Partage fermé : cette page est restée déconnectée trop longtemps. · operator: Ce partage a été fermé par oneSafe. · claims_exhausted: Ce partage a atteint le nombre maximal d'ouvertures. |
| reload cancelled | Votre partage pour {email} a été annulé car la page a été fermée ou rechargée. Le lien envoyé ne fonctionne plus. |
| privacy (sender) | Le destinataire pourra voir votre adresse IP. (Direct status card, `#p2p-privacy`, shown until the share ends. The create form's Direct hint does not carry it: « Pas de limite de taille. Pair à pair, jamais stocké. La page doit rester ouverte. ») |
| privacy (recipient) | {Expéditeur} peut voir votre adresse IP, comme n'importe quel site que vous visitez : en direct, votre appareil se connecte au sien. (intro, before the proof) |
| keep awake | Ne mettez pas votre ordinateur en veille pendant le partage. |
| recipient `waiting-sender` | Identité confirmée. En attente de l'expéditeur… ({m:ss}) |
| recipient `ready` | Enregistrer {nom} ({taille}) · picker note: Si vous choisissez un fichier existant, il sera remplacé immédiatement. |
| recipient `done` | Fichier reçu et vérifié. |
| recipient `failed` | Le transfert a échoué : {message}. Le fichier enregistré est incomplet : ne l'utilisez pas. |
| recipient `failed` (`awaitingFallback`) | Le transfert direct a échoué. L'expéditeur peut déposer le fichier sur le serveur : gardez cette page ouverte. |
| recipient `expired` | L'expéditeur ne s'est pas reconnecté à temps. Réessayez plus tard : il faudra renvoyer un e-mail de confirmation. |
| recipient `switched` | L'expéditeur a déposé le fichier sur le serveur. Ouverture… |
| busy (4409) | Un autre appareil est déjà en train de recevoir ce partage. |
| capability | Ce fichier ({taille}) est trop volumineux pour ce navigateur. Ouvrez le lien reçu sur un ordinateur. |
| in-app browser | Vous êtes dans le navigateur intégré d'une application, qui risque de ne pas enregistrer le fichier. Copiez le lien complet ci-dessous et collez-le dans Safari, Chrome ou Firefox : le bouton « Ouvrir dans le navigateur » de l'application en perd une partie. |
| iOS | Sur iPhone, Safari enregistre les téléchargements dans iCloud Drive par défaut. |
| abuse | Signaler un abus : {contact} |

Engine error messages (`EngineError.message`):

| code | message |
|---|---|
| `sender_offline` | L'expéditeur n'est plus connecté. |
| `claim_failed` | Impossible d'obtenir la clé de déchiffrement. |
| `auth_failed` | La connexion n'a pas pu être authentifiée (lien altéré ?). |
| `integrity` | Données altérées pendant le transfert : transfert interrompu. |
| `size_mismatch` | La taille du fichier ne correspond pas à celle annoncée. |
| `disk_full` | Espace disque insuffisant. |
| `sink_error` | Impossible d'écrire le fichier. |
| `file_unreadable` | Le fichier n'est plus lisible (modifié ou déplacé ?). |
| `timeout` | La connexion est trop instable : transfert abandonné. |
| `version` | Versions incompatibles : rechargez la page. |
| `unsupported` | Ce navigateur ne permet pas le transfert direct. |
| `relay_unavailable` | Le relais est saturé et la connexion directe a échoué. |
| `user_cancelled` | Transfert annulé. |
| `picker_cancelled` | (non fatal: show the button again) — `message` = Enregistrement annulé. |
| `network` | Connexion au serveur impossible : vérifiez votre réseau. (REST call failed before any answer; `status` 0; never sent in a `report`) |
| `state` | Action impossible dans l’état actuel du partage. (API misuse, e.g. `fallbackToServer()` when `canFallback()` is false; never sent in a `report`) |
| `closed` | Le partage a été fermé. |
| `protocol` | Erreur de protocole : transfert interrompu. |
| `busy` | Un autre appareil est déjà en train de recevoir ce partage. |

`p2p_disabled` was removed with the Direct gate (*No gate*): a 4403 other than `not_verified` is now `protocol`.

---

## 10. Infrastructure contract (infra stage)

### 10.1 App nginx (`web/default.conf.template`, nginx 1.27 — keep)

- CSP: `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self' ${PUBLIC_WS_ORIGIN};
  img-src 'self' data:; worker-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`.
- `Permissions-Policy: camera=(), microphone=(), geolocation=(), display-capture=()` (camera/mic stay denied: keeps
  mDNS host obfuscation on).
- WS location (the only place that forwards Upgrade; `/api/` MUST NOT):

```nginx
location ~ "^/api/(shares/[A-Za-z0-9_-]{22}|verifications/[0-9a-f]{32})/signal$" {
  proxy_pass http://backend:3000;
  proxy_http_version 1.1;
  proxy_set_header Upgrade $http_upgrade;
  proxy_set_header Connection "upgrade";
  proxy_set_header Host $host;                         # re-declared: any proxy_set_header drops inherited ones
  proxy_set_header X-Forwarded-For $remote_addr;
  proxy_set_header X-Forwarded-Proto $scheme;
  proxy_read_timeout 300s;
  proxy_send_timeout 300s;
  proxy_buffering off;
}
```

- No `add_header` inside locations (nginx 1.27 has no `add_header_inherit`); use `expires -1` (`Cache-Control:
  no-cache`, a cheap 304 through the ETag) for **every** static file: `location = /sw.js { expires -1; try_files
  /sw.js =404; }`, `location = /`, the `/s/` location and `location / { gzip on; gzip_types …; expires -1; try_files
  $uri =404; }` (stylesheets and SVGs included: a deploy never mixes new HTML/JS with a stale stylesheet; `expires` is
  not `add_header`, so the server-level headers are still inherited).
- `location /dl/ { return 204; }` — a navigation that no service worker answers gets 204, which per the HTML spec
  aborts the navigation and keeps the recipient page (and its transfer) alive. No `dl.html`.
- r3: `location = /securite { gzip on; expires -1; try_files /securite.html =404; }` (U7, §18.8) and the build-time
  `/hashes.json` manifest generated by `web/Dockerfile` (U8, §18.9). CSP unchanged. Same shape for
  `location = /fonctionnement` (the sending modes page, §18.9).
- `web/Dockerfile`: `ENV PUBLIC_WS_ORIGIN=ws://localhost:8600`, `ARG GIT_SHA=dev`, `LABEL org.opencontainers.image.revision=$GIT_SHA`.
- r4 (amendment native-10): two exact locations, before `location /`, proxying to the backend with `Host`,
  `X-Forwarded-For`, `X-Forwarded-Proto` re-declared, no `add_header`, no `expires`, no redirect:
  `location = /.well-known/apple-app-site-association { proxy_pass http://backend:3000; … }` and
  `location = /.well-known/assetlinks.json { proxy_pass http://backend:3000; … }` (§10.8).

### 10.2 Host nginx (`deploy/nginx-demo.conf`)

Add the same WS location (`proxy_pass http://127.0.0.1:8640;`, all headers re-declared, `proxy_read_timeout 300s`).
No change to 443 listeners (TURN/TLS is out of scope).
r4: the 443 `location /` already proxies `/.well-known/*` (no redirect may be added there). Production gets its own
vhost `deploy/nginx-onesafe-share.com.conf` of the same shape (`onesafe-share.com`,
`verify.onesafe-share.com`, own certificate) — amendment native-12.

### 10.3 coturn

Image `coturn/coturn:4.18.0-r0-alpine@sha256:c29135c08565810d37053f384584392b7c24b69570fc81a721b878d6fe63e04e`
(multi-arch index digest, published 2026-09-08). Config files `deploy/turnserver.dev.conf` and
`deploy/turnserver.prod.conf` (IP-IP ranges only — CIDR aborts startup):

```
listening-port=3478
realm=<onesafe.test | turn.example.com>
use-auth-secret                      # static-auth-secret, max-bps, user-quota, total-quota: command line
fingerprint
no-tls
no-multicast-peers
no-tcp-relay
min-port=49160
max-port=49999                       # dev may narrow to 49160-49199
max-allocate-lifetime=600            # allocations nobody refreshes end after 10 min (browsers ask 600 s, refresh)
stale-nonce=600
log-file=stdout
denied-peer-ip=0.0.0.0-0.255.255.255
denied-peer-ip=10.0.0.0-10.255.255.255
denied-peer-ip=100.64.0.0-100.127.255.255
denied-peer-ip=127.0.0.0-127.255.255.255
denied-peer-ip=169.254.0.0-169.254.255.255
denied-peer-ip=172.16.0.0-172.31.255.255
denied-peer-ip=192.0.0.0-192.0.0.255
denied-peer-ip=192.0.2.0-192.0.2.255
denied-peer-ip=192.88.99.0-192.88.99.255
denied-peer-ip=192.168.0.0-192.168.255.255
denied-peer-ip=198.18.0.0-198.19.255.255
denied-peer-ip=198.51.100.0-198.51.100.255
denied-peer-ip=203.0.113.0-203.0.113.255
denied-peer-ip=224.0.0.0-255.255.255.255
denied-peer-ip=::1-::ffff:ffff
denied-peer-ip=64:ff9b::-64:ff9b::ffff:ffff
denied-peer-ip=::ffff:0.0.0.0-::ffff:255.255.255.255
denied-peer-ip=100::-100::ffff:ffff:ffff:ffff
denied-peer-ip=2001::-2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff
denied-peer-ip=2001:db8::-2001:db8:ffff:ffff:ffff:ffff:ffff:ffff
denied-peer-ip=fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
denied-peer-ip=fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff
# dev only:
allowed-peer-ip=172.16.0.0-172.31.255.255
```

`::1-::ffff:ffff` covers `::1` and the IPv4-compatible `::/96` block. `::` itself (sending to the unspecified address
reaches local listeners on Linux) is refused by coturn's built-in zero-address check, like `0.0.0.0/8`. **Never start
a range at `::`**: coturn 4.18 treats that bound as "any" and compares an IPv4 peer with the IPv6 upper bound by
address family, so `::-…` matches every IPv4 peer and coturn answers 403 to every CreatePermission (no relay works).
The dev stack never shows it: its peers are in the `allowed-peer-ip` range, checked before the denied ranges.

Never: `bps-capacity`, `mobility`, `cli`, `no-cli`, `no-dtls`, `simple-log`, `acme-redirect`, `allow-loopback-peers`.
Do not deny the VPS's own public IP in coturn (relay↔relay needs it). Instead, `deploy/nftables-coturn.nft` (prod
prerequisite, applied by the operator before the first deploy since Direct is always on, documented in the README) — a tracked **template**: the
operator installs a filled copy at `/etc/nftables.d/onesafe-coturn.nft` (outside `/opt/onesafe-share`, which `oss
deploy` re-extracts), loads it with `nft -f`, includes that path from `/etc/nftables.conf` and checks the whole file
with `nft -c -f /etc/nftables.conf` (atomic load: a leftover placeholder would reject it at boot); without IPv6 both
the `define VPS_IPV6` line and the `ip6` rule are deleted — adds an `output` rule for the
coturn uid: UDP from coturn to the VPS's own public IPv4/IPv6 is dropped unless `dport` is in 49160-49999 (so a TURN
client cannot reach coturn's own 3478, NTP, DNS or any other UDP service bound on the public IP through the relay):

```
table inet coturn_self {
  chain output {
    type filter hook output priority 0; policy accept;
    meta skuid 3478 ip  daddr <VPS_IPV4> udp dport != 49160-49999 drop
    meta skuid 3478 ip6 daddr <VPS_IPV6> udp dport != 49160-49999 drop
  }
}
```

The prod `turn` service therefore runs with a dedicated uid (`user: "3478:3478"`; the mounted config file must be
world-readable). The deny check is manual (README checklist: relay to `<VPS_IP>:3478` from a TURN client must fail):
CI's dev coturn runs on a compose bridge without host nftables, so CI cannot exercise this rule. Compose `command:
["-c", "/etc/coturn/turnserver.conf", "--static-auth-secret=$${TURN_SECRET}", "--max-bps=$${TURN_MAX_BPS}",
"--user-quota=$${TURN_USER_QUOTA}", "--total-quota=$${TURN_TOTAL_QUOTA}"]` with `environment: TURN_SECRET,
TURN_MAX_BPS, TURN_USER_QUOTA (default 12), TURN_TOTAL_QUOTA (default 120)`.

- Dev (`docker-compose.yml`): service `turn` on the compose bridge, publishes only `${TURN_PORT:-3478}:3478/udp` and
  `/tcp`, mounts `deploy/turnserver.dev.conf` read-only. Relay works only relay↔relay (both peers forced to relay in
  tests).
- Prod (`docker-compose.prod.yml`): service `turn`, `network_mode: host`, `restart: unless-stopped`, prod config,
  `user: "3478:3478"`. Host firewall must open 3478/udp, 3478/tcp, 49160-49999/udp, and `deploy/nftables-coturn.nft`
  must be loaded (documented in README; operator task, prerequisite before the first deploy: Direct is always on).
- All prod services get `logging: { driver: json-file, options: { max-size: 10m, max-file: "3" } }`.

### 10.4 Compose wiring

- backend env (both files): `P2P_SENDER_GRACE_MIN`, `P2P_APP_SENDER_GRACE_MIN`, `P2P_MAX_RELAY_ROOMS`,
  `P2P_IP_DENYLIST`, `P2P_SW_SINK`, `TURN_SECRET`, `TURN_URLS`, `STUN_URLS`, `TURN_TTL`, `TURN_MAX_MINTS_PER_ROLE`,
  `ABUSE_CONTACT`, `GIT_SHA`; turn env: `TURN_SECRET`, `TURN_MAX_BPS`, `TURN_USER_QUOTA`, `TURN_TOTAL_QUOTA`.
- web env: `PUBLIC_WS_ORIGIN` (prod `wss://share.example.com`).
- build args `GIT_SHA: ${GIT_SHA:-dev}` for backend and web; `backend/Dockerfile`: `ARG GIT_SHA=dev`,
  `ENV GIT_SHA=$GIT_SHA`, image label as web.
- Dev only: backend volume `./web/test/vectors:/app/vectors:ro` (e2e mirror reads `/app/vectors/share-v2.json`).

### 10.5 CI (`.github/workflows/`)

- All jobs `runs-on: ubuntu-24.04`.
- `web-check`: syntax-check every `web/public/**/*.js` (recursive, `node --check --input-type=module < f`), run
  `node --test "web/test/**/*.test.mjs"` (quoted glob, §2.10), grep guards (§9.1 whole-word `salt`, §9.8
  `__ONESAFE_TEST__`).
- `acceptance`: `.env` sed adds `TURN_SECRET=$(openssl rand -hex 32)`, `TURN_URLS`/`STUN_URLS` with the runner's
  primary non-loopback IPv4; `docker compose up -d --build --wait`; `node dist/dev/e2e.js`; then
  `e2e-browser`: `npm ci`, `npx playwright install --with-deps chromium firefox`, `npx playwright test --grep @pr`;
  upload `e2e-browser/playwright-report` + traces on failure.
- New `nightly.yml` (`schedule` + `workflow_dispatch`): same stack, `--grep @nightly`.

### 10.6 `oss` CLI (one action per file)

| Action file | Command | Contract |
|---|---|---|
| `share_close.py` (new) | `oss share-close <shareId> [--prod]` | runs `node dist/p2p/admin.js close <shareId>` in the backend container (`--prod`: through `ssh` like the other prod actions; never run by agents); prints the JSON result |
| `p2p_stats.py` (new) | `oss p2p-stats [--days 7] [--prod]` | runs `node dist/p2p/admin.js stats --days N`, renders the JSON as Rich tables |
| `test_unit.py` (new) | `oss test-unit` | `node --test "web/test/**/*.test.mjs"` on the host (quoted glob, §2.10) |
| `test_browser.py` (new) | `oss test-browser [--project chromium\|firefox] [--grep @pr]` | `npx playwright test` in `e2e-browser/` |
| `shares.py` | — | add a `mode` column; "secret stored" = `k2_wrapped IS NOT NULL` |
| `doctor.py` | — | port `TURN_PORT` 3478 |
| `utils/compose.py` | — | `SERVICES` gains `turn` |
| `utils/envfile.py` | — | `ensure_env()` also **backfills missing keys** in an existing `.env` (`TURN_SECRET`, `TURN_URLS`/`STUN_URLS` with the LAN IPv4; `P2P_MODE` / `P2P_BETA_CODE` no longer, *No gate*) |
| `up.py` / `deploy.py` | — | export `GIT_SHA=$(git rev-parse --short=12 HEAD)` (+`-dirty` when dirty) for builds |
| `deploy.py` | — | template + append-if-missing backfill of the §8.1 prod keys in `.env.prod`; refuse a dirty tree unless `--force` |
| `prod_status.py` | — | adds a UDP STUN binding request to `turn.example.com:3478` (RFC 5389 header, expect type `0x0101`) |

### 10.7 README

Infra updates `README.md`: Cryptographie (share-v2 summary pointing to this spec), Direct mode overview, new env vars,
coturn + firewall ports + `deploy/nftables-coturn.nft` (prerequisite before the first deploy, with the manual deny
check), operator tooling, tests (`oss test-unit`, `oss test-browser`), rollback rule (never roll back below this
release while P2P rows exist).

As built (docs stage): the README lists the firewall, nftables, vhost, `ABUSE_CONTACT` and `ip addr` steps as
prerequisites before the first deploy (Direct is always on, *No gate*), describes ICE and the IP
visibility notice (decision 17), adds the 1a items to "Écarts assumés" (one read counted at the ack commitment, v1
removed, 3478 only, iOS memory sink, no reload-resume) and an "Ouvert / avant lancement public" list (§15, VPS model
for `TURN_MAX_BPS`/`P2P_MAX_RELAY_ROOMS`, host nginx inventory for the 443 project, legal page + DPO + log rotation,
1b items).

As built (docs stage, r3): the README additionally covers the UX addendum (§18): a "Parcours (les deux pages)"
section (stepper, server-hinted webmail links, live proof stages, CSS animation + pause, "Se souvenir de moi",
recipient resume storage and single-tab guard), the `/securite` page with `SOURCE_REPOS` and the "Version en cours"
block (manifest + client recomputation, `dev`/`-dirty` flagged, headers/styles/images not covered), the U10
`deadline_at` rule in the Direct overview, "Écarts assumés" entries with their rationale for U9 (20-min window),
U10 (verified session kept while the sender is offline, ≤ proof + 30 min), U11 (re-claim without a new e-mail,
same share and browser, 30 min, cap 3, never after `auth_failed`) and the sender webmail link (`#K1` in the
compose URL and the browser history), the SSE stages in "Durcissement", the CI inline-style guard, and O1b plus the
deferred sender-side `received` stage in "Ouvert / avant lancement public".

### 10.8 App links (r4, amendment native-10)

`GET /.well-known/apple-app-site-association` and `GET /.well-known/assetlinks.json` are answered by the backend
(not under `/api/`: no rate limit, no `X-Share-App` gate) from `APPLINKS_IOS_APP_IDS` / `APPLINKS_IOS_APP_CLIP_IDS` / `APPLINKS_ANDROID`, only when
the request `Host` is the `PUBLIC_URL` host; else, or when unset, 404 `{error, code:"not_found"}`. `200`,
`Content-Type: application/json`, no redirect, < 128 KiB.

```jsonc
// apple-app-site-association
{ "applinks": { "details": [ { "appIDs": [ … ], "components": [ { "/": "/s/*", "comment": "oneSafe Share links" } ] } ] },
  "appclips": { "apps": [ … ] } }  // from APPLINKS_IOS_APP_CLIP_IDS; each entry is left out when its list is empty
// assetlinks.json: one entry per package
[ { "relation": ["delegate_permission/common.handle_all_urls"],
    "target": { "namespace": "android_app", "package_name": "…", "sha256_cert_fingerprints": ["AA:BB:…"] } } ]
```

| Host | iOS app IDs | Android packages |
|---|---|---|
| `share.example.com` | `VH79XGK7M2.studio.lunabee.oneSafe.ios.dev` | `studio.lunabee.onesafe.dev`, `studio.lunabee.onesafe` |
| `onesafe-share.com` | `VH79XGK7M2.studio.lunabee.oneSafe.ios`, `VH79XGK7M2.studio.lunabee.oneSafeShare.ios` | `studio.lunabee.onesafe`, `studio.lunabee.onesafe.share`, `studio.lunabee.onesafe.share.dev` |

Signing-certificate SHA-256 fingerprints are deployment configuration (placeholders until provided). The apps claim
`/s/*` only (Android `autoVerify` intent filter `https://<host>/s/…`, iOS `applinks:<host>`).

Since 2026-12-15 (standalone app, option A) only the oneSafe Share apps (`studio.lunabee.oneSafeShare.ios`,
`studio.lunabee.onesafe.share[.dev]`) claim `/s/*`; the oneSafe app no longer does. Its IDs may stay listed (harmless:
an ID no installed app claims changes nothing), but only the oneSafe Share IDs matter.

---

## 11. Telemetry and operator tooling

### 11.1 Client `report` (signaling, once per outcome per side)

```jsonc
{ "outcome": "done" | "failed" | "aborted", "code": "<abort/error code>", "path": "direct" | "relay" | "unknown",
  "bytesDone": 0, "durationMs": 0, "resumes": 0, "iceRestarts": 0,
  "client": "<chromium|firefox|webkit|other>/<desktop|mobile>",
  "sink": "picker" | "sw" | "memory" }        // recipient only
```

Strict validation (else `error{bad_message}` and no write; every field optional except `outcome`):

| Field | Rule |
|---|---|
| `outcome` | ∈ {`done`, `failed`, `aborted`} |
| `code` | ∈ the ABORT codes (§3.7) ∪ the `EngineError` codes (§9.10) ∪ {`ack_failed`, `ack_mismatch`, `ack_missing`} |
| `path` | ∈ {`direct`, `relay`, `unknown`} |
| `client` | matches `^(chromium\|firefox\|webkit\|other)/(desktop\|mobile)$` — r4: `^(chromium\|firefox\|webkit\|other\|android\|ios)/(desktop\|mobile)$` |
| `sink` | ∈ {`picker`, `sw`, `memory`} (recipient only) — r4: also `vault` (the app's encrypted safe storage) |
| `bytesDone`, `durationMs`, `resumes`, `iceRestarts` | safe integers ≥ 0 |

**Amendment native-6 (r4).** `code` also accepts `upgrade_required` and `fallback_failed` (app failure codes). For a
socket whose upgrade carried a valid `X-Share-App`: the stored `*_build` is `<platform>-<build>` (the apps send
`build:"unknown"`), and a report without `client` stores `<platform>/mobile` (iOS sends `ios/mobile`, Android sends
none). An app P2P create without `meta.client` stores `sender_client = <platform>/mobile` (§5.3).

At most 4 `report`s per socket; only the first per (role, attempt, outcome) is applied (§4.3). A side reports `done`
once it saw the outcome (recipient: after its ack POST resolved; sender: on `done{ackToken}` or in-band COMPLETE),
which is after the server's `done`: the drain of §4.4 keeps the socket open for it, so a successful attempt row
carries `recipient_client`, `recipient_build` and `sink`.
Server upserts `p2p_transfer(share_hash, attempt = share.claims)`: role-specific `*_client`, `*_build` (envelope
`build`, already validated by §4.2), `path`, `bytes_done` (max), `duration_ms`, `resumes`, `ice_restarts`, `sink`,
`abort_code`; `outcome` is only set from a report if the row has none. Rows: P2P create inserts the attempt-0 row
(the share itself; reports before the first claim also land there); each claim creates the attempt-n row with
`declared_bytes`. `path` messages also update the current row. Server-mode shares have no `p2p_transfer` rows.

**Telemetry outcome event `<outcome>` / `<reason>`** (used by §5.8–§5.10 and §6.5): set `outcome = <outcome>` (and
`abort_code = <reason>` for closes and expiry) on the **current** row (`attempt = share.claims`) if its outcome is NULL,
and set `close_reason = <reason>` on the attempt-0 row unconditionally. Events: ack → `done`/`acked`; close
`delivered` → `done`/`sender_delivered`; fallback PUT → `fallback`/`fallback`; REST/WS/operator close →
`closed`/`<close_reason>`; purge grace → `closed`/`sender_offline`; expiry → `expired`/`expired`.
No IP, e-mail, file name or raw shareId is ever stored.

### 11.2 `backend/src/p2p/admin.ts` → `node dist/p2p/admin.js`

- `close <shareId>` → same effect as §5.10 with `close_reason='operator'` (works for both modes, NULLs ciphertext/K2),
  NOTIFY `ctl closed {reason:'operator'}`; prints `{"ok":true,"status":"closed"}` or
  `{"ok":false,"error":"not_found"|"not_active","status":…}`; exit code 0 / 1.
- `stats [--days N]` (default 7) prints one JSON object:
  `{ since, total, byOutcome: [{outcome, n}], byPath: [{path, n}], byClients: [{sender, recipient, n, done}],
     durationMs: {p50, p90}, declaredBytes: {p50, p90, max}, abortCodes: [{code, n}],
     closesByReason: [{sender_client, reason, n}] }`.
  `total`, `byOutcome`, `byPath`, `byClients`, `durationMs`, `abortCodes` count rows with a non-NULL `outcome`;
  `declaredBytes` is computed over the `attempt = 0` rows (one per P2P share) of the window;
  `closesByReason` counts shares (`attempt = 0` rows grouped by `sender_client` and `close_reason`, NULL = still
  active) — e.g. the iOS sender-tab discard rate of decision 15 is `webkit/mobile` + `sender_offline` over all
  `webkit/mobile` shares.

---

## 12. Testing contract

### 12.1 Unit (crypto + engine, `node --test "web/test/**/*.test.mjs"`)

- `web/package.json`: `{ "private": true, "type": "module", "scripts": { "test": "node --test \"test/**/*.test.mjs\"" } }`,
  no deps. Only test files end in `.test.mjs` (§2.10).
- `web/test/crypto.test.mjs` (crypto): every vector of §2.10 (positive incl. `p-1-utf8-recipient`, negative, record
  API, resume, containers, confirm positives and negatives, fingerprints, ack); `createEncoder` rejects a `salt` that is
  not 16 B; generator determinism (re-running `gen-vectors.mjs` reproduces the committed JSON).
- `web/test/p2p/*.test.mjs` (engine): frame codec; in-memory pipe pair with a seeded PRNG (drop/duplicate/delay/
  disconnect injection, fake `bufferedAmount` and `OperationError` above the buffer cap); sender/recipient happy path;
  `N = 1` (payload ≤ R) and `N = 1` with an empty file (record 0 FINAL, §3.3 step 6); credit window never exceeded;
  ACK cadence; final `ACK{N,N}` sent before `sink.close()` resolves; an `accept()` delayed beyond
  `PROGRESS_TIMEOUT_MS` does not abort; tier-2 resume from the last written record with a new run (new header); a
  resume MANIFEST with a different `totalRecords` → `size_mismatch`, with a reused `run` → `protocol`; DATA `FINAL` bit
  disagreeing with `totalRecords` → `protocol`; tamper → `integrity` and sink aborted; CONFIRM mismatch →
  `auth_failed`, no tier-2 retry, sender `canFallback() === false`; the fake pipe changes the remote fingerprint
  mid-transfer → `auth_failed` and no further DATA is sent; a peer HELLO with the wrong `role` → `protocol`; an early
  peer CONFIRM before K2 is buffered then verified; version mismatch → `version`; sender `done` only with a valid
  ackToken (a `done` with a wrong token is ignored), and via the `delivered` close 60 s after COMPLETE (fake clock);
  a resume `START{fromRecord > 0}` (the recipient accepted while the channel was down) disarms the sender's accept
  timer: records flowing past `ACCEPT_TIMEOUT_MS` do not abort (fake clock); an external abort while the recipient
  awaits `sink.close()` in `finalizing` is ignored (the file is kept, one ack, one `done`, no `abort`) while a
  `sink.close()` failure still aborts; `sanitizeFileName` (imports `sinks.js` under Node).

### 12.2 Vectors file ownership

`web/test/gen-vectors.mjs` and `web/test/vectors/share-v2.json` belong to the crypto stage; everyone else reads them.

### 12.3 Server acceptance (`backend/src/dev/e2e.ts`, runs in the backend container)

Must mirror share-v2 (stored encode/decode, ack token, confirm MAC) in TypeScript and check it against
`/app/vectors/share-v2.json` (path override `SHARE_V2_VECTORS`; the nginx cases use `E2E_WEB_URL`, default
`http://web`). Must use `ws` (backend dependency) with explicit `Cookie` and `Origin` headers. Helpers under
`backend/src/dev/`: `sharev2.ts` (share-v2 mirror on `node:crypto`), `vectors.ts` (checks against the vectors, including
`validateStoredBlob`), `signal-client.ts` (ws test client with explicit Cookie, Origin, XFF), `harness.ts` (runner).
P2P cases always run (*No gate*; only the TURN cases are skipped when `TURN_URLS` is empty). The existing REST rate-limit case requires a
real HTTP 429 on one route of each plugin (eligibility, claim), spoofed `X-Forwarded-For` included. Required cases
(existing v1 tests are rewritten to v2):

1. Server mode: create → verify → claim (`X-Share-Mode: server`, body = blob, no `X-Share-Iv`; `X-Share-Recipient`
   is ASCII and `decodeURIComponent` of it equals the stored recipient) → status still `active` → claim again on the
   same session → 200, same K2, `claims` = 1 (row 2a) → ack with a wrong token 403 → right token 200 → `exhausted`,
   ciphertext/K2 NULL → second ack 200. A claim or ack without `X-Share-Client: 2` → 409 `reload`, nothing changes.
2. Server mode without ack: `last_claim_at` moved back 11 min → `purgeOnce` → `exhausted`, NULL secrets.
3. Claim cap: 3 claims via 3 verifications, then verification creation → 410 `claims_exhausted`.
4. Verified deadline (r3): `deadline_at` moved to `now() − 1 s` → claim → 410 `verification_expired` (the row is
   `expired`). (Moving `created_at` alone no longer expires a proven session, §18.5.)
5. Create validation: bad magic 400 `bad_ciphertext`; P2P with a body 400; P2P TTL 3 400; P2P with a leftover `betaCode`
   → 201 (ignored); P2P ok → 201 with `senderSecret` + `cancelToken`; > 25 MiB 413.
6. `/api/config` shape; `/api/health` `{ok, sha, listener: true}`; listener killed with
   `pg_terminate_backend` → health 503 then back to 200 within 35 s.
7. `/meta` P2P: `mode`, `presence` offline → online after sender hello → offline after socket loss; `size = declaredSize`
   and `typeof size === 'number'`.
8. Sender WS: no hello in 5 s → 4401; bad secret → 4401; good → `welcome`; second sender → first gets 4409.
9. Recipient WS: no cookie / wrong Origin → upgrade refused (HTTP); pending verification → 4403; verified → `welcome`;
   both present → `peer-ready` + `turn-creds` to both, in that order; TURN username `^\d+:[0-9a-f]{32}$`, credential =
   base64(HMAC-SHA1(TURN_SECRET, username)), expiry ≈ now + TURN_TTL; a `turn-refresh` right after returns the
   **same** username (cache); second recipient with another verified nonce → 4409 `busy`; a verified, unclaimed session
   joining a share whose `claims` was set to 3 → 4410 `claims_exhausted` and the verification is `consumed`.
10. Relay: sender `offer` reaches the recipient; recipient `offer` → 4400; a 7100-B envelope → 4400 `too_large`; SDP
    with two `m=` lines → `error{bad_sdp}`, not relayed; SDP with an extra `a=fingerprint:sha-512` line →
    `error{bad_sdp}`; `prflx` candidate, an FQDN `srflx` address, `64:ff9b::a00:1` and `ff02::1` → each
    `error{bad_candidate}` (enforced in dev too); 50 candidates relayed in order (seq), sent as two offer/answer
    exchanges of 25 on one `pc` (§4.7 caps 30 per side per exchange; the 31st candidate of one exchange →
    `error{bad_candidate}`), paced for the token bucket of §4.14; a relayed `abort{code, msg}`
    reaches the peer as `{code}` only, an unknown code as `protocol`.
11. P2P claim: before join → 409 `not_joined`; sender offline → 409 `sender_offline`; success → 200, empty body,
    `X-Share-K2`, `X-Share-Mode: p2p`; sender receives `claimed`; a second claim on the same session → 200, same K2,
    `claims` unchanged.
12. P2P ack → the sender gets `done{ackToken}` with the posted token, the recipient `done{}`; reports sent right
    after `done` are recorded on the attempt row (`recipient_client`, `sink`, `sender_client`), any other frame is
    ignored; both sockets then close 1000 `done` within the drain; share `exhausted`.
13. `bye` → share `closed`, recipient gets `closed` + 4410; sender reconnect with the right secret → 4410.
14. Offline grace: sender socket dropped (`autoPong: false` or terminate) → share stays `active`, presence offline;
    `sender_left_at` moved back 16 min → `purgeOnce` → `closed`.
15. Cancel token: with a live sender → 409 `sender_online`; after the sender is gone → 200 `closed`.
16. Fallback PUT: wrong secret 403; ok → `mode='server'`, both sockets get `mode-changed`; afterwards a close
    `{senderSecret, reason:'pagehide'}` (text/plain, as sendBeacon) and a close `{cancelToken}` both answer 409
    `not_p2p` and leave the share `active`; the verified recipient session claims (server branch) and decrypts; a
    `claimed`(p2p) verification can re-claim.
17. Two shareIds differing only by letter case do not cross-talk.
18. Upgrade through `ws://web` returns 101 (nginx WS location works). (Runs **before** case 19, which exhausts the
    upgrade bucket of the web container's IP.)
19. Spoofed `X-Forwarded-For` on the WS upgrade through `ws://web/...`: rate limit still hits (≤ 21 upgrades → 429/refused).
20. Reconciliation: with a live sender socket, `TRUNCATE p2p_conn` → `/meta.presence` is `online` again within 25 s,
    and the share survives `purgeOnce` after `sender_left_at` is moved back 16 min.
21. Listener loss between joins: sender joined, listener killed with `pg_terminate_backend`, recipient joins as soon as
    `/api/health` is 200 again (joins during the outage get 1013 `unavailable`) → both get `peer-ready` (after
    `resync` where applicable).
22. Delivered close: P2P share, sender `close {senderSecret, reason:'delivered'}` → 200 `{status:'exhausted',
    changed:true}`, `close_reason='sender_delivered'`, K2 NULL; again → `{changed:false}`; `delivered` with a cancel
    token → 400 `bad_body`.
23. Relay-room cap (when `TURN_URLS` is set and `1 ≤ P2P_MAX_RELAY_ROOMS ≤ 6`): `P2P_MAX_RELAY_ROOMS` paired rooms
    reporting `relay` → a new pairing gets `relay:false`; a room that reports `none` with both sockets open, a room
    whose recipient left, and a room whose relay credentials are older than `TURN_TTL` each stop counting (a new
    pairing gets `relay:true`); a change sent inside the 2-s interval of the previous write is written when it ends,
    not dropped; a new pairing resets the stored path to NULL.
24. Static files (`/app.css`, an SVG, `/create.js`) through `http://web` carry `Cache-Control: no-cache`.

r3 cases 25–36: §18.13. r4 cases 37–47 (app header and 426, platform off, bearer REST and WS, sender status,
per-share grace and app TTL, app telemetry, error codes and language, `__Host-` cookie, app links, verify alias):
`AMENDMENT-native.md` §17.1. The `signal-client.ts` helper gains optional `Authorization` and `X-Share-App` headers and
can omit `Origin`.

### 12.4 Browser (`e2e-browser/`, Playwright on the host against `http://localhost:8600`)

- Own `package.json` + lockfile: `@playwright/test` **1.63.0** (exact; ≥ 14 days old). Projects `chromium`, `firefox`.
  Chromium flag `--disable-features=WebRtcHideLocalIpsWithMdns`; Firefox prefs
  `media.peerconnection.ice.obfuscate_host_addresses=false` and `permissions.default.microphone=1` (without a
  camera/microphone permission Firefox gathers only its default-route address, which it looks up from the page host;
  for `http://localhost` that lookup fails and no candidate at all is gathered — "failed to find default addresses" —
  so ICE fails at once; nothing calls `getUserMedia`). Production pages (real host) are not affected.
- DKIM proof: read the nonce from `#manual-to`, run `docker compose exec -T backend node dist/dev/simulate-reply.js
  --nonce <n> --from <recipient>`. No beta code (*No gate*): the Direct specs always run.
- Global setup runs `docker compose restart backend` and waits for `/api/health` (resets the in-memory rate-limit
  store: through nginx every browser request comes from the web container's IP, so create 30/h, verifications
  20/10 min and WS upgrades 20/min would otherwise be shared across reruns).
- Test files are generated at runtime as a deterministic AES-CTR keystream; ≥ 50 MB passed by path.
- `@pr`: Chromium↔Chromium 40 MiB direct, byte-exact, path direct; relay forced on both sides through an
  `addInitScript` `RTCPeerConnection` wrapper (path relay); Chromium sender → Firefox recipient 8 MiB (sw sink,
  `download` event, sha256); tamper (wrapper flips bytes in one DATA frame) → recipient `failed` `integrity`, no
  completed file; sender page closed mid-transfer → recipient `closed`/`failed`; fallback (relay forced + TURN made
  unreachable by the wrapper, `connectTimeoutMs` shortened via the hook) → the recipient page reaches
  `failed{awaitingFallback}`, then switches to server mode and opens the file **without a second `simulate-reply`**,
  and closing the sender page after `fallback-done` does not break it; a small (10 KiB) Direct file round trip
  (`N = 1`); `s.html` of a P2P share shows the privacy notice before the proof button is used; server-mode text + file
  round trips through the UI; zero `securitypolicyviolation` events; frame audit (signaling bytes < 64 KB, no HTTP body
  carries ciphertext in P2P mode).
- `@nightly`: 1 GiB Chromium↔Chromium with a CDP heap guard (`JSHeapUsedSize` < 150 MB); Firefox pairs both directions;
  DataChannel closed mid-transfer → tier-2 resume completes; coturn paused > 30 s → ICE restart recovers; idle WS > 60 s.
- Picker on Chromium: `showSaveFilePicker` stubbed via `addInitScript` to return an OPFS handle.

---

## 13. File ownership and stage contracts

The table below is the **1a build** ownership (kept for history). For the r3 UX-addendum round, §18.12 supersedes it.

| Stage | Owns (only these files may be edited) | Depends on |
|---|---|---|
| **crypto** | `web/public/crypto.js`; `web/test/crypto.test.mjs`; `web/test/gen-vectors.mjs`; `web/test/vectors/**`; `web/package.json` | §2, §9.1 |
| **backend-core** | `backend/src/schema.sql`, `config.ts`, `db.ts`, `server.ts`, `routes/shares.ts`, `routes/verifications.ts`, `purge.ts`, `crypto.ts`, `mailer.ts`; `backend/package.json`, `backend/package-lock.json` | §2.6, §2.9, §5–§8 |
| **infra** | `docker-compose.yml`, `docker-compose.prod.yml`, `.env.example`, `deploy/**`, `web/default.conf.template`, `web/Dockerfile`, `backend/Dockerfile`, `local-dev/oss/**`, `.github/workflows/**`, `README.md` | §8, §10, §11.2 CLI contract |
| **backend-p2p** | `backend/src/routes/signal.ts`, `backend/src/turn.ts`, `backend/src/p2p/**` (incl. `admin.ts`, heartbeat, reconciliation §4.15); in backend-core files, **after** backend-core finished, exactly: the `@fastify/websocket` registration block in `server.ts` (before all routes, options `{maxPayload: 8192, perMessageDeflate: false}`, `preClose` §4.10), the `signalRoutes` registration, and the presence-heartbeat start after `migrate()`. Nothing else in backend-core files | backend-core APIs (§13.1), §4, §11 |
| **engine** | `web/public/p2p/**`, `web/public/sw.js`, `web/test/p2p/**` | crypto.js API (§9.1), §3, §4, §9.2–§9.8 |
| **ui** | `web/public/index.html`, `s.html`, `create.js`, `receive.js`, `app.css`, any new page or image (no `dl.html`) | session/sinks/api/attention APIs, §9.9–§9.10 |
| **e2e-server** | `backend/src/dev/e2e.ts` and new helpers under `backend/src/dev/` (existing `reply.ts`/`simulate-reply.ts`/`devDkim.ts` may be extended) | §5, §4, vectors |
| **e2e-browser** | `e2e-browser/**` | UI DOM ids (§13.2), §12.4 |

Nobody edits `backend/src/inbound/**`, `backend/src/eligibility.ts`, `backend/src/dns.ts`, `web/public/typed.js`,
`web/public/img/**` (except ui adding images), or `decisions/**`. Cross-file needs go to `crossFileRequests`.

Endpoint → stage: backend-core owns every REST endpoint of §5 (`/api/config` and `/api/health` in `server.ts`,
shares/verifications routes incl. claim, ack, fallback PUT, close) and the purge (§6.5); backend-p2p owns both
WebSocket endpoints (§4), TURN minting (§4.13), the heartbeat and reconciliation (§4.9, §4.15) and `admin.ts`
(§11.2). backend-core publishes the room events its routes cause (`ctl claimed`, `done`, `closed`, `mode-changed`) with
`notifyRoom` (§13.1); backend-p2p consumes them.

### 13.1 Backend-core → backend-p2p internal API (MUST exist after backend-core)

`backend/src/db.ts`:

```ts
export const instanceId: string                                   // 16 hex, random per process
export function isListenerUp(): boolean
export function p2pChannel(shareId: string): string               // 'p2p_' + sha256(shareId).hex.slice(0, 32)
export function shareHash(shareId: string): string                // sha256(shareId).hex.slice(0, 16)
export type RoomMessage = { v: 1; k: 'relay' | 'ctl'; to: 'sender' | 'recipient' | 'both'; from?: string; t: string; b: Record<string, unknown> };
export async function listenRoom(shareId: string, onMessage: (m: RoomMessage) => void): Promise<() => Promise<void>>  // ref-counted; resolves after LISTEN; rejects at once while the listener is down (§4.11)
export function notifyRoom(shareId: string, m: RoomMessage, chainKey?: string): Promise<void>  // serialized per chainKey; throws if payload ≥ 7900 B
export function onResync(cb: () => void): void                    // after listener reconnect + re-LISTEN of every channel
export function onAnyVerification(cb: (nonce: string) => void): void   // every 'verification' NOTIFY
// existing: pool, migrate, tx, verificationEvents, startNotifications (now a backoff loop 1,2,4,8,16,30 s), notifyVerification
```

Version note: `@fastify/websocket` 11.3.3 is younger than 14 days (published 2026-10-03) but every older release
lacks the socket-error guard during async upgrade hooks (added in 11.3.2; 11.3.2–11.3.4 share the same runtime code),
so it is the required pin. `ws` 8.22.0 (2026-09-26) and `@types/ws` 8.18.1 are older than 14 days.

`backend/src/crypto.ts` adds `validateStoredBlob(buf): string | null` (error code or null), `sha256` (exists),
`timingSafeEqualBuf(a, b)`. `backend/src/routes/verifications.ts` exports `loadOwnedVerification` (for WS
`preValidation`) and `VERIFIED_DEADLINE_MS = 15 * 60_000` (r3: every deadline check reads the stored
`verification.deadline_at` instead, §18.5; the constant may stay only as the legacy fallback for NULL rows). `backend/package.json` adds exact pins
`"@fastify/websocket": "11.3.3"`, `"ws": "8.22.0"` (dependencies) and `"@types/ws": "8.18.1"` (devDependencies), and
removes the dead `test` script (or points it at nothing that does not exist). backend-p2p registers the websocket
plugin in `server.ts` (before every route) with `options: { maxPayload: 8192, perMessageDeflate: false }` and the
§4.10 `preClose`, registers `signalRoutes` (`export async function signalRoutes(app)` from `routes/signal.ts`), and
starts the presence heartbeat after `migrate()` (the exact list of §13).

Addendum (as built; later stages may rely on these):

- `db.ts`: `ctlMessage(to, t, b)`; `notifyRoomTx(client, shareId, m)` (NOTIFY inside a transaction, delivered at
  COMMIT); `recordOutcome(client, shareId, outcome, reason, abortCode | null)` (telemetry outcome row);
  `closeShareTx(client, shareId, reason)` (the §5.10 row 6 / §6.5 step 3 effects plus telemetry and `ctl closed`;
  returns false when the share was not active); SQL predicates `SQL_SENDER_ONLINE` / `SQL_GRACE_ELAPSED` (over a
  share aliased `s`); `PRESENCE_FRESH_SECONDS = 90`; `LISTENER_APP_NAME = 'onesafe-listener'` (the listener's
  `application_name`, used by the e2e listener-kill cases); `pool.on('error')` is handled.
- `config.ts`: `isIpDenied(ip)`. `crypto.ts`: `decodeB64Url32`, `decodeB64_32`.
- `routes/shares.ts`: `API_ERRORS`, `sendError`, `rawBodies` (raw-buffer bodies; its error handler maps
  `FST_ERR_CTP_BODY_TOO_LARGE` to 413 `too_large` and keeps the status of the plain-object refusals thrown by
  `@fastify/rate-limit`, which would otherwise be sent as 200), `jsonBody`.
- `p2p/hub.ts`: `startPresence()`, `preClose` (the `@fastify/websocket` `preClose`), `socketError` (its
  `errorHandler`: logged at warn, socket terminated). `routes/signal.ts`: `signalRoutes(app)`. `turn.ts`:
  `mintTurnCredential`, `turnCredentialFresh`, `turnTtl`, `iceServers`, `turnEnabled`. `p2p/protocol.ts`:
  `SIG_VERSION` (also announced by `/api/config.sig`) and `SIG_ACCEPTED`.

### 13.2 UI DOM contract for e2e-browser

Keep existing ids (`create-form`, `create-btn`, `create-error`, `created`, `created-link`, `copy-link`,
`mailto-link`, `recipient-warning`, `prove-btn`, `manual-to`, `manual-subject`, `secret`, `file-card`, `file-name`,
`file-download`, `gone-reason`, `rejected-reason`). New required ids:

| id | Page | Element |
|---|---|---|
| `mode-field` | index | wrapper of the "Mode d'envoi" radios `input[name=mode][value=server\|p2p]` |
| `p2p-card` | index | P2P status card (`data-state` = current sender state) |
| `p2p-progress` | both | `<progress>` |
| `p2p-status` | both | `role=status` text |
| `p2p-stop` | index | "Arrêter le partage" |
| `p2p-fallback` | index | "Déposer sur le serveur à la place" |
| `meta-mode`, `meta-presence` | s | meta rows |
| `p2p-section` | s | recipient P2P section (`data-state` = current recipient state) |
| `p2p-save` | s | "Enregistrer {nom} ({taille})" button |
| `p2p-download` | s | memory-sink download link (after done) |
| `p2p-privacy` | both | P2P privacy notice (on `s.html`: visible on the intro before the proof when `/meta.mode === 'p2p'`; on `index`: in the Direct status card's `#p2p-live`, shown until the share ends) |
| `full-link-box`, `full-link` | s | in-app browsers only: the full link (key included) and its "Copier le lien complet" button (§9.9) |

r3 ids (webmail, proof progress, stepper, animation, remember-me, resume, "Pourquoi c'est sûr" page): §18.11.

### 13.3 Recommended build order

1. crypto, backend-core, infra (parallel). 2. backend-p2p (after backend-core), engine (after crypto API is fixed —
it is, by this spec), ui. 3. e2e-server, e2e-browser. Each stage writes against this spec, not against another
stage's code.

---

## 14. Bugs fixed in the same change

| Bug | Fix | Stage |
|---|---|---|
| `db.ts` LISTEN reconnect runs once (connect errors swallowed) | backoff loop (1,2,4,8,16,30 s) catching connect + LISTEN failures, re-LISTEN `verification` and every room channel, emit `resync`; `/api/health` 503 while down | backend-core (+ backend-p2p sends `resync`) |
| `verified` verifications never expire server-side | 15-min deadline on WS join, claim, status, purge | backend-core, backend-p2p |
| `claim` on NULL ciphertext → 410 + consumed proof; `Buffer.from(s.iv)` on NULL | mode-aware claim, no `X-Share-Iv` | backend-core |
| e2e crypto mirror drifted (no recipient trim/lowercase) | v2 mirror checked against shared vectors | e2e-server, crypto |
| `receive.js` shows every non-active status as "déjà lu" | status mapping §9.9 | ui |
| `oss shares` "secret stored" wrong for P2P | uses `k2_wrapped` + mode column | infra |

---

## 15. Open inputs (do not block 1a code)

- OVH VPS model → tune `TURN_MAX_BPS`, `P2P_MAX_RELAY_ROOMS`.
- VPS `ip addr` (public IP on the NIC?) → whether `external-ip`/`listening-ip` must be pinned in `turnserver.prod.conf`.
- Host firewall rules for 3478 and 49160-49999 and installing a filled copy of the `deploy/nftables-coturn.nft`
  template at `/etc/nftables.d/onesafe-coturn.nft` with the VPS's IPs (operator; prerequisite before the first deploy).
- Safari/iOS behaviour is validated by manual testing during 1a (memory sink ≤ 256 MiB meanwhile).
- Host nginx inventory (other vhosts, `stream` modules, available IPs) → prerequisite for the separate TURN/TLS 443
  project (decision 18).
- Legal/privacy page, log rotation, DPO sign-off (+ DPIA if required) (decision 17, 1b): no longer a switch to flip
  (*No gate*), to be handled before the public launch.
- **O1b (r3, closed)** — the service, web client included, is published on every deploy to
  https://github.com/LunabeeStudio/oneSafe-share, tagged `deploy-<build>` (§18.9).

---

## 16. Choices made in this spec where the research left options

| Topic | Choice | Why |
|---|---|---|
| Read confirmation | SHA-256 **commitment** of an HKDF ack token (§2.9), not a MAC | orchestrator correction: the server never has K1 |
| Relay path | every message through `NOTIFY`, even same-instance | one code path, exercised by e2e |
| Sender 1000/1001 closes | OFFLINE (never CLOSED) | decision 9 wins over the backend branch |
| `transferId` | chosen by the sender once per session, carried in HELLO (MAC-covered) | CONFIRM binds it before MANIFEST |
| Bulk-data gate | credit 1 until the "Enregistrer" click | reuses the ACK/credit mechanism, no extra frame |
| Verified slack | 1a: 5 min (deadline `created_at + 15 min`). r3: stored `deadline_at` = proof + 30 min (Direct) / proof + 5 min (server), capped by `expires_at` | U10: the recipient may wait for an offline sender; anchoring on the proof (not the creation) keeps the wait independent of how long the mail took inside the 20-min window |
| `TURN_MAX_BPS` | bytes/s (coturn unit), default 3 125 000 = 25 Mbit/s | avoids a unit conversion in compose |
| Extra env | `STUN_URLS`, `P2P_SW_SINK`, `PUBLIC_WS_ORIGIN` | STUN-only kill switch, SW kill switch without deploy, CSP `wss:` origin |
| Playwright | 1.63.0 (not 1.64.0) | ≥ 14 days old; 1.64.0 brings nothing 1a needs (WebKit CI is 1b) |
| Dev candidate rules | address checks skipped when `DEV_DNS_ZONE=true` | Playwright disables mDNS; dev coturn relays on 172.x |
| Close codes | adds 4400, 4408, 4426, 1013 to the required 4401/4403/4409/4410/1012 | distinct client reactions |
| Sender `done` | valid `done{ackToken}`, or in-band COMPLETE + 60 s → close `delivered` (`exhausted`) | a bare server `done` is untrusted; an unacked delivery still closes the share and frees K2 |
| Fallback share credentials | sender secret and cancel token NULLed by the PUT; close on a server-mode share → 409 `not_p2p` | a server-mode share has no sender credential (as today); no late beacon can destroy it. ("Arrêter" for a fallback share was considered and not adopted.) |
| TURN credential refresh | on demand (`turn-refresh` before restart/rebuild when < 180 s remain), cached per socket, ≤ `TURN_MAX_MINTS_PER_ROLE` (3) mints per role per share; no periodic push | a periodic push mints every 12 min and would exhaust the per-share cap during long relayed transfers; coturn allocations outlive their credentials |
| Same-session re-claim | idempotent within 10 min (§5.7 row 2a) | a lost claim response or a fallback race never costs a new proof or a claim |
| Unknown `/dl/` URLs | 204 (worker and nginx) | a 204 aborts the navigation, so the recipient page and its transfer survive |
| r3 re-claim without a new proof (U11) | explicit `POST …/resume` (UI) bumps `session_gen`, which changes `peer-ready.session`; the next claim counts (row 2r) | no engine change needed this round (the engine already restarts on a different `session`); a signaling reconnect inside one attempt keeps the same `session` and never tears down a healthy transfer |
| r3 webmail hint values | `gmail`, `outlook` (Outlook.com consumer), `microsoft365` (work/school) | the two Outlook web apps have different compose URLs (§18.2) |
| r3 `received` stage | one server stage (`received`); "vérification de la signature" shown by the client on the same event | the DKIM check starts in the same process right after the arrival (ms apart): a distinct `verifying` NOTIFY would add a write and an event without information |
| r3 hash manifest | build-time `/hashes.json` + client-side recomputation (WebCrypto), both shown | the manifest says what the image claims; the recomputation shows what this browser actually received; neither proves anything until the code is published (O1b) |


---

## 17. As-built notes (release 1a integration)

Choices made where this spec was silent, recorded so later releases keep them (none changes a byte format or a
wire contract above):

| Area | Behaviour |
|---|---|
| Create | missing `ttlHours` → 24 h (server) / 2 h (P2P); `declaredSize` must be a JSON number (a numeric string → `bad_size`) |
| `/meta` | `claimsLeft = max(0, 3 − claims)` whatever the status; presence, `expired` and `closed` are computed lazily (an elapsed offline grace with no live sender row reads as `closed`) |
| Fallback PUT / close | an elapsed P2P offline grace (no live sender row) counts as not active: PUT → 410 `gone`; close → 200 `{status:'closed', changed:false}` |
| Close | `senderSecret` with a missing or `reload` reason → `sender_stop`; a credential of the wrong format → 403 `bad_secret`; a wrong JSON type → 400 `bad_body` |
| Claim re-claim (§5.7 row 2a) | does not refresh `claimed_at` (the 10-min window does not slide); a re-claim older than 10 min after a fallback follows the normal success path (`claimed_at`, `last_claim_at` set, `claims` unchanged) |
| Purge step 1 | `sender_left_at` is set only when no live sender row exists (`coalesce(sender_left_at, now())`); `ctl peer-offline {role:'sender'}` (no `connId`) goes `to:'recipient'` for the rows that UPDATE returned |
| Purge step 5 | also NOTIFYs `verification` for every pending or verified session it expires, so SSE, the sender view and an open recipient socket (closed with 4408) hear about it |
| Config | `GIT_SHA` sanitized to `[A-Za-z0-9._-]{0,64}`; `TURN_TTL ≤ 180` and integer variables that do not parse are startup errors |
| Rate-limit refusals | the share/verification plugins answer a real HTTP 429 `{statusCode, error}` (see `rawBodies`, §13.1) |
| Telemetry | `abort` stores the first code of the attempt (`coalesce`), ≤ 4 writes per socket; a report's `code` overrides it; a reported path `unknown` never overwrites a known path; a sender `report` carrying `sink` → `bad_message` |
| Recipient join after the grace | 4410 `closed`; only the sender's hello or the purge actually closes the share |
| Pairing NOTIFY failure right after a join | the socket is closed with 1013 `unavailable` so the client reconnects |

### 17.1 Review fix round 1 (contract changes, all reflected above)

| Finding | Change |
|---|---|
| Relay-room cap held by a bare `relay` claim, or by an idle pair (SIG-1, LDB-1) | §4.9 formula: live rows of a paired share with relay credentials younger than `TURN_TTL`; the path is reset at every pairing start/end and on socket release; new `path{type:'none'}` (§4.3) sent by clients when a PeerConnection is closed, rebuilt or given up; a live channel's path is re-sent on `turn-creds`; a path change inside the 2-s interval is deferred (latest wins), never dropped |
| One share could take every coturn allocation (SIG-2) | `TURN_MAX_MINTS_PER_ROLE` (default 3, was a fixed 6); `TURN_USER_QUOTA` / `TURN_TOTAL_QUOTA` on the coturn command line (defaults 12 / 120, prod template 800); `max-allocate-lifetime=600` in both confs; bound documented in §4.13 |
| Recipient `report{done}` always lost (CONF-1) | the server drains a socket for `DONE_GRACE_MS` (3 s) after `done` (§4.4), handling `report` frames only |
| Accept timer left armed by a resume `START` (TE-1) | the sender stops its accept timer on `START{fromRecord > 0}` and on any ACK with `creditLimit > 1` |
| Abort during `sink.close()` deleted the complete file (TE-2) | in `finalizing` the recipient engine ignores every abort but finalize()'s own failures; the session neither aborts a finalizing engine nor ends on a final signaling close while finalizing |
| In-app browser link without K1 (UI-1) | full link + "Copier le lien complet" (§9.9); "le lien reçu" instead of "reçu par e-mail" |
| Long file names widened the page (UI-2) | `overflow-wrap: anywhere` on the Direct status, the "Enregistrer" button, the download link and `#file-info` |
| Stylesheets not revalidated (UI-3, infra-1) | `expires -1` on every static file (§10.1) |
| nftables guard overwritten by `oss deploy` (infra-2) | the tracked file is a template; the operator installs a filled copy under `/etc/nftables.d/` (§10.3) |

---

## 18. UX addendum (revision 1a-r3)

Source: `decisions/p2p-ux-addendum.md` (validated by the user). Implemented items: **U1, U4, U5, U6, U7, U8, U9, U10,
U11, U12**. **U2 (QR code) and U3 (cross-share identity session) are dropped** and MUST NOT be implemented. Context: the
target is a single share; the recipient usually has webmail open on the same computer.

### 18.0 Changelog (`1a-r2` → `1a-r3`)

| Item | Contract change | Sections |
|---|---|---|
| U1 | `webmail` hint (`gmail` \| `outlook` \| `microsoft365` \| null) on `GET /api/eligibility` and `POST /api/shares/:id/verifications`; `senderWebmail` on `POST /api/shares`; the sender page reads its hint from `/api/eligibility` (both modes) and shows no link without a hint; compose-URL formats; new `backend/src/webmail.ts`; dev DNS zone `m365.test`; `senderName` stripped of Cc/Cf characters | §5.3, §5.4, §5.6, §18.2 |
| U4 | `verification.received_at`; inbound hook before the DKIM rules; public status `stage` (`waiting` \| `received`) on SSE and polling; SSE never skips `received`, serializes its sends (monotonic `stage`), de-duplicates, hard stop at the end of the proof window + 1 s; `#countdown` outside the live region; sender `verification` events de-duplicated per socket | §4.4, §5.11, §6.2, §7.2, §18.3 |
| U5 | CSS-only transfer animation (`#transfer-anim[data-anim]`), completion moment, reduced motion, pause button `#anim-toggle` (WCAG 2.2.2) | §18.7 |
| U6 | Stepper on both pages (`#steps-sender`, `#steps-recipient`, `<div class="stepper">` + `<ol>`), step ids and state mapping, one `aria-current="step"` at every moment | §18.8 |
| U7 | `/securite` page ("Pourquoi c'est sûr"), nginx route, content outline, linked from both pages (new tab) | §10.1, §18.9 |
| U8 | `SOURCE_REPOS` → `/api/config.sourceRepos`; build-time `/hashes.json` + client recomputation; "Version en cours" block (manifest covers every served `*.js` and `*.html`; unverifiable `dev`/`-dirty` builds flagged); O1b stays open | §5.1, §8.1, §8.2, §15, §18.9 |
| U9 | Proof window `verificationTtlMinutes` 10 → **20** (inbound rule 7, status, purge, SSE, creation response, UI countdown, copy) | §5.6, §6.2, §6.5, §8.2, §18.4 |
| U10 | Stored `verification.deadline_at` = proof + 30 min (Direct) / + 5 min (server), capped by `expires_at`; replaces `created_at + 15 min` everywhere (join, timer, claim, status, purge, `welcome.deadline`); cookie `Max-Age` 3000 s | §1.1, §1.4, §4.4, §4.5, §5.6, §5.7, §6.2, §6.5, §7.2, §18.5 |
| U11 | `POST /api/verifications/:nonce/resume`; `session_gen`/`claimed_gen`; `peer-ready.session` derived from `(nonce, session_gen)`; claim rows 1r/2r (counted re-claim within 30 min after the proof, cap 3 kept); `p2p_conn.session_gen` (only the current generation pairs and satisfies claim row 7p); resume refuses 409 `busy` while a socket of the nonce is live; join of a resumed attempt refused at the cap; recipient page stores the nonce in `localStorage`, guarded to one tab per share, resumes a `claimed` session only on a click, never after `auth_failed` | §4.4, §4.5, §4.9, §4.15, §5.7, §5.12, §6.2, §6.4, §7.2, §18.6 |
| U12 | "Se souvenir de moi" (`#remember-me`), `localStorage['oss.sender']`, re-applied after every form reset (v4: a required, always-remembered name or nickname instead; since then: no name at all, and a stored one is removed) | §18.10 |
| — | r3 DOM ids, file ownership for this round (README scoped to infra), test cases 25–36, updated 1a cases, browser `@pr` additions, CI inline-style guard | §18.11–§18.14 |
| — | §5.7: the fallback re-claim no longer slides `last_claim_at` (coalesce, as row 2a) | §5.7, §18.6 |
| — | §5.7: the fallback re-claim sets `claimed_gen = session_gen` (a resumed attempt's retry is row 2a) | §5.7, §18.6 |
| — | docs: README covers the addendum (as built, §10.7); §18.2 rule 5 names the shared MX predicate `allGoogleMx` | §10.7, §18.2 |

Nothing in r3 changes `share-v2`, OSP/1, the signaling envelope (`sig` stays 1), close codes, the K2 gate (DKIM-verified,
cookie-bound session + live sender + joined socket), the one-read/ack model or the 3-claim cap.

### 18.1 Constraints of this round

- `web/public/p2p/**` (engine) and `web/public/crypto.js` are **frozen** (no owner, §18.12). Every item below is
  designed to need no engine or crypto change. In particular the engine forwards the sender's `verification` event as
  `{status, reason}` only (so the sender page cannot show `received`, deferred, §18.14), and U11 relies only on the
  engine's existing rule "a `peer-ready` with a different `session` starts a fresh transfer" (§3.5).
- No inline script or style anywhere: no `<script>` without `src`, no `style="…"` attribute in HTML, no
  `element.style` / `setAttribute('style', …)` / `cssText` in JS, no Web Animations API. State is expressed with
  `hidden`, classes and `data-*` attributes only. CSP (§10.1) is unchanged.
- No third-party resource, font, image or script; no DNS lookup or request to a webmail provider from the browser
  (the provider hint comes from the server; the compose links are plain user-clicked navigations to a new tab).
- French user copy (vouvoiement); English code, comments, logs.

### 18.2 U1 — Webmail compose links

#### Classifier (`backend/src/webmail.ts`, backend)

```ts
export type Webmail = 'gmail' | 'outlook' | 'microsoft365';
export async function webmailFor(email: string | null | undefined): Promise<Webmail | null>
```

Input: an address (trimmed, lower-cased); domain = text after the last `@`. First match wins:

| # | Rule | Result |
|---|---|---|
| 1 | not an address (no `@`, empty domain) | `null` |
| 2 | domain ∈ {`gmail.com`, `googlemail.com`} | `gmail` |
| 3 | domain = `msn.com`, or matches `^(outlook\|hotmail\|live)\.(com\|[a-z]{2}\|co\.[a-z]{2}\|com\.[a-z]{2})$` (e.g. `outlook.fr`, `hotmail.com`, `live.co.uk`, `outlook.com.br`) | `outlook` |
| 4 | domain is one of the other known consumer providers of `eligibility.ts` (`icloud.com`, `me.com`, `mac.com`, `yahoo.*` listed there, `orange.fr`, `wanadoo.fr`, `free.fr`, `laposte.net`, `proton.me`, `protonmail.com`) | `null` (no DNS lookup) |
| 5 | MX lookup through `dns.ts` `resolver(domain, 'MX')` (1-h cache; dev fake zone): at least one MX and every exchange matches `GOOGLE_MX` (`allGoogleMx` of `inbound/googleWorkspace.ts`, the predicate behind `usesGoogleMx`, applied to the same answer as rule 6: one lookup; Google Workspace) | `gmail` |
| 6 | same lookup: at least one MX and every exchange matches `/\.mail\.protection\.outlook\.com\.?$/i` (Microsoft 365) | `microsoft365` |
| 7 | anything else, a DNS error, or no answer within **1500 ms** (`Promise.race`, the lookup result is discarded) | `null` |

- The hint is a **convenience only**: it never feeds eligibility, DKIM or any security decision, and a wrong guess
  only shows a useless button (mailto and the manual copy stay available). It does not require the collision-free
  rule of `isGoogleDefaultAlignedFor` (that rule protects DKIM alignment, not a UI link).
- The function never throws; it is called at most once per request and logs nothing about the address.
- Dev fake zone (`dns.ts`, `DEV_DNS_ZONE=true`): add `m365.test` (`MX` → `m365-test.mail.protection.outlook.com`,
  priority 0; no DMARC, no DKIM: not eligible, used only by the classifier tests). `gws.test` / `my-gws.test`
  (Google MX) already exist.

#### API fields

| Endpoint | Field | Computed from |
|---|---|---|
| `GET /api/eligibility?email=` (§5.4) | `webmail` (both `ok:true` and `ok:false` bodies) | the queried address |
| `POST /api/shares` 201 (§5.3) | `senderWebmail` | `senderEmail` (absent → `null`); kept for API clients, **not used by the sender page** (in Direct mode the create call and its body belong to the frozen engine, §18.1) |
| `POST /api/shares/:id/verifications` 201 (§5.6) | `webmail` | the share's stored `recipient_email` (only the provider class leaves the server; the address stays masked); consumed by the native apps and, v4, by the web proof step (`#webmail`) |

#### Compose URL formats (built by the page)

`enc = encodeURIComponent` (so `+` in `verify+<nonce>@…` becomes `%2B`, `#` in the share link `%23`, spaces `%20`,
line breaks `%0A`). Parameters in this order:

| Hint | URL |
|---|---|
| `gmail` | `https://mail.google.com/mail/?view=cm&fs=1&to=${enc(to)}&su=${enc(subject)}&body=${enc(body)}` |
| `outlook` | `https://outlook.live.com/mail/0/deeplink/compose?to=${enc(to)}&subject=${enc(subject)}&body=${enc(body)}` |
| `microsoft365` | `https://outlook.office.com/mail/deeplink/compose?to=${enc(to)}&subject=${enc(subject)}&body=${enc(body)}` |

No `authuser`/account parameter (the page never knows the recipient's full address before the claim).

| Page | `to` | `subject` | `body` |
|---|---|---|---|
| recipient (`s.html`, waiting step) | `address` of the verification response (`verify+<nonce>@<VERIFY_DOMAIN>`) | `subject` of the response | `body` of the response |
| sender (`index.html`, created section) | the recipient address as typed (trimmed) | the same subject as `#mailto-link` | the same text as `#mailto-link` (it contains the full link with `#K1`) |

#### UI rules

- Every webmail link: `<a target="_blank" rel="noopener noreferrer">` — a new tab, so the sender's Direct page (which
  must stay open) is never navigated away. Label "Envoyer avec Gmail" / "Envoyer avec Outlook" (both Outlook hints).
- **Recipient (web, v4)**: the proof step (`#waiting`) offers two primary buttons in `#mail-actions`, as on the
  sender's link screen: `a#webmail[data-provider]` « Envoyer avec Gmail / Outlook » (first on desktop, after `#mailto`
  on a phone) and `#mailto` « Ouvrir ma messagerie », plus the collapsed manual fallback (`<details>`, summary « Le
  bouton ne fonctionne pas ? », with the « À » / « Objet » copy `#manual-to`, `#manual-subject`). The provider is the
  `webmail` hint of `POST …/verifications` for the recipient's address (also read back from the stored entry after a
  reload, §18.6); without a hint, Gmail (product decision). A proof sent from another account than the recipient
  address is refused by the inbound rules as before: the lead line says to send it « depuis <adresse> ».
  *Superseded r5-7 rule: the mail app link only, the hint for the native apps only.*
  *Superseded r3 rule (kept for history): `#webmail` primary on desktop with `#webmail-note`, `#mailto` secondary.*
- **Sender** (v4): the form no longer asks for the sender's e-mail, so there is no hint: `#sender-webmail` always holds
  one `a[data-provider="gmail"]` « Envoyer avec Gmail », beside `#mailto-link` « Envoyer par e-mail », for every share
  (product decision: most senders write from a webmail). Nothing reaches Google unless the sender clicks it. Shown
  and hidden together with `#mailto-link` (hidden whenever the Direct link is dead, as `#mailto-link`). Desktop
  (`!platform().mobile`): the Gmail link carries `primary` and `#mailto-link` `ghost` (both look secondary on the v4
  link card, where copying is the one primary action); mobile: `#mailto-link` stays primary.
- Security note (recorded): the sender compose URL carries the full link (with `#K1`) in a query string sent to the
  provider the sender clicks (v4: Gmail, offered to everyone) and kept in the sender's browser history (unlike the mailto path);
  the mailto path already hands the same link to that provider, whose Sent
  folder keeps it. Same trust domain; K2 still needs the recipient's DKIM proof. The `/securite` page says so (§18.9
  `cles`, `limites`).

### 18.3 U4 — Live proof progress

#### Inbound hook point (`backend/src/inbound/verify.ts`, `processInbound`)

Right after the rule-9 `INSERT INTO inbound_log … RETURNING id` returned a row (a first delivery) **and** a nonce was
extracted from `To`, **before** `checkMessageRules` (DKIM DNS lookups):

```sql
UPDATE verification SET received_at = now()
 WHERE nonce = $1 AND status = 'pending' AND received_at IS NULL RETURNING 1
```

If a row was updated → `notifyVerification(nonce)`. Both steps are wrapped in try/catch (logged at warn): a failure
never rejects or delays the verdict. Both inbound paths (SMTP `onData` and the `/inbound/email` webhook) go through
`processInbound`, so both emit it. A replay (rule 9), a non-pending nonce or a second mail never sets it again. The
verdict path (`verified` / `rejected` + `notifyVerification`) is unchanged, except that `verified` also sets
`deadline_at` (§18.5). `received_at` only says "a mail addressed to this nonce arrived", never who sent it.

#### Public status (`GET /status`, SSE `data:`)

| Situation | Payload (JSON) | SSE stream |
|---|---|---|
| pending, no mail yet | `{"status":"pending","stage":"waiting"}` | stays open |
| pending, mail arrived (`received_at` set) | `{"status":"pending","stage":"received"}` | stays open |
| proof accepted | `{"status":"verified"}` | closes after sending |
| proof refused | `{"status":"rejected","reason":"…","detail":"…"}` (unchanged texts) | closes |
| proof window elapsed (20 min) | `{"status":"rejected","reason":"…","detail":"code expiré (20 min)"}` | closes |
| verified session past `deadline_at` | `{"status":"rejected","reason":"La vérification a expiré : recommencez.","detail":"session expirée"}` | closes |
| `claimed` / `consumed` | `{"status":"claimed"}` / `{"status":"consumed"}` | closes |

- SSE keeps **unnamed** messages (default `message` event, `data:` = the payload above): no `event:` field, so the
  1a `onmessage` consumers keep working. "The `received` event" = the message whose payload has `stage:"received"`.
- **No skip**: before sending a payload whose `status` is not `pending`, if the row's `received_at` is set and this
  stream has not sent `stage:"received"` yet, the stream first sends `{"status":"pending","stage":"received"}`. So an
  SSE consumer always sees `waiting → received → verdict` for a mailed proof, however fast the DKIM check was.
- **Serialized, monotonic sends** (r3 review): each stream has one promise chain; the initial payload is computed
  **after** subscribing to the verification channel, through that chain, and every NOTIFY appends "reload the row,
  then send" to it, so payloads go out in arrival order and a slow reload can never overtake a later one. `stage` is
  monotonic per stream: once a stream has sent `stage:"received"` it never sends `{"status":"pending",
  "stage":"waiting"}` again (such a payload is dropped).
- **De-duplication**: a stream sends a payload only when its JSON differs from the last one it sent.
- **Hard stop**: for a pending row, at the end of the proof window + 1 s, on the database clock: when the stream
  opens it reads `max(0, created_at + verificationTtlMinutes − now())` and stops that many ms + 1000 later (a stream
  reopened at minute 15, e.g. from the stored entry of §18.6, stops at 20 min + 1 s after creation, not 35 min); then
  the final state as today (the lazy expiry of `computeStatus` turns it into `code expiré (20 min)`). A non-pending row
  sends its state and closes at once (as today). Heartbeat (15 s), `X-Accel-Buffering: no`, rate limits: unchanged.
- **Polling fallback** (`GET /api/verifications/:nonce/status`, every 2 s): same payloads, so it shows `received`
  whenever a poll lands between arrival and verdict; a poll may jump straight from `waiting` to the verdict.
- **Sender side**: the `received` NOTIFY reaches the hub's `onAnyVerification` too. The hub sends a `verification`
  event to a sender socket only when the status differs from the last one it sent to **that socket for that nonce**
  (in-memory per socket), so the 1a sender list never shows a duplicate "en train de prouver" line. The sender
  `verification` body is unchanged (no `stage`) in r3.

#### Recipient UI (`s.html` waiting section)

- `#proof-progress` (`data-stage` ∈ `waiting` | `received` | `verified` | `rejected`) holds an ordered list of three
  items: "E-mail reçu", "Vérification de la signature", "Validé". `waiting`: none done; `received`: item 1 done,
  item 2 in progress (spinner, `prefers-reduced-motion` respected); `verified`: all three done; `rejected`: item 3 in
  error, then the existing `#rejected` section with its reason. Each item carries a visually hidden state text
  (`.item-state`): " — en attente" (todo, also in the static HTML), " — en cours", " — terminé", " — erreur", so a
  screen reader never hears a past-participle label ("E-mail reçu", "Validé") as already achieved.
- `#proof-status` (`role="status"`, the existing status line of the waiting section): `waiting` "En attente de votre
  e-mail…" · `received` "E-mail reçu. Vérification de la signature…" · `verified` "Signature valide : identité
  confirmée." It does **not** contain `#countdown` (a polite live region rewritten every second would be announced
  every second and drown the useful announcements): `#countdown` is its own `<span class="fine" id="countdown">`
  next to it, in no live region and with no `aria-live` (readable on demand). The remaining time is announced through
  `#proof-status` only at 5 min, 1 min and 0 ("Il reste 5 minutes pour envoyer l'e-mail.", "Il reste 1 minute…",
  "Le délai est écoulé."), and only while the stage is `waiting`.
- The page applies every SSE message in order (it sets `data-stage="received"` even when the verdict follows
  immediately) and ignores a `waiting` payload once it has shown `received` (SSE and polling alike). It MAY hold the `received` visual ≤ 600 ms before the verdict visual; it MUST NOT delay the claim or
  the Direct join by more than that.

### 18.4 U9 — Proof window 20 min

`config.verificationTtlMinutes = 20` and every use derives from it (no hard-coded 10 left):

| Place | r3 behaviour |
|---|---|
| inbound rule 7 (`verify.ts`) | a proof for a nonce older than 20 min → `règle 7 : code expiré`, row `expired` |
| `computeStatus` | pending older than 20 min → lazily `expired` (`detail: "code expiré (20 min)"`) |
| purge step 5 (§6.5) | pending older than 20 min → `expired` |
| SSE hard stop | `created_at` + 20 min + 1 s (database clock, §18.3), whenever the stream was opened |
| `POST …/verifications` 201 | `expiresInSeconds: 1200` (and `claimWithinSeconds` §5.6) |
| cookie | `Max-Age` 3000 s (20 + 30 min, §18.5) |
| UI countdown | from `expiresInSeconds` (unchanged code path); "Recommencer la vérification" still offered when ≤ 60 s remain |
| copy | wherever a duration is written: "20 minutes" (waiting step fine print "Vous avez 20 minutes pour envoyer l'e-mail.", `/securite`) |

Unchanged: nonce single-use, cookie-bound, wrong `From` rejected (rules 6–8), 10 verification attempts per share per
10 min, 20 verification creations per IP per 10 min.

### 18.5 U10 — Verified deadline (`deadline_at`)

Set once, at proof time, in the verdict transaction of `processInbound` (which already locks the verification and reads
the share; it additionally reads `s.mode` and `s.expires_at`):

```sql
UPDATE verification SET status = 'verified', verified_at = now(),
       deadline_at = least(now() + make_interval(mins => CASE WHEN $mode = 'p2p' THEN 30 ELSE 5 END), $expires_at)
 WHERE nonce = $1
```

(`30` = `config.p2pSessionMinutes`, `5` = `config.verifiedSlackMinutes`; database clock.)

| Rule | Value |
|---|---|
| Direct share at proof time | `deadline_at = least(verified_at + 30 min, expires_at)` |
| Server share at proof time | `deadline_at = least(verified_at + 5 min, expires_at)` |
| A P2P share switched to server mode later (fallback) | keeps its stored `deadline_at` (proof + 30 min): a never-claimed session can pick up the fallback until then |
| Sender OFFLINE while the session is verified | the session stays valid; the share itself closes when the offline grace elapses (`sender_left_at + P2P_SENDER_GRACE_MIN`, purge step 3 or lazily), which ends the session (join 4410 `closed`, claim/resume 410 `gone`). Effective validity = min(`deadline_at`, grace end, `expires_at`) — "up to the sender grace, capped at 30 min after the proof" |
| Legacy rows (verified/claimed before r3) | `deadline_at = created_at + 15 min` (DDL backfill §7.2); reads use `coalesce(deadline_at, created_at + 15 min)` |

Checked (always against `deadline_at`, never `created_at`): recipient WS join §4.5 step 3, the join timer §4.5
step 3 (fires at `deadline_at`), claim §5.7 rows 1/1r/2r, resume §18.6, `computeStatus` §5.11, purge step 5 §6.5,
reconciliation §4.15 step 2. `welcome.deadline` = `deadline_at` (ISO) for a verified session and a resumed attempt
(§4.4). The recipient's `waiting-sender` countdown therefore shows up to 30 min. `VERIFIED_DEADLINE_MS` (§13.1) stays
only as the legacy fallback.

**Cookie** `osv_<nonce>` (unchanged name, `Path=/api/verifications/<nonce>`, `HttpOnly`, `SameSite=Strict`,
`Secure` on https): `Max-Age = config.verificationCookieSeconds = 3000` at creation (covers the worst case: proof at
minute 20 + 30 min); after a successful claim (fresh, row 2a, 2r, fallback) re-set with `max(60, share TTL left)` as in
1a (ack, fallback and row 2a must keep working for the share's life). Resume never re-sets the cookie.

**Amendment native-11 (r4).** On https the cookie is named `__Host-osv_<nonce>` with `Secure`, `HttpOnly`,
`SameSite=Strict`, **`Path=/`** (required by the prefix) and no `Domain`; over http (dev) it keeps the plain name.
`Max-Age` rules above unchanged; a successful ack clears it (`Max-Age=0`). For 8 days after the r4 deploy the server
also reads the legacy `osv_<nonce>` cookie (still sent by browsers at `Path=/api/verifications/<nonce>`), then that
read is removed. App sessions (bearer, amendment native-5) never get a cookie.

### 18.6 U11 — Re-claim after a drop without a new e-mail

Scope: **Direct mode, same share, same browser** (the HttpOnly cookie is the only credential), within **30 min after
the proof** (`deadline_at`). The 3-claim cap per share still applies; every new attempt counts as a claim. Decision 7
("each claim needs a fresh DKIM proof") is amended for that window only. Server mode gains no new claim path.

#### Generations

- `verification.session_gen` (int, default 0): bumped by `POST …/resume`. A fresh proof has `session_gen = 0`.
- `verification.claimed_gen` (int, NULL until the first claim): `session_gen` at the last **counted** claim.
- `peer-ready.session` (§4.4) = `sha256(nonce)[:16 hex]` when `session_gen = 0` (identical to 1a), else
  `sha256(nonce + ':' + session_gen)[:16 hex]`, read from the verification row whenever a pairing is computed (join,
  reconciliation). A signaling reconnect inside one attempt keeps the same `session` (the sender keeps a healthy
  channel); a resumed attempt gets a new one, so a sender in `failed` (which ignores the session that failed) or with
  a dead channel starts a **fresh** transfer (§3.5, `session.js onPeerReady`) — no engine change.
- A `claimed` session with `session_gen > claimed_gen` is a **resumed attempt not claimed yet**.

#### `POST /api/verifications/:nonce/resume` (rate 30/min, `bodyLimit` 1024, body ignored)

Header `X-Share-Client: 2` (else 409 `reload`, before any state change). Cookie checks as claim
(`loadOwnedVerification`: 404 / 403; r4: or `Authorization: Bearer`, amendment native-5 — the apps do not call resume
today, the bearer keeps the door open). One transaction, `FOR UPDATE` on the verification then the share. First match:

| # | Condition | Result |
|---|---|---|
| 1 | status `pending`, `rejected`, `expired`, `consumed` | 409 `not_verified` (no change; a pending session keeps being watched by the page) |
| 2 | `verified` ∧ `now ≥ deadline_at` | verification `expired` → 410 `verification_expired` |
| 3 | share missing, not `active`, expired, or P2P offline grace elapsed | verification `consumed` → 410 `gone` |
| 4 | share `mode = 'server'` | 200 `{status, mode:'server', deadline, claimsLeft}`, **no change** (the page runs the server claim: §5.7 normal claim, row 2a or the fallback re-claim decide) |
| 6 | `claimed` ∧ (`claimed_mode ≠ 'p2p'` ∨ `now ≥ deadline_at`) | `claimed_mode ≠ 'p2p'` → 409 `not_verified`; past the deadline → 410 `verification_expired`; status unchanged (the row still serves the ack / fallback) |
| 7 | `share.claims ≥ 3` | `verified` → `consumed`; `claimed` → unchanged; 410 `claims_exhausted` |
| 7b | a **fresh** recipient `p2p_conn` row with this nonce exists (`last_seen_at > now() − 90 s`) | 409 `busy` (no change): a socket of this session is still live, in this tab or another one; the page closes its own first (below) |
| 8 | `session_gen ≥ 10` | 429 `too_many_attempts` (no change) |
| ok | — | `session_gen = session_gen + 1`; in the same transaction delete any remaining (stale) recipient `p2p_conn` row of this nonce (remember its connId); 200 `{status: 'verified'\|'claimed', mode: 'p2p', deadline: <ISO deadline_at>, claimsLeft: 3 − claims}`; after commit NOTIFY `ctl kick {connId}` for a deleted row (a socket still behind it closes 4409 `replaced`) |

The sender's presence is not required. No other NOTIFY is sent (the next recipient join computes the new pairing). A
recipient socket of an older generation can never pair again nor satisfy claim row 7p (`p2p_conn.session_gen`, §4.9,
§4.15, §5.7), so check 2 of the K2 gate (joined socket) always designates the attempt being claimed.

#### Claim interplay (§5.7, authoritative)

| Session state at claim | Rule | Counts? |
|---|---|---|
| `verified`, before `deadline_at` | normal claim; `claimed_gen = session_gen` | yes |
| `verified`, past `deadline_at` | row 1 → `expired`, 410 `verification_expired` | — |
| `claimed`, `session_gen = claimed_gen`, `claimed_at` < 10 min ago | row 2a (lost response / mode switch) | no |
| `claimed`, `session_gen > claimed_gen`, before `deadline_at`, share P2P | row 2r → rows 3–7p; `claimed_gen = session_gen` | yes |
| `claimed`, `session_gen > claimed_gen`, past `deadline_at`, share P2P | row 1r → 410 `verification_expired`, status unchanged | — |
| `claimed` (`claimed_mode='p2p'`), share now `server` | fallback re-claim (any age); `claimed_gen = session_gen` (a later retry is row 2a) | no |
| `claimed`, `session_gen = claimed_gen`, ≥ 10 min after `claimed_at` | 409 `not_verified` (needs a resume first) | — |

Other interactions:

| Topic | r3 rule |
|---|---|
| 3-claim cap | rows 2r and fresh claims count; resume (row 7), join of an unclaimed session or a resumed attempt (§4.5 step 3, also on reconciliation §4.15) and claim (row 4) refuse at the cap; `/meta.claimsLeft` reflects it |
| Ack (§5.8) | unchanged: needs `claimed`; any attempt that completes acks normally → share `exhausted`, verification `consumed` |
| Fallback (§1.4, §5.9) | unchanged; a resumed session (claimed p2p) still re-claims after a fallback without counting; that re-claim sets `claimed_gen = session_gen`, so retrying it (lost response, reload before decryption) is row 2a, not a 409 |
| Close (stop, bye, reload marker, grace, operator, expiry) | the share is no longer active: join 4410, resume/claim 410 `gone` (verification `consumed`) |
| Purge (§6.5 step 5) | `verified` expires at `deadline_at`; `claimed` is only consumed when its share is no longer active (never expired) |
| Telemetry | each counted claim creates `p2p_transfer(attempt = claims)` as in 1a; resume writes nothing |
| WS join of a resumed attempt | allowed before `deadline_at` while `claims < 3`, 4408 `deadline` after it, 4410 `claims_exhausted` at the cap (status unchanged in both); `welcome.deadline` sent (§4.4); the join timer of §4.5 step 3 applies |
| `auth_failed` | the page removes the stored entry; resume is never offered after it (a new attempt needs a new proof) |
| Several tabs | one tab per share runs the flow (single-tab guard below); resume refuses 409 `busy` while a fresh recipient row of the nonce exists (row 7b) |

#### Recipient page (`receive.js`) — storage and flow

Storage key `localStorage['oss.rx.' + shareId]` = JSON
`{"v":1,"nonce":"<32 hex>","address":"…","subject":"…","body":"…","webmail":<hint>,"expiresAt":"<ISO end of the proof window>","savedAt":"<ISO>"}`,
written right after a successful verification creation. `address`/`subject`/`body` (the subject embeds the sender's
name or e-mail) are kept **only while the session is `pending`**: on the first status answer other than `pending`
(status call, SSE or poll verdict), the entry is rewritten as `{v, nonce, webmail, expiresAt, savedAt}` (`savedAt`
unchanged). Never stored anywhere: K1 (stays in `sessionStorage['k1:<shareId>']` as in 1a), K2, the ackToken, the
cookie (HttpOnly anyway). Every access in try/catch; without storage the page behaves as in 1a (a reload needs a new
proof).

**Housekeeping** (every `s.html` load, any shareId, before anything else): iterate the `localStorage` keys starting
with `oss.rx.` and remove each whose JSON is invalid, whose `v ≠ 1` or whose `savedAt` is older than 50 min (try/catch
per key), so an abandoned flow never leaves a third party's name or e-mail behind.

**Single-tab guard** (the nonce in `localStorage` and the HttpOnly cookie are shared by every tab of the browser; in
1a only the tab that created the nonce knew it): once `/meta` says `active` and K1 is available, **before** reading
the entry and before any status, resume, claim, join or verification-creation call, `s.html` takes
`navigator.locks.request('oss.rx.' + shareId, {ifAvailable: true}, cb)` and keeps it for the page's lifetime (`cb`
returns a promise that never settles). If the lock is not granted (`cb` receives `null`), the page shows `#other-tab`
(`role="status"`, "Ce partage est déjà ouvert dans un autre onglet de ce navigateur.") instead of the intro and
makes none of those calls (stepper hidden). Without the Web Locks API: a `BroadcastChannel('oss.rx')` ping `{t:'ping',
shareId}` with a 300 ms answer timeout to the same effect (a page that did not get an answer becomes the holder and
answers later pings with `{t:'pong', shareId}`). Without either API (or if both throw): no guard; a `claimed` session
is still resumed only on a click (below). The guard never blocks a page whose share is not `active`.

| Moment | Behaviour |
|---|---|
| page load, after `/meta` (share `active`), K1 available and the guard granted | read the entry; `v ≠ 1`, invalid JSON, `savedAt` older than 50 min → remove it, normal intro |
| entry present | `GET /api/verifications/<nonce>/status` (cookie). 403/404 → remove, normal intro |
| → `pending` | show the waiting step again with the stored `address`/`subject`/`body` (`webmail` unused since r5-7), countdown to `expiresAt`, watch (SSE/poll) — a mail already sent still unlocks the page |
| → `verified`, Direct share | automatic **resume flow** (below) |
| → `claimed`, Direct share | **no automatic resume**: the intro shows `#resume-btn` ("Reprendre la réception (sans nouvel e-mail)", primary, above `#prove-btn`, which stays available); the resume flow runs only on its click |
| resume flow (`verified` on load, `#resume-btn` click, `#p2p-retry` click) | (1) the pre-proof capability check (`probeSink`, §9.9; `!ok` → blocking warning, stop); (2) if this page still has a recipient session, end it first (`session.cancel()`, which closes its signaling socket; the server deletes the row when the socket ends, §4.9); (3) `POST …/resume`: 409 `busy` → retry every 500 ms for up to 5 s, then show `#other-tab` with the 409 text (§5.12) and keep the entry; 200 `mode:'p2p'` → show `#resume-note`, stepper "prouver par e-mail" done, `startDirect(nonce)` with the same nonce; 200 `mode:'server'` → the server claim (next row); any other refusal → remove the entry and show the intro (410 `verification_expired`: "Votre preuve d'identité a expiré : renvoyez un e-mail de confirmation.") |
| → `verified` or `claimed`, server share | `verified` → server claim; `claimed` → server claim (row 2a / fallback re-claim); 409/410 → remove, intro |
| → `rejected`, `expired`, `consumed` | remove, normal intro |
| recipient `failed{code:'auth_failed'}` | the entry is removed at once; resume is never offered after it (§3.5: `auth_failed` ends the session — a mangled K1 or an active MITM must not get frictionless counted retries); `#p2p-retry` keeps its 1a behaviour (a new proof) |
| `#p2p-retry` click (recipient `failed` without fallback, or `expired`) | if an entry exists (never after `auth_failed`, above) → the resume flow (no new e-mail while resumable); else a new proof as in 1a |
| removal | on `done` (Direct) / after the server-mode ack resolved, on `gone`/`closed`/`claims_exhausted`, on `auth_failed`, on a rejected proof, on any 403/404/410 of status/resume/claim |

`#resume-note` (`role="status"`, inside `#p2p-section`, above `#p2p-status`) text: "Vous avez déjà prouvé votre
identité sur ce navigateur il y a moins de 30 minutes : pas besoin de renvoyer d'e-mail."

### 18.7 U5 — Transfer animation (CSS only)

One decorative element per page, `#transfer-anim` (a `<figure aria-hidden="true">`), driven only by its
`data-anim` attribute (`idle` | `working` | `done` | `error`) and `hidden`. `<progress>` and the progress text
(`#p2p-progress`, `#p2p-progress-text`, `#p2p-status`) are kept and stay the accessible source of truth.

| Page | Phase | `data-anim` |
|---|---|---|
| index, server mode | from submit to the 201 (encrypt + upload; plus `<progress id="create-progress">` **indeterminate** and `#create-progress-text` "Chiffrement et dépôt sur le serveur…") | `working` |
| index, server mode | created section shown | `done` |
| index, Direct | sender `awaiting-accept`, `transferring`, `reconnecting`, `finalizing`, `uploading` | `working` |
| index, Direct | `done`, `fallback-done` (allowed: the existing text says the file is now on the server, not that it was received) | `done` |
| index, Direct | `failed`, `closed` | `error` (static) |
| s.html, server mode | claim + decrypt (`#loading` "Déchiffrement…") | `working` |
| s.html, server mode | `#revealed` shown | `done` |
| s.html, Direct | recipient `transferring`, `reconnecting`, `finalizing` | `working` |
| s.html, Direct | `done` | `done` |
| s.html, Direct | `failed`, `closed`, `expired` | `error` (static) |
| any other moment | — | `idle` (and `hidden`) |

Constraints:

- Placement: `#transfer-anim` is a **direct child of `.card`, after the sections** (never inside `#loading`,
  `#revealed`, `#p2p-section` or any other section that `show()` hides one at a time), so it stays visible across
  those sections.
- Keyframes and rules in `web/public/app.css` only; the JS sets `data-anim` (and `hidden`), `data-paused` and
  `aria-pressed` (below) and nothing else.
- **Pause control** (WCAG 2.2.2, Level A: `working` loops for minutes; `prefers-reduced-motion` alone does not
  satisfy it): `<button type="button" id="anim-toggle" class="ghost" aria-pressed="false">Mettre l'animation en
  pause</button>` right after `#transfer-anim` (same parent), shown only while `data-anim="working"`. A click toggles
  the `data-paused` attribute on the figure and `aria-pressed` on the button (label stays the same; `aria-pressed`
  carries the state). CSS: `#transfer-anim[data-paused], #transfer-anim[data-paused] * { animation-play-state:
  paused }`. The choice is kept until the page leaves `working` (the attribute is removed then; the completion
  moment always plays unless reduced motion). Hidden under `prefers-reduced-motion: reduce` (nothing moves).
- Illustrations: existing files of `web/public/img/` loaded with `<img src="/img/…" alt="">` (e.g. `jamy-phone.svg`
  on the sending side, `jamy-precious.svg` on the receiving side, `jamy-proud.svg` for the completion; `share.svg` /
  `onesafe.svg` allowed). Moving "packets" between them are CSS shapes (no new raster). A new SVG (ui-owned) MUST NOT
  contain `<script>`, event attributes or external references.
- Animate `transform` and `opacity` only; loop period ≥ 1 s; nothing flashes more than 3 times per second (WCAG
  2.3.1); `working` loops (`infinite`) only while `data-anim="working"`.
- **Completion moment**: on entering `done`, a one-shot animation (≤ 1.5 s, `animation-fill-mode: forwards`, e.g.
  `jamy-proud.svg` scaling/fading in), then static. It never delays the done text, the download link or the ack.
- `@media (prefers-reduced-motion: reduce)`: `animation: none` and `transition: none` on `#transfer-anim` and every
  descendant; the static frame of the current state is shown (done = the completion image, fully visible).
- Layout: no horizontal scroll at 320 px; the figure never covers buttons.

### 18.8 U6 — Stepper

Markup on both pages: `<div class="stepper"><ol id="steps-…" aria-label="Étapes">` (not `<nav>`: the stepper holds no
links, it is not a navigation landmark) with one `<li data-step="<id>" data-status="todo|current|done|error">` per
step. **Exactly one** `li` carries `aria-current="step"` whenever the stepper is visible: the current step of the
tables below. Its `data-status` is `current`, `error`, or `done` — `done` only where the tables say so (the terminal
`done` step on success; sender `transfer` after `fallback-done`). The status is also given as visually hidden text
(`<span class="sr-only">`: " — en cours", " — erreur", " — terminé"; sender `transfer` after `fallback-done`:
" — déposé sur le serveur"; nothing for `todo`), never by colour alone. Steps before the current one are `done`,
after it `todo`. Direct-only steps carry `data-mode="p2p"` and are `hidden`
when the mode is server (sender: text, or file with "Différé"), server-only steps carry `data-mode="server"` and are
`hidden` in Direct mode; re-evaluated when the mode radio changes. A share switching to server mode (fallback) keeps
the Direct-only step `done`.

v4 (no scroll on a computer): the list is vertical, under the title in the left column. The sender's compose view
shows the four-line story of a share instead (`#story`): `#steps-sender` is `hidden` there (its current step stays
`create`, as below).

Sender `#steps-sender`:

| `data-step` | Label | Direct only |
|---|---|---|
| `create` | Créer | |
| `send-link` | Envoyer le lien | |
| `open` | Déchiffrement par le destinataire (server only, `data-mode="server"`: the page cannot know it, it stays `todo`) | |
| `transfer` | Transfert | ✓ |
| `done` | Terminé | |

| Sender page situation | Current step (status) |
|---|---|
| form shown, `creating` | `create` |
| create error | `create` (status `error`) |
| created; server mode: always (no live view, later steps stay `todo`); Direct `waiting` / `offline` | `send-link` |
| Direct: a `verification{verified}` event while `waiting`/`offline`; `connecting`, `awaiting-accept`, `transferring`, `reconnecting`, `finalizing`, `uploading` | `transfer` |
| Direct `done` | `done` (status `done`) |
| Direct `fallback-done` (the file is on the server; the recipient has not received it yet) | `transfer` (status `done`, hidden text " — déposé sur le serveur"); `done` stays `todo` |
| Direct `failed` | `transfer` (status `error`) |
| Direct `closed` | the current step at that moment (status `error`) |

Recipient `#steps-recipient`:

| `data-step` | Label | Direct only |
|---|---|---|
| `prove` | Confirmer par e-mail | |
| `receive` | Recevoir (Direct; r5, was "Enregistrer": a Direct share may be a text) / Afficher (server) | |

v4: two steps; the connection of a Direct share is part of receiving, and the last step marked `done` ends it.

| Recipient page situation | Current step (status) |
|---|---|
| `#loading` during the initial load (stepper `hidden` while the spinner stands alone), `#intro`, `#waiting` | `prove` |
| `#loading` during the server claim/decrypt ("Déchiffrement…") or a resume | `receive` |
| `#rejected` | `prove` (status `error`) |
| Direct `joining`, `waiting-sender`, `connecting`, `claiming`, `confirming`, `ready`, `transferring`, `reconnecting`, `finalizing`, `switched` | `receive` |
| Direct `done`; server `#revealed` | `receive` (status `done`) |
| Direct `failed`, `closed`, `expired`; `#unsupported-type` | `receive` (status `error`) |
| `#gone`, `#other-tab` (§18.6) | stepper `hidden` |

### 18.9 U7 / U8 — "Pourquoi c'est sûr" page, source code and running version

#### Route and files

- Files (ui): `web/public/securite.html`, `web/public/securite.js` (ES module, `<script type="module"
  src="/securite.js">`, no inline code), styles in `app.css`. Same topbar/footer as the other pages,
  `<title>oneSafe Share · Pourquoi c'est sûr</title>`, `lang="fr"`, `meta referrer no-referrer`.
- Route (infra, §10.1): `location = /securite { gzip on; expires -1; try_files /securite.html =404; }`. Links use
  `/securite`. CSP unchanged (same-origin `fetch` → `connect-src 'self'`; `crypto.subtle` needs a secure context:
  https in prod, `http://localhost` in dev).
- Links (ui): `index.html` (near "Comment ça marche" and in the footer) and `s.html` (under the proof button and in
  the footer). Every link to `/securite` from these two pages opens a **new tab** (`target="_blank"
  rel="noopener noreferrer"`): following it in place would kill a Direct transfer or a pending proof. One link per page
  carries `id="security-link"`; text "Pourquoi c'est sûr ?".

#### Content outline (meaning normative, wording refinable; plain French, vouvoiement)

| `h2` id | Title | Must say |
|---|---|---|
| `cles` | Deux moitiés de clé | Le contenu est chiffré dans votre navigateur avec une clé en deux moitiés. La première (K1) est dans le lien, après le « # » : les navigateurs n'envoient jamais cette partie de l'adresse au serveur, et nos pages ne la transmettent à personne (pas de référent, aucun script tiers), sauf au service de messagerie que vous choisissez pour envoyer le lien (bouton « Envoyer avec Gmail / Outlook » ou votre logiciel de messagerie) : ce service voit alors le lien complet, comme tout e-mail que vous envoyez ; avec le bouton, le lien reste aussi dans l'historique de votre navigateur. La seconde (K2) est gardée par le serveur, chiffrée sur son disque avec une clé qui lui est propre ; le serveur peut donc la lire, c'est pourquoi K1, qu'il ne voit jamais, est indispensable. Aucune des deux ne suffit seule. (Never write that the server cannot read K2: it unwraps it at every claim.) |
| `preuve` | Prouver que c'est bien vous | Le serveur ne remet K2 qu'après une preuve : un e-mail envoyé depuis l'adresse destinataire et signé par sa messagerie (DKIM). L'expéditeur de cet e-mail doit être exactement l'adresse du partage ; le code de preuve ne sert qu'une fois, expire au bout de 20 minutes et ne fonctionne que dans le navigateur qui l'a demandé. En mode Direct, ce navigateur reste reconnu 30 minutes après la preuve (sans nouvel e-mail, dans ce navigateur uniquement, et toujours 3 tentatives au plus par partage). |
| `lecture` | Une seule lecture | Une fois la donnée déchiffrée et vérifiée, votre navigateur envoie un accusé de réception que le serveur ne peut pas fabriquer ; le partage est alors détruit (K2 et données chiffrées effacées). Au plus 3 tentatives d'ouverture par partage. |
| `direct` | Le mode Direct | Le fichier passe directement d'un navigateur à l'autre ; s'il passe par notre relais, il y transite chiffré, sans être conservé : le serveur ne stocke jamais les octets d'un transfert direct. Les deux navigateurs vérifient qu'ils se parlent bien entre eux. Votre adresse IP est visible par l'autre personne une fois l'identité du destinataire prouvée. |
| `serveur` | Ce que le serveur voit, et ce qu'il ne voit pas | Two-column table. Voit : l'adresse du destinataire ; le nom ou l'e-mail de l'expéditeur, seulement si un client les envoie (ni les pages ni l'application ne les demandent, 2026-12-15) ; la taille, les dates, le mode ; les adresses IP (journaux techniques) ; l'e-mail de preuve (en-têtes et signature) ; K2 (il la conserve chiffrée avec sa propre clé et la déchiffre pour la remettre au destinataire après la preuve). Ne voit jamais : K1 ; le contenu en clair ; le nom du fichier ; l'accusé de réception avant qu'il soit envoyé (seulement son empreinte). |
| `limites` | Limites connues | (from README "Écarts assumés" and §15) Quiconque a à la fois le lien complet et l'accès à la boîte e-mail du destinataire peut ouvrir le partage ; et, pendant les 30 minutes qui suivent la preuve (mode Direct), quiconque a le lien et utilise le même navigateur peut relancer la réception sans nouvel e-mail : sur un ordinateur partagé, fermez la page une fois terminé. Le service de messagerie par lequel l'expéditeur envoie le lien (et, avec les boutons « Envoyer avec Gmail / Outlook », l'historique de son navigateur) voit le lien complet. Vous faites confiance au code que notre site sert au moment où vous l'utilisez (voir « Version en cours »). Une messagerie qui ne signe pas ses e-mails (DKIM) ne peut pas servir de preuve ; un e-mail transféré est refusé. Pas de DNSSEC ; la clé serveur qui protège K2 est une clé locale. Une lecture est comptée à l'accusé de réception : sans accusé, les données sont détruites quand même (10 min en mode Différé ; en mode Direct, le partage se ferme). Mode Direct : IP visible, port 3478 seulement (réseaux très filtrés : repli possible sur le serveur jusqu'à 25 Mo), Safari/iPhone limité à 256 Mo, un rechargement pendant le transfert recommence la réception depuis le début (une tentative de plus, 3 au maximum), la page d'envoi doit rester ouverte. Réception des e-mails de preuve sans TLS. |
| `code-source` | Code source | U8 wording below. |
| `version` | Version en cours | U8 block below. |
| — | Contact | `config.abuseContact` when non-null ("Signaler un abus : {contact}"). |

**`/fonctionnement` ("En différé ou en direct").** A companion page that explains the two sending modes to a
non-technical reader: `web/public/fonctionnement.html` + `fonctionnement.js` (only `localizePage`, no API call), route
`location = /fonctionnement { gzip on; expires -1; try_files /fonctionnement.html =404; }`, English in `STATIC_EN`
under `how.*`. Linked from `index.html` by `#modes-link` ("En savoir plus"), right under the two options of
`#mode-field` (so shown exactly when the mode choice is), in a **new tab** like `#security-link`: following it in
place would lose the form. Sections: `commun` (what both modes share), `deposer` and `direct` (where the content
waits, size, link lifetime, whether the sending page must stay open, a late recipient, what the recipient sees, who
sees whose IP address, what the sender learns; Direct adds the server fallback), `choisir` (when to pick which), then
a link to `/securite` for the security detail. Every statement there must stay true to this spec (§1.2–1.4, §5.1,
§6, §9.4, §9.9–9.10, §18.9).

**Amendment native-13 (r4).** `/securite` is also the page the apps open from their disclosure screen
(`<linkBase>/securite`, one URL for every language; the page picks French or English from the browser). New section
`application` ("Dans l'application oneSafe Share", after `direct`; revised 2026-12-15 for the standalone app): same
protocol and server; the app opens share links itself when installed; received content stays in memory in a protected
preview and is written to the device only if the user saves it as a file; what the app keeps during a share (sent
list, keys to copy the link again, recipient session) is encrypted with a device key (Keychain / Keystore); same
anonymous outcome report as the web. The `serveur` table adds to "Voit":
"le type d'application (web, Android, iOS) et sa version".

#### U8 — source repositories (honest wording, normative)

- Links: one `<li><a href>` per `config.sourceRepos` entry inside `#source-repos` (built with DOM APIs; `href` set
  only for values starting with `https://`; link text = the URL without `https://`). Empty list → no links, text kept.
- Text (meaning fixed): « oneSafe est open source, sous licence Apache-2.0 : le code des applications oneSafe est
  public. » then « Le code de oneSafe Share (serveur et page web) est publié dans le dépôt oneSafe-share à chaque mise
  en production : le tag deploy-<version> correspond à la version « Serveur » affichée ci-dessous. Les empreintes
  ci-dessous permettent de comparer les scripts et les pages que ce site vous sert avec ce code. »
- Publication (O1b, closed): every `oss deploy` of a clean tree publishes the service folder and this protocol folder
  to https://github.com/LunabeeStudio/oneSafe-share as one commit tagged `deploy-<build>` (`<build>` = the 12-hex
  `GIT_SHA` shown as « Serveur »), files byte for byte. A `-dirty` or `dev` build is never published, hence the
  « ne correspond à aucun commit publié » warning.
- MUST NOT call the check a proof of authenticity ("code vérifié", "authentique", "certifié" …).

#### U8 — "Version en cours" mechanism

**Build-time manifest** (infra, `web/Dockerfile`): `/usr/share/nginx/html/hashes.json`. The web root must hold exactly
`web/public`: **before** `COPY public/`, `RUN rm -rf /usr/share/nginx/html/*` (the base image's own `index.html` and
`50x.html` are not ours; a leftover would be listed and break the comparison with a checkout). The manifest step runs
after `COPY public/`.

```jsonc
{ "v": 1,
  "algorithm": "sha256",
  "build": "<GIT_SHA build arg, sanitized exactly as config.ts gitSha>", // same value as the backend's /api/health.sha when both images get the same arg
  "aggregate": "<64 hex>",                        // sha256 of the listing below
  "files": [ { "path": "create.js", "sha256": "<64 hex>" }, … ] }   // every regular *.js and *.html under the web root, recursive
```

- `path`: relative to the web root, no leading `./` or `/`, `/` separators; every path MUST match
  `^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*\.(js|html)$` **and** contain no `.` or `..` segment (the build fails
  otherwise; in `securite.js` one regex:
  `^(?!\.{1,2}(/|$))(?!.*/\.{1,2}(/|$))[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*\.(js|html)$`; busybox `grep -E` has no
  lookahead, so the Dockerfile uses two checks, below). Sorted bytewise (`LC_ALL=C sort`). Covers `crypto.js`, every
  `p2p/*.js`, `create.js`, `receive.js`, `securite.js`, `sw.js`, `typed.js` and the pages `index.html`, `s.html`,
  `securite.html` — a superset of the addendum's "crypto.js, p2p/*.js" (every served script can read K1, and the pages
  choose which scripts run). Not covered: the CSP and other response headers (§10.1), styles and images; the page
  says so (step 6).
- `aggregate` = SHA-256 of the UTF-8 listing made of one line `<sha256 hex>␠␠<path>\n` per file in that order — i.e.
  exactly `cd web/public && find . -type f \( -name '*.js' -o -name '*.html' \) | sed 's|^\./||' | LC_ALL=C sort |
  xargs sha256sum | sha256sum` on a checkout of the same commit (the command is shown on the page).
- `build` = `GIT_SHA` sanitized exactly as `config.ts` `gitSha` (every character outside `[A-Za-z0-9._-]` → `_`, cut
  to 64; empty → `dev`), so `build` and `/api/health.sha` compare equal for the same build argument and the JSON is
  always valid.
- Reference implementation (busybox `sh`, MAY be used verbatim):

```dockerfile
RUN rm -rf /usr/share/nginx/html/*
COPY public/ /usr/share/nginx/html/
RUN cd /usr/share/nginx/html \
 && sha=$(printf '%s' "$GIT_SHA" | tr -c 'A-Za-z0-9._-' '_' | cut -c1-64) && sha=${sha:-dev} \
 && find . -type f \( -name '*.js' -o -name '*.html' \) | sed 's|^\./||' | LC_ALL=C sort > /tmp/web.lst \
 && ! grep -vE '^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*\.(js|html)$' /tmp/web.lst \
 && ! grep -E '(^|/)\.{1,2}(/|$)' /tmp/web.lst \
 && xargs sha256sum < /tmp/web.lst > /tmp/web.sum \
 && agg=$(sha256sum < /tmp/web.sum | cut -d' ' -f1) \
 && { printf '{"v":1,"algorithm":"sha256","build":"%s","aggregate":"%s","files":[' "$sha" "$agg"; \
      awk 'NR>1{printf ","} {printf "{\"path\":\"%s\",\"sha256\":\"%s\"}", $2, $1}' /tmp/web.sum; \
      printf ']}\n'; } > hashes.json \
 && rm /tmp/web.lst /tmp/web.sum
```

  (`ARG GIT_SHA` is already declared.) Served by the generic static location (`expires -1`).

**Client-side recomputation** (`securite.js`, no import; `crypto.subtle` directly). Every manifest- or health-derived
value (paths, digests, `sha`, `build`, aggregates) is inserted with `textContent` only (never `innerHTML`); `data-path`
is set through `dataset`.

1. `fetch('/api/health')` (read the JSON whatever the status, 503 included) → `#version-sha` = `sha`. If `sha` is
   `dev` or ends with `-dirty` (a `--force` deploy of an uncommitted tree, `deploy.py`), show
   `#version-unverifiable`: "Cette version ne correspond à aucun commit publié : elle ne pourra pas être vérifiée."
   (the rest of the block still runs).
2. `fetch('/hashes.json', {cache: 'no-cache'})`; validate `v === 1`, `algorithm === 'sha256'`, ≤ 200 files, path
   regex above, 64-hex digests; invalid → `error`. `#version-build` = `build`, `#version-aggregate` = `aggregate`.
3. For each file: `fetch('/' + path, {cache: 'no-cache', credentials: 'same-origin', redirect: 'error'})`,
   `crypto.subtle.digest('SHA-256', await res.arrayBuffer())` (the body fetch returns is the decoded file, gzip
   transfer included). One `tr[data-path]` per file in `#version-files` (columns: fichier, empreinte annoncée,
   empreinte recalculée, `✓` / `✗` with text). `crypto.js` and `p2p/*.js` are listed first under "Chiffrement (cœur)",
   the others (scripts and pages) under "Autres fichiers" — display order only.
4. Recompute the aggregate from the **recomputed** digests → `#version-aggregate-local`. The listing uses the
   manifest's `files` order (bytewise-sorted paths), **never** the display order of step 3.
5. `#version-status` (`role="status"`) `data-result`: `match` (every digest and the aggregate equal: « Les fichiers
   reçus par cette page correspondent au manifeste annoncé par le serveur. Ce n'est pas une preuve d'authenticité tant
   que le code n'est pas publié. »), `mismatch` (any difference: "Les fichiers reçus ne correspondent pas au
   manifeste."), `error` (fetch/WebCrypto/manifest failure, text says so). `#version-skew` shown when `sha ≠ build`:
   "Le serveur ({sha}) et la page web ({build}) ne proviennent pas de la même version."
6. Mandatory explanation next to the block: the manifest says what the published image claims; the recomputation
   shows what this page downloaded itself, not the scripts already running in another tab (a server can answer a
   script load and a `fetch` differently); the server's SHA (`/api/health`) is self-declared; response headers (CSP),
   styles and images are not covered; a dishonest server could serve everything consistently, so the check only
   becomes meaningful against code published in a public repository (O1b) — an independent check with `curl … |
   sha256sum` is shown as an example.

### 18.10 U12 — No sender name (was "Se souvenir de moi", then a name or nickname in v4)

- `index.html` asks for no name and no e-mail from the sender: the page sends neither `senderName` nor `senderEmail`
  (the API keeps accepting both, optional, for the native apps), so page-created shares carry no sender and send no
  sender notification e-mails. The recipient page then says « l’expéditeur » or « Quelqu’un » where a name would go
  (§18.6 intro title), and its « Détails » table has no « De » row (`#meta-sender-label` and `#meta-sender` hidden
  when the share has neither a sender name nor a sender e-mail). The link's lifetime is a setting of the link, on
  the top row beside « Texte | Fichier » (« Lien valable [24 heures] »). No `#remember-me` checkbox.
- Under the recipient address, one sentence (`#recipient-why`, also in the field's `aria-describedby`) says why the
  address is needed and why the sender sends the link: « Le destinataire en aura besoin pour confirmer son identité et déchiffrer le secret ; nous
  ne voyons jamais le lien complet, donc c’est vous qui l’envoyez. » A « Pourquoi ? » button after it
  (`#recipient-why-btn`, `aria-expanded`, `aria-controls="recipient-why-more"`) shows or hides the detail
  (`#recipient-why-more`): to decrypt the secret,
  the recipient sends a ready-made e-mail from that address, which confirms it is theirs; the end of the link holds
  half of the key and browsers never send it to the server, so the service can neither decrypt the secret nor send the
  link itself. Click, Enter or Space toggle it. While it is open, Escape closes it wherever the focus is (a `keydown`
  listener on `document`, removed when it closes) and puts the focus back on the button, unless another field has
  the focus. Creating a share closes it.
- The invitation the sender sends (mail app, Gmail, Web Share) is written in the first person: « Je vous ai envoyé un
  secret chiffré. » (server) or « Je vous envoie un secret chiffré en direct : … » (Direct).
- Earlier versions kept the name in `localStorage['oss.sender']` (`{"v":2,"name"}`, or `{"v":1,"name","email"}`).
  Page load removes that key, so an old name does not linger; the page never writes it again. The removal is in
  try/catch; the form works identically without storage.

### 18.11 DOM contract additions (r3, for e2e-browser)

| id | Page | Element / attributes |
|---|---|---|
| `mail-actions` | s | v4: `a#webmail[data-provider]` and `#mailto`, both `primary` (r5-7 had `#mailto` alone) |
| `sender-webmail` | index | container of one `a[data-provider="gmail"]` (same `target`/`rel`), v4: for every share |
| `proof-progress` | s | `data-stage="waiting\|received\|verified\|rejected"` + its 3-item list |
| `proof-status` | s | `role="status"` line of the waiting section (does **not** contain `#countdown`) |
| `countdown` | s | 1a id kept; `<span class="fine">` next to `#proof-status`, in no live region |
| `resume-note` | s | `role="status"`, inside `#p2p-section` above `#p2p-status`, shown after a successful resume (§18.6) |
| `resume-btn` | s | "Reprendre la réception (sans nouvel e-mail)" button, shown on load for a stored `claimed` Direct session (§18.6) |
| `other-tab` | s | `role="status"`, shown instead of the intro when another tab of this browser holds the share (§18.6) |
| `steps-sender` | index | `<ol aria-label="Étapes">` inside `<div class="stepper">`, `li[data-step][data-status]`, exactly one `aria-current="step"` |
| `steps-recipient` | s | same |
| `transfer-anim` | both | `<figure aria-hidden="true" data-anim="idle\|working\|done\|error">`, direct child of `.card` after the sections; `data-paused` while paused |
| `anim-toggle` | both | `<button type="button" aria-pressed>` "Mettre l'animation en pause", right after `#transfer-anim`, shown only while `working` |
| `create-progress`, `create-progress-text` | index | indeterminate `<progress>` + text during a server-mode create |
| `recipient-why`, `recipient-why-btn`, `recipient-why-more` | index | the sentence under the recipient field (in its `aria-describedby`), its « Pourquoi ? » `<button type="button" aria-expanded aria-controls>`, and the detail it shows (§18.10) |
| `security-link` | index, s | `<a href="/securite" target="_blank" rel="noopener noreferrer">` |
| `modes-link` | index | `<a href="/fonctionnement" target="_blank" rel="noopener noreferrer">` "En savoir plus", inside `#mode-field` under `.choice-row` |
| `source-repos` | securite | `<ul>` of `<a>` from `config.sourceRepos` |
| `version-sha`, `version-build`, `version-aggregate`, `version-aggregate-local`, `version-skew`, `version-unverifiable` | securite | texts (§18.9) |
| `version-files` | securite | `<tbody>` with one `tr[data-path]` per file |
| `version-status` | securite | `role="status"`, `data-result="match\|mismatch\|error"` (absent while computing) |

All 1a ids of §13.2 are kept with their meaning (`#mailto` stays the "Ouvrir ma messagerie" link, `#manual-to` still
carries the verification address read by the tests).

### 18.12 File ownership — round r3 (supersedes §13 for this round)

| Stage | Owns (only these files may be edited) | r3 items |
|---|---|---|
| **backend** | `backend/src/**` except `backend/src/dev/**` (incl. `inbound/**`, `eligibility.ts`, `dns.ts`, `p2p/**`, `routes/**`, `schema.sql`, `config.ts`, `purge.ts`, new `webmail.ts`). No new npm dependency | U1 classifier + fields + dev zone `m365.test`; U4 hook, status `stage`, SSE rules, sender event de-dup; U8 `SOURCE_REPOS`/`sourceRepos`; U9; U10 `deadline_at`; U11 resume, generations, `peer-ready.session`, claim rows 1r/2r, join/timer; DDL §7.2 |
| **infra** | `web/default.conf.template`, `web/Dockerfile`, `docker-compose.yml`, `docker-compose.prod.yml`, `.env.example`, `local-dev/oss/**`, `.github/workflows/**`, `README.md` (limited scope, below; the rest of the README update was done afterwards by a docs stage, §10.7) | `/securite` location; web-root cleanup + `hashes.json` build step (§18.9); README limited to: the 20-minute proof window (every "10 minutes" of the proof window), `SOURCE_REPOS` in the env-var list, the `/securite` page, and the U11 amendment of "chacune avec une nouvelle preuve DKIM" ("… sauf, en mode Direct, une nouvelle tentative depuis le même navigateur dans les 30 min suivant la preuve", also in "Écarts assumés", consistent with §18.9 `limites`); `SOURCE_REPOS` in backend env of both compose files (`${SOURCE_REPOS-…}`: unset → backend default; documented, commented, in `.env.example`); CI guard below |
| **ui** | `web/public/**` except `web/public/p2p/**` and `web/public/crypto.js`; new page files (`securite.html`, `securite.js`) and new images. `sw.js` and `typed.js` stay unchanged (engine / 1a contracts) | U1 links, U4 rendering, U5, U6, U7 page + links, U8 client block, U11 storage/flow, U12 |
| **e2e-server** | `backend/src/dev/**` | §18.13 cases 25–36; the updated 1a cases listed in §18.13 (case 4, case 9 `welcome.deadline`, the late-join and join-timer cases) |
| **e2e-browser** | `e2e-browser/**` | §18.13 browser additions |
| **spec-writer** | `oneSafe6_common/share-protocol/SPEC.md` | this section |

Frozen this round (no owner; a needed change goes to `crossFileRequests`): `web/public/p2p/**`,
`web/public/crypto.js`, `web/test/**`, `web/package.json`, `backend/Dockerfile`, `backend/package*.json`, `deploy/**`,
`README.md` outside the infra scope above, `decisions/**`, `docs/**` other than this file.

**CI guard** (infra, `web-check` job, MUST print nothing):
`grep -rnE '<[^>]*[[:space:]]style=|\.style\b|setAttribute\([[:space:]]*.style|cssText' web/public --include='*.html' --include='*.js'`
(no inline style; the JS uses classes and `data-*`). The existing syntax check already covers `securite.js`.

Build order: backend, infra and ui in parallel (each against this spec) → e2e-server, e2e-browser.

### 18.13 Testing contract additions

**Server acceptance** (`backend/src/dev/e2e.ts`; case 4 updated in §12.3).

Updated 1a cases (they move `created_at`, which no longer drives a proven session's deadline, §18.5; move
`deadline_at` instead):

- case 4: `deadline_at = now() − 1 s` → claim → 410 `verification_expired`, row `expired`; the status `detail` is now
  `session expirée` (no longer `session expirée (15 min)`);
- case 9: `welcome.deadline` ≈ `deadline_at` (= `verified_at` + 30 min, ± 2 s), no longer `created_at + 15 min`;
- the late-join case ("verified window elapsed before the join"): `deadline_at = now() − 1 s` → join 4408 `deadline`
  or 4403 `not_verified` (purge first), row `expired`;
- the join-timer case ("verified-unclaimed deadline … 4408"): `deadline_at = now() + 2 s` → the joined socket closes
  4408 `deadline` within 6 s, row `expired`.

New cases:

25. **Webmail hints**: `/api/eligibility?email=` → `webmail` = `gmail` for `a@gmail.com`, `a@googlemail.com`,
    `a@gws.test`; `outlook` for `a@outlook.fr`, `a@hotmail.com`, `a@live.co.uk`, `a@msn.com`; `microsoft365` for
    `a@m365.test` (body `ok:false`, field still present); `null` for `a@weak.test`, `a@yahoo.fr`. Create:
    `senderWebmail` = `gmail` with `senderEmail: x@gmail.com`, `null` without `senderEmail`. Verification creation on a
    share to `r@gws.test` → `webmail: "gmail"`, to `r@weak.test` → `null`.
26. **Proof stages (U4)**: SSE on a fresh verification yields `{pending, stage:"waiting"}`; after a valid dev proof
    the next messages are exactly `{pending, stage:"received"}` then `{status:"verified"}`, then the stream ends; a
    wrong-`From` proof on another verification yields `received` then `rejected`; `received_at` is set; re-delivering
    the same `Message-ID` changes nothing. `GET /status` on a pending row whose `received_at` was set in the DB →
    `{pending, stage:"received"}`. On a P2P share with a live sender socket, one verification + one valid proof give
    the sender exactly one `verification{pending}` then one `verification{verified}`. SSE opened on a pending row whose
    `created_at` was moved back 19 min 57 s → the stream ends within 6 s with the `code expiré (20 min)` payload (the
    hard stop counts from `created_at`, not from the stream's opening).
27. **Proof window (U9)**: creation → `expiresInSeconds: 1200`, `claimWithinSeconds` 1500 (server share) / 3000 (P2P
    share); `Set-Cookie` has `Max-Age=3000`, `Path=/api/verifications/<nonce>`, `HttpOnly`, `SameSite=Strict`.
    `created_at` moved back 19 min → a valid proof is accepted; 21 min → refused (`règle 7 : code expiré`). `purgeOnce`
    expires a 21-min pending row, keeps a 19-min one.
28. **Verified deadline (U10)**: proof on a P2P share → `deadline_at − verified_at` = 30 min (± 2 s); on a server
    share 5 min; P2P share whose `expires_at` was set to `now() + 10 min` before the proof → `deadline_at =
    expires_at`. Verified P2P session with `created_at` moved back 40 min but `deadline_at` in the future → recipient
    join ok, `welcome.deadline` equals `deadline_at`; sender never connected → `waiting` (no refusal); `sender_left_at`
    moved back 16 min → join 4410 `closed`; `deadline_at` moved to the past → join 4408 and the row is `expired`;
    `purgeOnce` expires `verified` rows by `deadline_at` only.
29. **Resume and counted re-claim (U11)**: P2P share, sender online, recipient joined; claim 1 → 200, `claims = 1`;
    recipient socket closed; `POST /resume` → 200 `{status:"claimed", mode:"p2p", deadline, claimsLeft: 2}`,
    `session_gen = 1`; re-join → both sides get `peer-ready` with `session = sha256(nonce + ":1")[:16]` ≠ the first
    one; claim → 200, `claims = 2`, sender gets `claimed`, `p2p_transfer` row `attempt = 2` exists; an immediate second
    claim (no resume) → 200, `claims` still 2 (row 2a); resume + claim → `claims = 3`; resume → 410
    `claims_exhausted` and the verification is still `claimed`; ack with the right token → 200, share `exhausted`.
    Cap on the join of a resumed attempt: nonce A claimed (`claims = 1`), A's socket closed, `POST /resume` for A →
    200; `claims` set to 3 in the DB (as if other nonces had claimed) → A's join → 4410 `claims_exhausted`, no
    `peer-ready` to either side, A still `claimed`.
30. **Resume refusals**: no `X-Share-Client` → 409 `reload`; no cookie → 403; pending → 409 `not_verified`; verified
    past `deadline_at` → 410 `verification_expired` and `expired`; claimed past `deadline_at` → 410
    `verification_expired`, status still `claimed`, and a claim with `session_gen > claimed_gen` → 410
    `verification_expired`; share closed (`bye`) → 410 `gone`, verification `consumed`; `session_gen` set to 10 →
    429 `too_many_attempts`; server-mode share, verified → 200 `{mode:"server"}` and `session_gen` unchanged.
31. **Session stability**: a recipient socket reconnect without resume → the same `peer-ready.session` as before.
32. **Source and hashes (U8)**: `/api/config.sourceRepos` equals the default two URLs (or the container's
    `SOURCE_REPOS`); `GET http://web/hashes.json` → `v: 1`, `algorithm: "sha256"`, paths sorted and matching the
    regex (`*.js` and `*.html`, no `.`/`..` segment), includes `crypto.js`, `sw.js`, `index.html`, `s.html`,
    `securite.html` and the nine engine files of §9.2 (`p2p/api.js`, `p2p/attention.js`, `p2p/constants.js`,
    `p2p/errors.js`, `p2p/osp.js`, `p2p/pipe-webrtc.js`, `p2p/session.js`, `p2p/signal.js`, `p2p/sinks.js`), and not
    `50x.html` (base-image leftover removed); each `sha256` equals the digest of `GET http://web/<path>`; `aggregate`
    equals the recomputed listing digest (manifest order); `build` equals `/api/health.sha`.
33. **Route (U7)**: `GET http://web/securite` → 200 `text/html`, the server-level CSP header present, `Cache-Control:
    no-cache`, body references `/securite.js`.
34. **Resume vs live sockets (U11)**: P2P share, sender online, nonce A claimed with its recipient socket still open →
    `POST /resume` → 409 `busy`, `session_gen` unchanged; that socket's `last_seen_at` moved back 100 s (stale) →
    resume → 200, `session_gen + 1`, the old socket closes 4409 `replaced`, its row is gone; a claim before any re-join
    → 409 `not_joined`; re-join → `peer-ready` with the new session, claim → 200 (counted). A recipient row whose
    `p2p_conn.session_gen` is set below the verification's in the DB → claim → 409 `not_joined`.
35. **Fallback re-claim does not slide the unacked window (§5.7)**: P2P share; nonce A claims (counted), then nonce B
    (fresh proof) claims (counted); fallback PUT; A claims (fallback re-claim) → `last_claim_at` set; `last_claim_at`
    moved back 6 min; B claims (fallback re-claim) → 200 and `last_claim_at` unchanged; moved back 5 more min →
    `purgeOnce` → share `exhausted`, `close_reason = 'unacked'`, ciphertext and K2 NULL.
35b. **Resume then fallback (§5.7, §18.6)**: P2P share; claim (counted); recipient socket closed, resume → 200
    (`session_gen = 1`); fallback PUT; claim → 200 server copy, `claimed_gen = session_gen`, `claims` = 1; claim again →
    200 (row 2a), `claims` = 1; ack → share `exhausted`.
36. **Sender name sanitization (§5.3)**: create with `senderName` `"A\u202Eevil\r\nBcc: x\u200B"` → `/meta.sender.name`
    and the verification `subject` contain no character of category Cc or Cf (`"AevilBcc: x"`); `senderName`
    made only of such characters → `/meta.sender.name` is `null`.

**Browser** (`e2e-browser/`, `@pr` unless noted; zero `securitypolicyviolation` on every page, as in 1a):

- Webmail (U1, r5-7): a share to `<x>@gws.test` (server hint `gmail`) → after "Prouver que c'est moi",
  `#mail-actions` holds only `#mailto` (`primary`, "Ouvrir ma messagerie"), no `a[data-provider]` in `#waiting`,
  `<details>` summary "Le bouton ne fonctionne pas ?"; same with an intercepted `outlook` / `microsoft365` hint and
  after a reload restoring the pending step (the stored entry still carries `webmail`). Sender with
  `senderEmail` `@gmail.com` → exactly one `#sender-webmail a`, `[data-provider=gmail]`, checked in **Direct and
  server mode**; without sender e-mail → no `#sender-webmail a` (`#sender-webmail` hidden). No test navigates to a
  webmail.
- Proof progress (U4): an `addInitScript` MutationObserver records `#proof-progress[data-stage]`; after
  `simulate-reply` the record contains `received` before `verified` and never `waiting` after `received`;
  `#countdown` is not inside `#proof-status`.
- Stepper (U6): in a Direct round trip, sampled after each state change **including the final one**, exactly one
  `[aria-current=step]` in each stepper (at the end, data-status `done` on the sender's `done` and the recipient's
  `receive`); sender sequence `create → send-link → transfer → done` (a `#copy-link` click does not move it);
  recipient `prove → receive`; in server mode `li[data-step=transfer]` is hidden and `li[data-step=open]` shown.
- Re-claim (U11): Direct share, tamper wrapper on → recipient `failed` (`integrity`); wrapper off, click `#p2p-retry`
  → `#resume-note` visible, **no second `simulate-reply`**, the transfer completes byte-exact, `/meta.claimsLeft` = 1.
  Second case: recipient page reloaded right after `verified` (before the claim) → resumes automatically from storage
  without a new e-mail and completes. Third case: recipient page reloaded during the transfer (session `claimed`) →
  `#resume-btn` visible and no `/resume` request before its click; click → completes, `/meta.claimsLeft` one lower.
  Two tabs: during A's (throttled) transfer, the same full link opened in a second tab B of the same context → B shows
  `#other-tab`, sends no `/status`, `/resume`, `/claim`, `/verifications` or signaling request; A completes byte-exact;
  `/meta.claimsLeft` unchanged by B. `auth_failed`: an `addInitScript` DataChannel wrapper alters one byte of the
  CONFIRM frame received by the recipient (as the 1a tamper wrapper does for DATA) → recipient `failed`
  (`auth_failed`), `localStorage['oss.rx.<shareId>']` absent, and a `#p2p-retry` click sends no `/resume` request
  (it leads to a new proof). After any successful flow, no `oss.rx.*` entry holds `subject` or `body`.
- No sender name (U12): no `senderName`, `senderEmail` nor `#remember-me` field; a stored `oss.sender` entry (`v:2`
  or `v:1`) is gone after a reload; the recipient field's `aria-describedby` names `#recipient-why`; `#recipient-why-btn`
  opens `#recipient-why-more` (click, Enter) and Escape closes it, also with the focus on the page body, and the
  button then has the focus; a submit stores nothing, `/meta.sender` is `null`, the mail body starts « Je vous ai
  envoyé un secret chiffré. », and the recipient page shows « Quelqu’un vous a envoyé un secret chiffré » with no
  « De » row in its details. With an `addInitScript` making the `localStorage`
  getter throw → index works, a submit succeeds.
- Animation (U5): an `addInitScript` MutationObserver records `#transfer-anim[data-anim]` (sampling can miss a fast
  transfer); the record contains `working` then `done` on both pages; while `working`, a click on `#anim-toggle` sets
  `data-paused` and `aria-pressed="true"` and the computed `animationPlayState` of the animated descendants is
  `paused`; in a context with `reducedMotion: 'reduce'` the computed `animationName` of `#transfer-anim` and every
  descendant is `none`; `document.querySelectorAll('[style]').length === 0` on index, s and securite at the end.
- Page (U7/U8): `#security-link` on both pages has `href="/securite"` and `target="_blank"`; `/securite` reaches
  `#version-status[data-result=match]` within 15 s; `#version-sha` equals `/api/health.sha`; `#source-repos a` hrefs
  equal `config.sourceRepos`; the page text contains "sera publié" and does not contain "est publié" nor "déjà publié"
  nor "authentique"; `tr[data-path=index.html]` and `tr[data-path=s.html]` exist. Mismatch: `page.route('**/create.js')`
  serving the file with one altered byte → `#version-status[data-result=mismatch]` and `tr[data-path="create.js"]`
  shows ✗.

### 18.14 Deferred / out of scope (r3)

- Sender-side "e-mail reçu" stage (needs the engine to forward `stage`; engine frozen this round).
- O1b: closed, the service is published to https://github.com/LunabeeStudio/oneSafe-share on every deploy (§18.9).
- U2 (QR code to phone) and U3 (cross-share identity session): dropped.
- Server-mode re-claim without a new e-mail beyond §5.7 row 2a: not added (U11 is Direct only).

---

## 19. Native clients amendment (revision 1a-r4)

Source: `oneSafe6_common/share-protocol/AMENDMENT-native.md` (authoritative for native-client details, derived from what the Android and
iOS apps actually send and expect; KMP `oneSafe6_KMP/linkshare/**` of the oneSafe 6 monorepo) and
`oneSafe6_common/share-protocol/AMENDMENT-item.md` (item container). Decisions: `decisions/app-integration-decisions.md` (A1–A17).

| Item | Contract change | Sections |
|---|---|---|
| native-1 | Native transport = the same WebRTC DataChannel (QUIC/iroh withdrawn); apps never signal host candidates | §3.8 |
| native-2 | Apps may persist share secrets encrypted under the safe's keys, wiped at the end; never the ackToken | §1.1 |
| native-3 | `item` container, `itemBundle` file flag, `unsupported_type`; Direct carries `file` only (superseded by r5, §20: also `text` and `item`); web renders items and the bundle notice | §2.5, §2.7, §2.10, §9.9 |
| native-4 | `X-Share-App` header, 400 `bad_app`, 426 `upgrade_required` (503 `app_disabled` and `/api/config.platforms` removed, *No gate*); `/api/config` `minClient`, `softClient`, `linkBase`, `appP2pTtlHours`, `protocols`; 12-month compatibility window | §4.1, §4.2, §4.8, §5, §5.1, §8 |
| native-5 | `sessionToken` on app verification creation, `Authorization: Bearer` on status, events, claim, ack, resume and the recipient WebSocket (no Origin check on bearer upgrades); no cookie for apps | §1.1, §4.1, §5.6–§5.8, §5.11, §18.6 |
| native-6 | Telemetry `client` `android\|ios`, `sink` `vault`, codes `upgrade_required`/`fallback_failed`; app build/client derived from `X-Share-App` | §4.2, §5.3, §7.2, §11.1 |
| native-7 | `GET /api/shares/:id/status`; per-share offline grace (`sender_grace_min`; app senders: `P2P_APP_SENDER_GRACE_MIN` since 2026-12-15, was up to `expires_at`); app Direct TTL 1/2/8 h; `/meta.senderKind` | §5.3, §5.5, §5.13, §6.3, §6.5, §7.2 |
| native-8 | `{error, code}` on every error; French/English from `Accept-Language`; new codes | §5, §5.12 |
| native-9 | U9–U11 already implemented (r3); apps poll status, do not resume | §5.11, §18.6 |
| native-10 | `/.well-known/apple-app-site-association`, `/.well-known/assetlinks.json` | §10.1, §10.8 |
| native-11 | `__Host-osv_<nonce>` cookie at `Path=/`, cleared on ack, legacy name read 8 days | §1.1, §5.6, §5.8, §18.5 |
| native-12 | Production host `onesafe-share.com` + `verify.onesafe-share.com`; `VERIFY_DOMAIN_ALIASES`, `PUBLIC_URL_ALIASES` | §4.1, §8.1, §10.2 |
| native-13 | `/securite` for apps too; `application` section | §18.9 |

Unchanged in r4: `share-v2` records and run header, OSP/1, the signaling envelope (`sig` 1), close codes, the K2 gate,
the one-read/ack model, the 3-claim cap, every web flow not named above. Conflicts between the apps and this spec, and
their resolutions: `AMENDMENT-native.md` §15. Server implementation checklist: `AMENDMENT-native.md` §17.

## 20. Amendment r5 — Direct carries text and items (revision 1a-r5, 2026-10-19)

Product decision: Direct (P2P) mode works for **text** shares and for `item` containers without attachments, not
only for files. Nothing changes in `share-v2`, OSP/1 framing, signaling, REST, the server or the database: the server
never sees the container type (`declaredSize` is the content size whatever the type).

### 20.0 Changelog (`1a-r4` → `1a-r5`)

| Item | Contract change | Sections |
|---|---|---|
| r5-1 | Direct carries `text`, `item` and `file` containers (record 0 = container head, as today); supersedes native-3's "Direct mode carries `file` containers only" | §2.5, AMENDMENT-native §3, AMENDMENT-item |
| r5-2 | Recipient enforcement: type ∈ {file, text, item} else `integrity`; text ≤ 26 214 400 B, item ≤ 1 048 576 B, else `size_mismatch` before any write; the memory sink refuses any byte beyond the declared size | §3.6 |
| r5-3 | `text`/`item`: no offer, no "Enregistrer" click, no disk write; the engine opens a bounded memory sink itself and grants the regular credit window right after record 0 (`ACK{1, 1+256}`); the ack still follows the verified final record (and, for an item, a successful `parseItem`) | §1.2, §3.3 step 6, §9.4 |
| r5-4 | Sender page: "Mode d'envoi" also for text (Serveur default, Direct selectable, Direct TTLs); `startSenderSession({text})` | §9.6, §9.9 |
| r5-5 | Recipient page: a Direct text/item is rendered as in server mode (`#secret` + copy, item view); `on.done` carries `type`, `acked` and `content` | §9.6, §9.9 |
| r5-6 | Copy: content-neutral Direct wording (stepper "Recevoir", mode help, sender `waiting`, mail body, recipient title) | §9.10, §18.8 |
| r5-7 | Web recipient proof step: only the mail app link `#mailto` (primary) + the collapsed manual fallback (summary "Le bouton ne fonctionne pas ?"); `#webmail` / `#webmail-note` removed. The server still returns the `webmail` hint (no backend change), consumed by the native apps only; the stored entry keeps its `webmail` field, unused. Sender page unchanged | §18.2, §18.6, §18.11, §18.13 |

Unchanged: CONFIRM and fingerprints, credit window and ACK cadence, resume tiers (a lost channel resumes the text from
the last written record), timeouts, the fallback (a Direct text can still be uploaded to the server, it is ≤ 25 MiB),
the one-read/ack model, the 3-claim cap, files and item bundles. The web sender still never creates items; the
recipient accepts them from any sender.

Native apps: they may keep sending `file` containers only. A native recipient that does not support a `text`/`item`
over Direct yet aborts with `integrity` before any ack (no read burnt); supporting them is a client change only (same
memory-sink rules).

