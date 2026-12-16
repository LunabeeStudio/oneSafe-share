# OneSafe Share P2P mode: grill-me decision tree

**About the relayed answer "1, with fallback yes".** I read it as the answer that locked decision 5 already records: self-hosted coturn including TURN/TLS on 443, and "upload to server instead" for files of 25 MiB or less = yes. I do not ask it again. Two open decisions refine it: D5 (same link or new link) and D11 (when 443 lands).

---

## 1. Resolved from code and research (no user input needed)

### Server: claim, verification, share lifecycle
- **P2P claim branch.** The P2P claim needs its own branch placed *before* the `!s.ciphertext` guard.
  - Unchanged code returns 410 and consumes the verification for any P2P share (backend/src/routes/verifications.ts:157-159).
  - `Buffer.from(s.iv)` throws on a NULL iv (:192).
  - The P2P branch returns K2 plus X-Share-Id, X-Share-Recipient and X-Share-Mode headers, with no body and no X-Share-Iv.
- **'verified' rows never expire on the server** (verifications.ts:22-26,150; purge.ts:19-21).
  - Add a server deadline (created_at + 10 min + slack), checked on WS join and on claim, and enforced by purge.
  - Re-set the cookie with slack on claim.
- **Fixed ordering:**
  1. Recipient WS join (check 1: cookie, verified status, deadline).
  2. DataChannel opens.
  3. Claim K2 (check 2; the open DataChannel proves the sender's JS is alive).
  4. CONFIRM (keyed from K1||K2).
  5. Record 0 (metadata).
  6. Recipient clicks "Enregistrer".
  7. Bulk data.

  ICE failure therefore always happens before the claim.
- **Recipient WS** is `GET /api/verifications/:nonce/signal`, because the cookie path is `/api/verifications/<nonce>` (verifications.ts:80-86).
  - Authenticate in preValidation with loadOwnedVerification (:41-54) plus `Origin === PUBLIC_URL`, because sibling `*.example.com` vhosts count as same-site.
  - State refusals close the socket after the upgrade with 4401, 4403 or 4410. An HTTP rejection only reaches JS as 1006.
- **Sender WS** is `GET /api/shares/:id/signal`.
  - A 32 B secret is returned once by create and sent in the first frame, never in the URL or in sessionStorage.
  - The server stores its sha256.
  - The newest authenticated socket replaces the old one (close 4409).
- **P2P create** is a bodyless branch of POST /api/shares. Today that route requires an octet-stream body and a 12 B iv (shares.ts:50-69). The branch stores mode, declared_size and sender_secret_hash.
- **/meta** adds:
  - mode;
  - coarse presence (online / offline / closed, with no timestamp, because the shareId alone is enough to read it);
  - `size = coalesce(octet_length(ciphertext), declared_size)`.

  receive.js:43-44 must stop showing every non-active status as "déjà lu".
- **Schema changes** are appended as `ALTER TABLE … ADD COLUMN IF NOT EXISTS`, because schema.sql only contains idempotent CREATEs applied at startup (db.ts:8-11).
  - The 'closed' status needs no DDL, since there is no CHECK constraint.
  - A new UNLOGGED `p2p_conn` table holds presence, with a partial unique index on the sender.
  - Any code that touches it runs after migrate() (server.ts:40).

### Signaling relay
- **Locked decision 4 stands, using the backend branch's naming.**
  - Channel = `p2p_` + the first 32 hex characters of sha256(shareId). This avoids injection and case folding, and keeps the raw shareId out of pg_listening_channels.
  - LISTEN is reference-counted on the single listener client.
  - Messages are relayed in-process when both sockets are on the same instance.
- **NOTIFY delivers in commit order, not issue order.**
  - Serialize each socket's NOTIFYs and put a per-sender `seq` in the envelope `{s,f,seq,to,t,b}`.
  - Payloads must stay under 8000 B: ws `maxPayload` about 7 KiB, envelope cap 7,000 B, trickle ICE.
- **Existing bug to fix in the same change.** The reconnect at db.ts:40-44 runs only once, because pg routes connect errors to the promise and they are swallowed.
  - Replace it with a backoff retry loop that re-LISTENs every channel and emits `resync`.
  - `/api/health` must fail while the listener is down.
- **Message and candidate rules.**
  - Per-role type allowlist: offer only from the sender, answer only from the recipient.
  - Server-only types (peer-ready, turn-creds, claimed, closed) can never be relayed.
  - An SDP must contain exactly one `m=application … webrtc-datachannel`.
  - Candidates are sanitized: host must be `*.local`, srflx and relay must be public unicast, no prflx, and a count cap applies.
  - The sender creates its RTCPeerConnection only after `peer-ready`, so no IP leaves before DKIM verification.
- **Liveness.** The server pings every 25 s and terminates after 2 missed pongs. Pongs come from the browser's network stack, so they prove the connection is alive, not that JS is running.
- **@fastify/websocket 11.3.3**, whose runtime code is identical to 11.3.4. Versions ≤11.3.1 lack the socket-error guard during async upgrade hooks. 11.3.3 reaches a 14-day age on 2026-10-17.
  - Register it before the routes.
  - Wrap every message handler in try/catch (Node 22 crashes on an unhandled rejection).
  - A custom preClose sends 1012 and never closes shares.
  - Turn perMessageDeflate off.
  - Per-IP upgrade limits: sender 20/min, recipient 30/min. That rate-limit applies to the upgrade is inferred from its onRequest hook, so an e2e test must confirm it.
  - Add a per-socket token bucket and a 5 s hello timeout.
- **`ws` is an exact-pinned runtime dependency**, because the backend image prunes devDeps (backend/Dockerfile:7).

### nginx and headers
- **Neither nginx layer passes WebSockets today.**
  - The app nginx 1.27 proxies with HTTP/1.0 and no Upgrade (web/default.conf.template:19-25).
  - The host nginx sends no Upgrade (deploy/nginx-demo.conf:24-40).
- **Both layers get a WS location.**
  - It uses a quoted regex: `"^/api/(shares/[A-Za-z0-9_-]{22}|verifications/[0-9a-f]{32})/signal$"`.
  - Set `proxy_http_version 1.1`, `Upgrade`, and `Connection "upgrade"`.
  - **Re-declare** Host, `X-Forwarded-For $remote_addr` and X-Forwarded-Proto. Defining any proxy_set_header drops the inherited ones, which lets a client-supplied XFF spoof the per-IP limits.
  - proxy_read_timeout 2-5 min.
- **nginx 1.27 has no add_header_inherit**, so a location-level add_header strips the CSP, nosniff and COOP. Use `expires -1` (not add_header) for sw.js and for no-cache on .js/.html.
- **CSP and permissions.**
  - Add `worker-src 'self'` and an explicit templated `wss://` origin to connect-src. This is harmless and covers older WebKit.
  - TURN and STUN are outside CSP.
  - Keep `camera=(), microphone=()`, which keeps mDNS host obfuscation on, and add `display-capture=()`.

### Format and crypto mechanics (apply if D1 = A or B)
- **Cipher.** AES-256-GCM is the only AEAD available in every target browser; WebCrypto ChaCha20 exists only in Chromium M154+.
- **Record size.** Fixed plaintext records of 65,472 B, so a framed record is at most 65,536 B and fits the RFC 8841 64K default. There is no size negotiation; changing the size means a new version byte.
- **Key schedule.**
  - Nonce = 11-byte BE index || final flag.
  - Run key = HKDF-SHA256(K1||K2, salt = 16 B fresh per encryption run, info = `share-v2`||0x00||mode byte||length-prefixed shareId, recipient (trim + lowercase), cleartext header).
  - AAD is empty.
  - The 24 B cleartext header (magic, version, flags, reserved bytes, salt) is authenticated through the HKDF info.
- **Every (re)start of a transfer is a new run with a new salt**, starting at the recipient's next unwritten record.
  - This prevents GCM nonce reuse even if the source File changes.
  - No ciphertext cache or tag-match rule is needed.
  - The salt is generated inside the encoder, and there is no public `encrypt(index)`.
- **Decoder rules.**
  - Fail at EOF if no final record was seen, and on any trailing bytes; both need test vectors.
  - The final record is non-empty unless the payload is empty.
  - A file that is an exact multiple of the record size ends with a full final record.
- **Metadata** stays in the container inside record 0: `u32 len | {v:2,type,name,mime,size} | content`.
- **Not needed:** key commitment, a whole-file hash, or a crypto-imposed size cap (88-bit counter).
- **The contract is a written spec plus JSON vectors**, frozen before Phase 4.

### OSP/1 protocol
- **Transport interface:** `{send→Promise, onFrame, close, channelBinding, maxFrame}`.
  - WebRTC: one negotiated channel `{id:0, ordered, reliable}`, `binaryType='arraybuffer'`.
  - Phase 4: iroh with a u32 BE length prefix and ALPN `onesafe-share/1`, not iroh-blobs.
- **Frames:** `[u8 type][u8 flags][body]`.
  - Control frames (HELLO, CONFIRM, MANIFEST, START, COMPLETE, ABORT) carry JSON.
  - DATA = u32 index + ciphertext, with a FINAL flag.
  - ACK = nextNeeded + creditLimit.
  - Unknown types ≥0x80 are ignored; other unknown types trigger ABORT.
  - The highest common version is chosen and covered by the CONFIRM MAC.
- **Sender backpressure.** Low threshold 1 MiB, high water 4 MiB; Chrome closes the channel if its 16 MiB queue overflows. Check `pc.sctp.maxMessageSize`, which is +Infinity when unlimited and never 0.
- **Receiver credit window** (DataChannel has no receive backpressure). Grant nextNeeded + 256 records (about 16 MiB), and ACK every 16 records after `sink.write()` resolves. ACKs are count-triggered because hidden-tab timers are clamped.
- **Resume.**
  - Tier 1: ICE restart (Chrome and Firefox dcSCTP keep the association).
  - Tier 2: a new PeerConnection, then HELLO{resumeTransferId} and a new run.
  - Give up after 3 attempts or 2 min without progress.
  - ABORT is mirrored over signaling, followed by pc.close().
- **Counters and progress.** u32 record indices, byte counts as JS Numbers. Progress = acked (durably written) records. The direct/relay path comes from getStats.
- **Engine.**
  - Plain ESM with relative imports; the current `/crypto.js` absolute import cannot be resolved by Node.
  - Runs on the main thread in v1.
  - A worker is possible later, since RTCDataChannel is transferable in all engines.

### Recipient and sender I/O
- **Today's paths hold the whole file in memory:** crypto.js:58-63 on the sender, and about 3× the file size in receive.js:146-193.
  - The P2P sender reads `file.slice()` per record.
  - A changed size/lastModified or a NotReadableError triggers ABORT 'file_unreadable'.
- **Save click.** The "Enregistrer {nom} ({taille})" click comes after record 0 is decrypted. The name is encrypted, and Chromium's transient activation lasts only 5 s. No bulk data flows before that click.
- **showSaveFilePicker creates or truncates the target as soon as it resolves.**
  - On failure, call `abort()` and then `handle.remove()` (Chromium 110+).
  - Warn that picking an existing file overwrites it immediately.
- **Service-worker sink rules (if used).**
  - Scope `/dl/` with a random id.
  - Handshake and ack with the active worker before navigating.
  - Response headers: octet-stream, `attachment; filename*=`, nosniff, `CSP: sandbox`.
  - Call `controller.error()` on failure, because iOS ignores Content-Length.
  - Keep-alive every 10 s (Firefox kills an idle SW after 30 s).
  - Use a MessageChannel to `registration.active`.
  - Ship a versioned self-unregister kill switch and an nginx `/dl/` fallback page.
- **Memory fallback caps:** 256 MiB on mobile, 1 GiB on desktop, checked before the DKIM proof. Use octet-stream and revoke object URLs.
- **Pre-proof capability check:** the declared size against the sinks available, with a blocking warning, so a recipient does not spend a proof for nothing.
- **Mobile and iOS details.**
  - Re-acquire Wake Lock on visibilitychange.
  - Tell iOS users that Safari saves downloads to iCloud Drive by default.
  - Detect WKWebView in-app browsers and show "ouvrez dans Safari".

### coturn
- **Image:** `coturn/coturn:4.18.0-r0-alpine`, pinned by digest (at least 4.17.2 is required), `network_mode: host`, non-root, json-file log rotation.
- **Credentials.**
  - Username = `<unix_expiry>:<random hex>`, with no email or shareId.
  - Password = base64 HMAC-SHA1 keyed with **the TURN_SECRET string bytes as-is**.
  - The secret comes from `openssl rand -hex 32`, because the entrypoint evals its arguments.
  - Expiry is checked only on a session's first key lookup, so a short TTL never breaks a long transfer.
- **Config.**
  - `denied-peer-ip` as IP-IP ranges only (CIDR aborts startup), copied from the 2026 hardening guide, including 172.16-31 and 192.168.
  - `no-tcp-relay`, `no-multicast-peers`, quotas, max-bps.
  - **No** bps-capacity.
  - No mobility, cli, acme-redirect, no-cli, no-dtls or simple-log.
  - Do not deny the VPS's own IP, because relay-to-relay needs it. Instead, a uid-scoped nftables rule allows only the relay port range to that IP.
- **TLS (later) terminates in nginx**, with coturn on `no-tls`. The cert is the existing one with `-d turn.example.com` added. iceServers list only our own coturn.
- **Dev setup.**
  - coturn on the compose bridge, publishing 3478 udp/tcp only.
  - `allowed-peer-ip=172.16.0.0-172.31.255.255`.
  - Relay forced on both sides.
  - The TURN URL is the host's LAN IP, because Firefox ignores loopback ICE servers.
- **TURN_SECRET backfill.** It must be added in deploy.py `_ENSURE_ENV`, envfile.ensure_env() and the CI sed step (ci.yml:55-60), because the first two only create files that are missing.

### Tests and CI
- **Unit tests:** `node --test web/test/` in the web-check job, importing web/public/crypto.js directly. This was verified on Node 26.5; add a `web/package.json` with `type:module` if Node 22 needs it. The e2e mirror checks the same JSON vectors; it has already drifted on the lowercase AAD (crypto.js:43 vs e2e.ts:32).
- **Protocol tests:** an in-memory transport with seeded drop, duplicate, delay and disconnect faults. No Node WebRTC peer in Phase 1.
- **e2e.ts:** server side only (create, claim, WS auth negatives with explicit Cookie and Origin, autoPong:false, the NOTIFY cap, shareId case collision, TURN credential scope, spoofed XFF on the WS upgrade through ws://web).
- **Browser tests:** a new `e2e-browser/` package.
  - Playwright 1.64.0 runs on the runner host against localhost:8600.
  - The DKIM proof comes from `docker compose exec -T backend node dist/dev/simulate-reply.js`.
  - mDNS obfuscation is disabled.
  - Files of 50 MB or more are passed by path.
  - Pin `runs-on: ubuntu-24.04`, because the move to 26.04 starts 2026-10-19.

---

## 2. Open decisions (in order)

### D1. Streaming format and convergence
- **Question:** Do we adopt one streaming format, share-v2 as specified above, and when does standard (stored) mode move to it?
- **Options:**
  - **A.** share-v2 for P2P now. Stored mode migrates in a later release (1b), before Phase 4 starts. In 1a the ≤25 MiB fallback upload uses v1 (`share-v1` info, so keys stay separate).
  - **B.** share-v2 for both modes in the first P2P release. This needs a share.format column, a format check before the claim consumes a read, `expires -1` on JS, and the v1 decoder kept for 7 days.
  - **C.** The protocol branch's format, for P2P only: 64 KiB records with a negotiated recordSizeLog2, a separate encrypted manifest blob, and a segmentNonce per restart.
  - **D.** share-v2 for P2P, with stored mode on v1 forever.
- **Recommended: A.**
  - One spec and one set of vectors serve P2P, the fallback and Phase 4.
  - 65,472 B records fit the RFC 8841 64K default; C's 65,558 B frame does not.
  - Moving stored mode later keeps the "stale client burns a one-shot share" risk out of the first release.
- **Depends on:** none.
- **Merges:** crypto standard-mode-v2, critic stream-format-single-owner, OSP per-record crypto.

### D2. Read model
- **Question:** For a P2P share, what counts as a "read", how many reads are allowed, and how many recipient sessions can run at once?
- **Options:**
  - **A.** maxReads fixed at 1, with the select hidden. A read is consumed only when the sender reports "done" after a recipient ack keyed with K1||K2. Each claim needs a fresh DKIM proof, with a cap of 3 claims per share. One recipient session at a time. A failure before "done" never burns the read.
  - **B.** Today's rule: a read = the K2 claim at transfer start. maxReads 1..10, up to 2 concurrent sessions, and the join and resume gates must accept 'exhausted' shares.
  - **C.** A, but with 1..3 sequential reads (the sender keeps the tab open until all are done or presses "Terminer").
- **Recommended: A.**
  - Only the sender tab holds the data, so it is the real enforcement point.
  - Counting at K2 release burns the only read on any network drop and forces "exhausted but resumable" special cases.
  - Re-releasing K2 on each claim is harmless without K1 and the ciphertext.
- **Depends on:** D1 (ack MAC key).
- **Merges:** backend p2p-read-accounting and p2p-max-reads, UX p2p-reads, critic.

### D3. Sender liveness and what kills a share
- **Question:** Which events end a P2P share for good, and how long may the sender's socket be gone abnormally?
- **Options:**
  - **A.** The share becomes CLOSED only on an explicit 'bye' (pagehide, with sendBeacon fallback), on "Arrêter", or on the reload marker.
    - Any other loss (1001, 1005, 1006, ping timeout, a deploy's 1012) means OFFLINE, with a 15-minute grace capped by expires_at. The deadline is persisted in the DB and enforced by purge.
    - The reload marker lives in sessionStorage and holds the shareId plus a separate **cancel-only** token. The server stores its hash; the token can close the share but never authenticate as the sender. On load, the page sends cancel only if the server reports no live sender socket, which protects duplicated tabs.
  - **B.** About 60 s of grace, and a 1001 close is final.
  - **C.** No grace: any socket close kills the share.
- **Recommended: A.**
  - iOS closes sockets when the user switches to Mail, WebKit sends 1001 when a page enters bfcache, and every backend recreation drops all sockets. B and C would kill most mobile shares and every share live during a deploy.
  - A keeps "reload = dead" deterministic without putting the sender secret in storage.
- **Depends on:** none.
- **Merges:** backend sender-offline-grace, security sender-socket-grace, UX presence, critic sender-presence-semantics.

### D4. How P2P is offered, and its validity
- **Question:** How does the sender form offer P2P, and what TTL options does a P2P share get?
- **Options:**
  - **A.** A "Mode d'envoi" choice for files only:
    - "Déposé sur le serveur" is the default up to 25 MiB; "Direct" is the alternative.
    - Above 25 MiB, Direct is selected and locked, with a role=status explanation.
    - Text stays server-only.
    - P2P TTL options are 1, 2, 8 or 24 h, default 2 h, with copy saying "vous devez être en ligne tous les deux".
  - **B.** The same choice, but P2P inherits the 1, 24, 72 and 168 h options.
  - **C.** Automatic only: Direct is used only above 25 MiB. This makes the ≤25 MiB fallback dead code.
- **Recommended: A.**
  - "Optional" P2P and locked decision 5's fallback only make sense if Direct can be chosen for small files.
  - A 72 or 168 h tab-bound share is unreachable in practice, yet it widens version skew and keeps keys in tab memory longer.
- **Depends on:** D3.
- **Merges:** UX p2p-entry, critic p2p-ttl-cap.

### D5. Fallback: same link or a new share (amends the wording of locked 5)
- **Question:** When P2P fails even with TURN and the file is ≤25 MiB, does "Déposer sur le serveur à la place" keep the same link?
- **Options:**
  - **A.** In place.
    - Same shareId, link, K1, K2 and expiry.
    - The sender uploads a v1 stored blob once, through `PUT /api/shares/:id/ciphertext`, authenticated by the sender secret.
    - The share's mode switches to server.
    - The recipient page is told over signaling.
    - A still-unclaimed verified session claims it normally; after a P2P claim, a new proof is needed.
  - **B.** As locked: a new standard share with a new link to send again, and the recipient proves again. No new backend route is needed.
- **Recommended: A, if you accept amending locked decision 5.** Under D2-A, an ICE failure happens before any claim, so the recipient's proof is still valid. B costs a second email and a second proof at the most frustrating moment.
- **Depends on:** D1 (key separation), D2, D4.
- **Merges:** backend fallback-conversion, UX fallback-same-link, critic.

### D6. Recipient sink and truncation posture
- **Question:** On browsers without showSaveFilePicker, where do decrypted bytes go, and may a truncated (but authenticated) file ever appear in Downloads?
- **Options:**
  - **A.** Tiered.
    - Picker + createWritable on desktop Chromium.
    - A same-origin service-worker streaming download on Firefox, Safari, Android Chrome and Brave.
    - A capped memory sink as the last resort.
    - OPFS staging kept only as an iOS contingency.
    - Principle: never present a truncated file as complete. The browser marks the download as failed and the UI says "incomplet".
  - **B.** Nothing visible until the final record verifies: picker on Chromium, OPFS staging elsewhere, no service worker. This needs 2× disk, caps Firefox at min(10% of disk, 10 GiB) without persist(), and leaves plaintext in the browser profile after a crash.
  - **C.** A on Firefox and Android, B on Safari and iOS.
  - **D.** Picker only. Everyone else gets the memory sink (1 GiB desktop, 256 MiB iOS).
- **Recommended: A.**
  - It is the only constant-memory path straight to Downloads outside Chromium.
  - The service worker's risk is contained by the `/dl/` scope, octet-stream responses, CSP sandbox and the kill switch.
  - The iOS service-worker path needs a real-device spike first.
- **Depends on:** none.
- **Merges:** I/O receiver-sink-strategy, crypto pre-final-plaintext-release, critic.

### D7. Size ceiling and how it is proven
- **Question:** What file size does P2P promise, and how is that promise tested?
- **Options:**
  - **A.** A `P2P_MAX_BYTES` env var served through /api/config, default 10 GiB.
    - Enforced by the sender UI and by the recipient, against both the declared size and the size in record 0.
    - Relay cost is bounded by max-bps, with no relay sub-cap.
    - CI: 40 MiB on every PR, 1 GiB nightly with a heap guard.
    - 10 GiB is soaked manually per engine (including TURN-only and forced ICE drops) before `P2P_MODE=on`. Until that passes, the cap is the largest size that did pass.
  - **B.** A hard 2 GiB cap.
  - **C.** No cap: consent plus enforcement only.
  - **D.** A, plus a 2 GiB sub-cap on relayed transfers.
- **Recommended: A.**
  - The cap is a client-side product promise, not a security control, because the server never sees the bytes.
  - 10 GiB is beyond what CI can soak (14 GB runner disk) and above the reported Chromium stalls near 4 GB, so it has to be earned manually.
- **Depends on:** D6.
- **Merges:** I/O p2p-global-cap, OSP p2p-size-ceiling, security p2p-recipient-size-policy, testing large-file-test-sizes, critic.

### D8. Mobile policy
- **Question:** Is P2P available on phones, and on which side?
- **Options:**
  - **A.** Allowed on every platform, with safeguards:
    - Wake Lock;
    - the Web Share sheet offered before mailto;
    - a "revenez sur cette page et gardez-la visible" step;
    - a confirmation showing the ETA for mobile senders above 1 GiB;
    - offline-not-closed semantics from D3.

    Measure the iOS sender-tab discard rate in internal mode, and switch iOS senders to B if it is high.
  - **B.** Mobile recipients allowed, but P2P sending from iOS disabled or behind an explicit warning.
  - **C.** Desktop only: Direct hidden on mobile, and >25 MiB refused there as today.
- **Recommended: A.**
  - Recipients usually open the link from mobile mail and leave the browser only before the transfer.
  - The weak side is the iOS sender, and A measures that before restricting it.
  - Real background transfer belongs to Phase 4 (native app).
- **Depends on:** D3, D6.
- **Merges:** I/O mobile-policy, UX mobile-sender.

### D9. TURN credential issuance and relay budget
- **Question:** When are TURN credentials issued, and how is relay capacity bounded? **Input needed:** which OVH VPS model this is (it sets max-bps).
- **Options:**
  - **A.** Credentials go to both peers only after pairing (an authenticated sender plus a DKIM-verified recipient who has joined).
    - TTL 10-20 min, refreshed over the WS with setConfiguration.
    - coturn max-bps per allocation: 25 Mbit/s on a VPS-1, 50 Mbit/s on a VPS-2.
    - user-quota 12, total-quota 120, no bps-capacity.
    - The backend caps concurrent rooms whose selected candidate pair is 'relay' (4 on a VPS-1, 6 on a VPS-2).
  - **B.** STUN-first escalation: credentials only after 5-8 s without ICE connectivity, then restartIce. The cap counts escalated rooms.
  - **C.** Credentials in every sender socket's welcome frame, TTL about 2 h.
- **Recommended: A.**
  - C hands relay credentials to anonymous senders who have passed no DKIM proof.
  - B adds a timed restartIce path and a delay, worse on mobile Safari, for little gain: a self-sharing abuser can force escalation anyway.
- **Depends on:** D2, D3.
- **Merges:** coturn relay-bandwidth-policy, critic turn-credential-issuance, backend and security TURN items.

### D10. Privacy posture: IP exposure and launch artefacts
- **Question:** Can the peers see each other's IP address, and which privacy artefacts must exist before public launch?
- **Options:**
  - **A.** `iceTransportPolicy 'all'`: direct when possible, and each peer sees the other's public IP only after DKIM verification.
    - An inline notice on both P2P pages.
    - The per-side "Masquer mon adresse IP" toggle (forces relay) deferred to 1b.
    - `P2P_MODE=on` gated on a "Confidentialité / mentions légales" page, log rotation (json-file limits; coturn non-verbose, 7 days) and sign-off from Lunabee's DPO or legal (with a DPIA if Lunabee policy requires one).
  - **B.** A, with the hide-my-IP toggle shipped in 1a.
  - **C.** Relay forced for everyone: no IP is ever disclosed, but every byte crosses the VPS twice.
  - **D.** 'all' with an inline notice only, and no legal page.
- **Recommended: A.**
  - Relay for everyone turns "lift 25 MiB" into "unlimited bytes through our VPS".
  - A user-forced relay bypasses relay accounting before any telemetry exists.
  - An IP address is personal data under GDPR, and the app has no privacy or legal page today.
- **Depends on:** D9.
- **Merges:** coturn ice-ip-exposure, security ice-transport-policy-default and turn-log-retention, critic hide-ip-toggle-timing and privacy-legal-notice.

### D11. TURN/TLS on 443: rollout and validation
- **Question:** How and when does `turns:443` (SNI routing through nginx stream + ssl_preread) reach the shared host nginx? **Input needed** (I cannot SSH):
  - `nginx -V`;
  - `grep -rn 'listen.*443' /etc/nginx`;
  - who owns the other vhosts;
  - `ip addr`.
- **Options:**
  - **A.** Decouple.
    - Ship P2P with stun/turn on 3478 udp and tcp; turns:443 is added later by config.
    - Run the 443 change as a separate infra project. If this nginx serves only sites you control and has the stream modules, move every vhost to `listen 127.0.0.1:8443 ssl proxy_protocol` with a global realip snippet (`set_real_ip_from 127.0.0.1; real_ip_header proxy_protocol; port_in_redirect off`). Otherwise, buy an OVH Additional IPv4 for turn.example.com.
    - Validate with a CI "edge" replica: openssl -servername, `turnutils_uclient -S` given a hostname, WS idle survival, and the spoofed-XFF test through the edge. Then a manual post-deploy smoke test.
  - **B.** Do the 443 migration first, before P2P ships (the locked order).
  - **C.** Use an additional IPv4 from the start and never touch the shared 443.
  - **D.** 3478 only, indefinitely.
- **Recommended: A.**
  - Gating P2P on the riskiest infra change adds no safety.
  - A missed realip snippet makes every client 127.0.0.1. That puts all users in one rate-limit bucket (a self-DoS) and breaks other sites' logs and fail2ban.
- **Depends on:** none.
- **Merges:** coturn nginx-443-rollout, testing edge-tls-ssl-preread-validation, security risk 1.

### D12. Sender accountability and abuse response
- **Question:** Senders are anonymous (README:101) and P2P removes the size limit. Is operator tooling enough, or must P2P senders prove their own mailbox?
- **Options:**
  - **A.** Tooling only:
    - `oss share-close <id>` (status closed, K2 NULLed, NOTIFY, sockets closed);
    - the `P2P_MODE=off` kill switch;
    - an IP/CIDR denylist env var checked on create and on signaling;
    - an abuse contact on both pages.
  - **B.** A, plus a sender DKIM proof before any P2P create. The recipient sees a verified sender, and a sender-domain allowlist becomes possible during the beta.
  - **C.** Rate limits only, as today.
- **Recommended: A.**
  - E2EE content cannot be scanned, so killing a share and denylisting are the only levers.
  - B adds an email round trip to every P2P send and does not stop self-share TURN abuse. Keep it as the escalation path.
- **Depends on:** the rollout flag (a default).

### D13. Release slicing
- **Question:** What ships first?
- **Options:**
  - **A.** Time-boxed spikes first:
    - iOS service-worker download on 18.5 and 26.x;
    - a Safari DataChannel transfer above 100 MB;
    - Firefox and Safari SDP fingerprint parsing;
    - OPFS and service-worker download events under Playwright Firefox/WebKit;
    - the vhost inventory and `nginx -V`;
    - the Linux WebKit RTCPeerConnection probe.

    Then release in steps:
    1. **N:** schema and readers, with the flag off.
    2. **1a:** internal flag, desktop first. Signaling, OSP, share-v2 for P2P, key confirmation, the picker plus the service-worker sink on Firefox and Android, the memory sink elsewhere, TURN on 3478, telemetry.
    3. **1b:** the iOS service-worker sink, turns:443, stored-mode v2, the hide-IP toggle, a WebKit CI job, multi-PeerConnection striping.
  - **B.** Spikes, then a single release containing everything.
  - **C.** No spikes; ship 1a and 1b directly.
- **Recommended: A.**
  - Many recommendations rest on unverified preconditions (iOS service worker, Safari stalls, fingerprint parsing, the 443 plan).
  - A desktop-first internal launch produces the field data that D8, D7 and D10 depend on.
- **Depends on:** D1, D6, D8, D10, D11.

### Defaults I will apply (veto any)
- **Payload scope:** one file per P2P share, no text. MANIFEST still carries `entries[]` of length 1, so multi-file can be added later.
- **No recipient reload-resume in v1.** beforeunload is active during a transfer, and the protocol keeps `START.fromRecord` so resume can be added later.
- **Key confirmation bound to the DTLS fingerprints**, as in D1. This strengthens locked decision 2: even a server acting as MITM never receives ciphertext. It changes the threat-model statement.
- **Feature flag `P2P_MODE=off|internal|on`**, enforced server-side on create and on the WS upgrade, and exposed through `GET /api/config`.
  - 'internal' requires a beta code checked by the server.
  - Kill switches: the flag set to off, an empty TURN_URLS (STUN only), and the service-worker self-unregister.
- **Expand then contract.** Release N adds schema and readers with creation off. Never roll back below N while P2P rows exist.
  - Record the git SHA as an image label and in `/api/health`.
  - `oss deploy` refuses a dirty tree unless a `--force` override is given.
- **Signaling envelope versioned `{sig, build}`.** The server supports the current and previous version for at least the maximum P2P TTL, and logs build ids.
- **Observability.**
  - A `p2p_transfer` outcome table with no IPs, emails or file names, purged after 30 days.
  - `oss p2p-stats`.
  - `/api/health` checks the LISTEN listener.
  - prod-status adds a STUN UDP check on 3478 (and a TLS/SNI check on 443 once D11 lands).
- **TURN session revocation:** accept the bounded risk (quotas, max-bps, monitoring); restarting coturn is the manual kill. A CLI-based admin kill is added only if abuse is observed.
- **CI matrix.**
  - PR: Chromium to Chromium, plus one Chromium to Firefox test.
  - Nightly: all Chromium/Firefox pairs and the 1 GiB transfer.
  - Weekly: WebKit, on Linux if the probe passes, otherwise macos-latest.
  - A manual iOS and Android device checklist for each release.
- **Test hooks:** tests wrap platform APIs from addInitScript (relay forcing, tamper, teardown, OPFS picker stub), so no test code ships. If one hook is unavoidable: a plain-object `globalThis.__ONESAFE_TEST__` check plus a CI grep guard.
- **Recipient consent and enforcement.**
  - The authenticated name and size are shown, and an explicit click is required before the first write.
  - Abort on an index ≥ N, an oversized record, a total above the declared size, or a missing final record.
- **Sender UX.**
  - Wake Lock while visible.
  - beforeunload while a share is active.
  - 'bye' sent on pagehide.
  - Title and favicon change while hidden; opt-in sound and notification.
  - Web Share offered before mailto on mobile.
  - One active P2P share per tab, plus "Arrêter le partage".
  - Verification attempts shown live, since email is disabled in prod.
- **Accessibility.**
  - role=status regions, including #created-warning.
  - Focus management on each section change.
  - prefers-reduced-motion for the spinner.
  - A `<progress>` element with text.
  - "Recommencer la vérification" offered before the window expires.

---

## 3. Key facts

- **Claim behavior today.** Claim commits the read (and on the last read NULLs ciphertext, iv and k2) before building the response; `Buffer.from(s.iv)` then throws on a v2 NULL iv. A P2P row gets 410 with the verification consumed. **Old code therefore destroys data on rollback.** (verifications.ts:148-192)
- 'verified' verifications never expire on the server; only the browser's cookie maxAge limits them. (verifications.ts:22-26,150; purge.ts:19-21)
- **Senders are anonymous** (unverified email, 30 shares/hour/IP). There is no privacy or legal page, outgoing email is disabled in prod, `oss deploy` ships uncommitted files and records no SHA, and no staging exists. (README.md:101,120; shares.ts:50; deploy.py; docker-compose.prod.yml:32)
- **Message size limits.** Chromium advertises max-message-size 262144. When the remote omits the attribute, maxMessageSize = 65536, and sending 65,537 B throws TypeError (verified in Chromium 152). **[FACTCHECK: changed]** This is why records are 65,472 B. (RFC 8841 §6.1; local probe)
- `RTCSctpTransport.maxMessageSize` is +Infinity when unlimited, never 0. **[FACTCHECK: corrected]** (W3C webrtc §6.1.1.2)
- libwebrtc caps unsent data at 16 MiB per stream, and overflow closes the channel. A DataChannel gives the receiver no backpressure. Firefox uses a 64 MiB queue. (webrtc.googlesource sctp_data_channel.cc; DataChannelDcSctp.cpp)
- **Crypto is not the bottleneck.** WebCrypto AES-GCM on 64 KiB records runs at about 2.5 GB/s (Chromium 152), while WAN DataChannel throughput is roughly 7-60 MB/s (6.8 MiB/s at 20 ms RTT in a June 2026 report). Firefox, Safari and mobile were not measured. (local bench; discuss-webrtc 2026)
- WebCrypto ChaCha20-Poly1305 shipped only in Chromium (M154; listed in the Edge 155 notes), so AES-GCM is the only cross-browser AEAD. **[FACTCHECK: changed]** (blink-dev Intent to Ship; Edge 155 notes)
- **showSaveFilePicker** exists only in Chromium (desktop 86+, Android 132+; Brave gates it behind a flag). It creates or truncates the target when it resolves; the .crswap file is purged on abort or a renderer crash. **[FACTCHECK: corrected]** ("abort leaves nothing" was wrong.) (Chromium file_system_access_manager_impl.cc; fs.spec.whatwg.org)
- **WebKit service-worker downloads have regressed repeatedly:**
  - 202142 (fixed 2021);
  - 286060 (fixed in trunk 2025-03, probably shipped in 18.5);
  - 298321 (fixed 2025-09);
  - 258412 (still open: iOS ignores Content-Length).

  Firefox killed idle service workers after about 30 s. **[FACTCHECK: shipping releases not stated in the bugs]** (bugs.webkit.org; w3c/ServiceWorker#882)
- OPFS `createSyncAccessHandle` works from Safari 15.2 and `createWritable` from Safari 26. Firefox's best-effort quota is min(10% of disk, 10 GiB). (MDN BCD; MDN storage quotas)
- **iOS limits.** iOS kills WebContent processes at roughly 1.5-2 GB; Apple gives no numbers. **[FACTCHECK: weakened]** iOS suspends WebRTC and WebSockets when Safari goes to the background, per developer reports only. **[FACTCHECK: no Apple statement for Safari]** (WebKit 227636; Apple forums 774239/823061)
- Mobile Safari restricts ICE candidates without camera/mic permission, and one developer reported Safari stalls at a few MB and Chromium stalls above ~4 GB. **[FACTCHECK: single unconfirmed report]** (W3C public-webrtc 2025Nov/0021-0024)
- RTCDataChannel can be transferred to a dedicated worker in Chrome 130+, Safari 15+ and Firefox 144+. **[FACTCHECK: corrected]** (caniuse; probe)
- **coturn TURN REST credentials** are checked for expiry only on a session's first key lookup, and REST credentials do not cap allocation lifetime. **[FACTCHECK: resolved from 4.18.0 source]** (userdb.c; ns_turn_server.c)
- **coturn ACL and PROXY protocol facts:**
  - denied/allowed-peer-ip accept IP-IP ranges only; CIDR aborts startup (4.11.0+).
  - RFC1918 and Docker ranges are not denied by default.
  - `tcp-proxy-port` accepts PROXY v1 and v2, and replaces the plain TCP listener.

  **[FACTCHECK: the security branch's "CIDR" and "v2 only" advice was wrong]** (coturn 4.18.0 source)
- **coturn version floor 4.17.2** (CVEs up to 4.17.0 plus a UDP TTL regression); 4.18.0 is current. `bps-capacity` reserves max-bps per allocation, which causes spurious 486 errors. **[FACTCHECK: version floor raised]** (GitHub advisories; netengine.c)
- **nginx gotchas:**
  - nginx 1.27 defaults to HTTP/1.0 upstream and has no add_header_inherit.
  - Defining any proxy_set_header drops the inherited headers.
  - A regex containing `}` must be quoted.

  (nginx docs; web/Dockerfile:1)
- **Moving 443 to an ssl_preread stream** requires moving every http vhost on that IP behind it; without proxy_protocol plus realip, every client appears as 127.0.0.1. That other vhosts share 443 is inferred from the "Purely additive" comment. **[FACTCHECK: inference, not verified on the VPS]** (deploy conf:1-2,14-15)
- Browser SNI on `turns:` was established from Chromium and Firefox source only. **[FACTCHECK: Safari not verified]**
- **NOTIFY and the listener.** Postgres NOTIFY payloads must be under 8000 B and are delivered in commit order. The listener reconnect in db.ts runs only once (pg 8.23.1). (PG16 docs; db.ts:40-44)
- **Tab lifecycle.**
  - Chrome 149 closes WebSockets when a page enters bfcache (close code undocumented).
  - Intensive throttling and Energy Saver freezing exempt only pages with an open RTCDataChannel or a live track.
  - WS pongs do not prove that JS is running.

  (Chrome blogs; RFC 6455)
- Firefox ignores loopback STUN/TURN servers by default. Docker Desktop host networking is opt-in and requires sign-in. (Firefox all.js:296; docs.docker.com)
- Fetch request-body streaming works only in Chromium over HTTP/2+, and the vhost has no http2, so a v2 stored upload must post an assembled Blob. **[FACTCHECK: added]** (Chrome docs; deploy conf:14-15)
- **Playwright limits.** Playwright's Linux WebKit had no RTCPeerConnection in 1.44 (2024); its status in 1.64 is unverified. setInputFiles rejects buffers of 50 MB or more. **[FACTCHECK: 2024 only]** (playwright #31016/#2973; elementHandle.ts)
- The e2e crypto mirror has already drifted from crypto.js: it skips the AAD trim/lowercase. (crypto.js:43; e2e.ts:32)

---

## 4. Top risks

1. **Stale or old code destroys shares.**
   - A rollback below release N spends reads and then fails.
   - A cached receive.js (there is no Cache-Control) mislabels 'closed' as "déjà lu", and after stored-mode v2 can burn one-shot shares.
   - Mitigation: expand/contract, `expires -1` on JS, a format check before the read is consumed.
2. **The shared-443 migration collapses client IPs to 127.0.0.1.** That puts every user in one rate-limit bucket (a self-DoS) and breaks other vhosts' logs and fail2ban. The host nginx may also lack the stream modules, and CI never exercises the host layer.
3. **WS locations that forget to re-declare XFF** let a client spoof the per-IP limits on signaling (proxy_set_header inheritance).
4. **iOS fragility.**
   - Service-worker download regressions.
   - WebRTC and WebSocket suspension on backgrounding.
   - A discarded sender tab kills the share.
   - Reported Safari stalls.
   - There is no automated iOS coverage.
5. **TURN abuse by self-sharing** (anonymous sender plus their own mailbox). Allocations outlive their credentials, and OVH may flag the outbound UDP. These are bounded only by quotas, max-bps, caps and monitoring.
6. **SSRF into Docker bridges and loopback** from host-network coturn if the ACL regresses: a CIDR typo aborts startup, or a range is missed. CI deny tests (including ::ffff:-mapped addresses) and no-tcp-relay are mandatory.
7. **Version skew.** Sender tabs run JS for hours and cannot reload without killing the share. Without envelope versioning, the first deploy after launch breaks live shares.
8. **Sink edge cases.** A partial but authenticated file can land in Downloads or iCloud Drive. The picker leaves a 0-byte file or destroys a file the user chose to overwrite. The UI must flag incomplete files explicitly.
9. **GCM nonce reuse** if any implementation re-encrypts under the same run key. Only the per-run salt generated inside the encoder, with no public `encrypt(index)`, prevents it.
10. **Receiver memory grows without bound** if a slow sink runs without the credit window.
11. **Throughput expectations.** WAN transfers may run at single-digit MiB/s; TURN/TLS stacks TCP on top of SCTP and is slower; Chromium stalls above 4 GB have been reported. The UI needs rate, ETA and the path type.
12. **A silent LISTEN listener death** kills SSE and signaling while `/api/health` stays green.
13. **Privacy debt.** Request logs contain nonces, shareIds and IPs without rotation; peers disclose their IPs to each other; there is no legal page.
14. **Branch conflicts leaking into code:** three stream formats, two sink APIs, two coturn ACL syntaxes. Each spec needs one owner, plus shared vectors.

---

## 5. Code touchpoints

**backend/src/routes/verifications.ts**
- :20-29 and :150: server-side deadline for 'verified'.
- :41-54: reuse loadOwnedVerification for WS preValidation, adding the Origin and deadline checks.
- :80-86: P2P cookie maxAge slack; re-set the cookie on claim.
- :145-196: P2P claim branch before the :157 guard, with:
  - no body and no X-Share-Iv;
  - a live-sender check;
  - the claim cap;
  - read counting per D2;
  - NOTIFY 'claimed'.

  For stored v2 later: a format check before the read is consumed, X-Share-Format, and X-Share-Iv for v1 only.
- Emit pending, rejected and verified events to the sender socket (alongside backend/src/inbound/verify.ts:84-88).

**backend/src/routes/shares.ts**
- :15-24: CreateMeta gains mode, declared_size and (later) format.
- :50-92: bodyless P2P create, gated by P2P_MODE, the TTL options and the denylist. Generates the sender secret and cancel token and stores their hashes.
- :102-120: /meta returns mode, coarse presence, the coalesced size and the 'closed' status.
- New `GET /api/config` (mode, max bytes, TTL options).
- New `PUT /api/shares/:id/ciphertext` with an explicit bodyLimit (only if D5 = A).

**backend/src/routes/signal.ts (new)**
- Sender and recipient WS routes; Origin check; hello authentication; role stamping; type allowlist; size and SDP/candidate sanitization; per-socket limits with try/catch; presence; TURN issuance per D9; 4xxx close codes; cancel-token handling; outcome reports.

**backend/src/turn.ts (new; or backend/src/crypto.ts)**
- REST credentials: HMAC-SHA1 keyed with the secret string as-is.

**backend/src/db.ts:28-53**
- Backoff reconnect; per-share ref-counted LISTEN; re-LISTEN and resync on reconnect; per-socket serialized notifyRoom.

**backend/src/server.ts**
- :14: logger redaction of signaling URLs.
- :28-35: health checks the listener and reports the SHA.
- Before :36: register @fastify/websocket 11.3.3 and signal routes.
- After :40: presence heartbeat.
- :48-55: preClose sends 1012 and never closes shares.

**backend/src/schema.sql**
- Appended ALTERs:
  - share: mode, declared_size, sender_secret_hash, cancel_token_hash, sender_left_at, (later) format;
  - verification: joined_at, claimed_at, transfer_done_at.
- New UNLOGGED p2p_conn table.
- New p2p_transfer outcome table.
- Document 'closed' in the status comment.

**backend/src/purge.ts:6-30**
- Grace-based closing of P2P shares; expiry of 'verified' rows; stale p2p_conn cleanup; NOTIFY on close; mode-specific email text; 30-day purge of outcome stats.

**backend/src/config.ts:18-46**
- P2P_MODE, beta code, P2P_MAX_BYTES, P2P TTL options, grace, WS limits, cookie slack, TURN secret/URLs/TTL, relay room cap, IP denylist. Update the overhead comment at :38-40.

**backend/package.json**
- Exact pins for @fastify/websocket 11.3.3 and ws; @types/ws as a devDependency; wire up or remove the dead `test` script (:13).

**backend/src/dev/e2e.ts**
- New P2P server tests per section 1; WS through ws://web; spoofed XFF on the upgrade; vectors checked against the mirror (:15-56).

**web/public/crypto.js**
- share-v2 encoder and decoder (internal salt, push/end, rejects trailing data), the confirm-key derivation and record-0 container. Keep v1 for stored mode, and use relative imports.

**web/public/create.js**
- :22-33 and :70: mode-aware 25 MiB checks; the mode radio auto-locks above 25 MiB.
- :61-123: P2P submit flow:
  - keep the File reference despite `form.reset()` at :102;
  - memory-only secret, cancel-token marker;
  - Wake Lock and AudioContext set up before the first await;
  - beforeunload and pagehide 'bye';
  - WS reconnect within the grace period.
- On load: reload-marker check.
- :116: Web Share before mailto.
- :131-136: new-share handler while a P2P share is active.

**web/public/receive.js**
- :4-5: focus management.
- :38-56: P2P intro (mode, presence polling, capability check).
- :43-44: 'closed' status.
- :146-193: P2P path (join, claim, CONFIRM, record 0, "Enregistrer", sink, progress, abort handling).
- :185: keep K1 until "done".

**web/public/p2p/osp.js, pipe-webrtc.js, sinks.js, sw.js, attention.js (new)**
- osp.js: the OSP engine.
- pipe-webrtc.js: the WebRTC adapter (fingerprint binding, Infinity handling, ICE restart, PeerConnection rebuild, getStats).
- sinks.js: picker, service-worker and memory sinks, with Android and WKWebView detection.
- sw.js: the `/dl/` worker.
- attention.js: title, favicon, sound, notification and Wake Lock helpers.

**web/public/index.html, s.html, app.css; new privacy/legal page**
- index.html: mode radio and label (:26), the P2P TTL options (:44-48), the reads select hidden (:51-58), and the status card with Arrêter (:65-73).
- s.html: mode and presence rows plus the new sections (waiting for sender, connecting, ready to save, transferring, done, incomplete).
- app.css: reduced motion and the progress bar.

**web/test/*.test.mjs, web/test/vectors/share-v2.json (new); web/package.json if Node 22 needs it**

**web/default.conf.template**
- :13: CSP adds worker-src 'self' and a templated wss origin; Permissions-Policy adds display-capture=().
- :19-25: WS location with the headers re-declared.
- :31-33: `location = /sw.js { expires -1; }`, a `/dl/` fallback, and `expires -1` for .js/.html.

**web/Dockerfile:1**
- Keep nginx 1.27 and the expires-based config (or bump to 1.29.3+ for add_header_inherit).

**deploy/**
- nginx-demo.conf:
  - :7: add turn.example.com to the port-80 server_name;
  - :14-15: listener move (if D11 = A);
  - :24-40: WS location.
- New files: nginx-stream-443.conf, nginx-realip-proxy-protocol.conf, turnserver.prod.conf (IP-IP ranges), turnserver.dev.conf, nftables-coturn.nft.

**docker-compose.prod.yml**
- `turn` service.
- TURN env on the backend (:27-37).
- Logging limits for all services.
- SHA image label.

**docker-compose.yml and .env.example**
- Dev `turn` service and TURN_SECRET, TURN_PUBLIC_HOST and TURN_URLS (the dev URL must use the LAN IP).

**.github/workflows/ci.yml and nightly.yml (new)**
- ci.yml:28-36: `node --test web/test/`; the syntax glob must recurse into p2p/.
- ci.yml:50-70: pin ubuntu-24.04, TURN_SECRET in the sed step, coturn tests, the Playwright PR suite, report artifacts.
- nightly.yml (new): 1 GiB, Firefox pairs, ICE restart over 30 s, WS idle over 60 s, weekly WebKit, and the edge replica.

**e2e-browser/ (new)**
- Playwright package, config with WebRTC flags, specs, helpers (keystream file, simulate-reply, API wrappers, frame audit, CSP collector, OPFS stub).

**local-dev/oss/src/oss/**
- deploy.py: env backfill, SHA recording, dirty-tree guard.
- envfile.py:29-44: backfill.
- prod_status.py:21-34: STUN and TLS/SNI checks.
- doctor.py:21-27: port 3478.
- compose.py:16-21: `turn` service.
- shares.py:36-39: mode column.
- New actions: share_close, p2p_stats, test_browser, test_unit.

**README.md**
- :65-81: share-v2 format.
- :42-55: tests.
- :104-122: deploy (coturn, 443, firewall, nftables, rollback rule).
- Privacy/abuse contact.