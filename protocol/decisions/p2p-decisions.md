# P2P mode — locked decisions (grill-me, 2026-10-13)

Feature: optional peer-to-peer transfer mode; when used, the 25 MiB limit is lifted.
Research backing every recommendation: [p2p-research.md](p2p-research.md).

> **Superseded (2026-10-14, product decision): no gate.** There is no `P2P_MODE` (`off`/`internal`/`on`), no beta
> code and no per-platform app flag (`APP_*_MODE`, 503 `app_disabled`) any more: Direct mode and native app access
> are always on. Operator kill switches: `P2P_IP_DENYLIST`, `oss share-close <id>`, empty `TURN_URLS` (STUN only),
> or taking the service down. Mentions of those flags below are historical.
>
> **Superseded (2026-10-19, product decision, SPEC r5 §20): Direct also carries text.** Decision 11's "Text = server
> only" no longer holds: "Mode d'envoi" is offered for text too (Serveur default, Direct selectable), and Direct
> carries `text` and `item` containers, which the recipient keeps in a bounded memory sink (≤ 25 MiB) without the
> "Enregistrer" click. Files are unchanged.

## Locked

| # | Topic | Decision |
|---|---|---|
| 1 | Transport | Phase 1 = WebRTC DataChannel browser↔browser. Phase 4 later = native OneSafe app peer (QUIC/iroh-style). Transfer protocol (OSP/1) is transport-agnostic. |
| 2 | Key gate | K2 stays on server, released by the existing cookie-bound `claim`. Two independent checks: signaling join gated on DKIM-verified session + claim. Ciphertext flows P2P only. Future hardening (phase 4): sender verifies the DKIM proof itself. |
| 3 | Sender lifecycle | Share bound to the sender tab. Recipient's 10-min verification window; transfer starts as soon as sender is online within it. |
| 4 | Signaling | WebSocket (`@fastify/websocket`), relayed across instances via Postgres NOTIFY per-share channel. Presence = sender socket. Both nginx layers get Upgrade headers (re-declare XFF). |
| 5 | NAT traversal | Self-hosted coturn on the VPS. Ephemeral TURN REST credentials. Fallback "upload to server instead" when P2P fails and file ≤ 25 MiB. |
| 6 | Crypto format | `share-v2` streaming AEAD (AES-256-GCM, 65,472 B records, nonce = index ‖ final flag, fresh 16 B salt per run, metadata in record 0) for **both** modes. v1 removed (nothing public); existing prod shares purged at deploy. Spec + JSON vectors frozen before phase 4. |
| 7 | Read model (P2P) | One read, counted on confirmed delivery: recipient ack (MAC keyed from K1‖K2) → sender "done". Max 3 claims/share, each with a fresh DKIM proof. One recipient session at a time. Failure before "done" does not burn the read. |
| 8 | maxReads | Always 1, both modes. Selector, `MAX_READS` config and validation removed. |
| 9 | Sender liveness | CLOSED only on explicit `bye` (pagehide + sendBeacon), "Arrêter", or reload marker (sessionStorage cancel-only token, hash on server, used only if no live sender socket). Any other socket loss = OFFLINE, 15-min grace capped by `expires_at`, persisted + enforced by purge. |
| 10 | Read model (server) | Aligned on P2P: `claim` releases ciphertext + K2 without consuming the read; read counted on recipient ack (MAC K1‖K2); without ack, ciphertext + K2 deleted 10 min after claim. Max 3 claims. |
| 11 | Entry UX + TTL | "Mode d'envoi" for files only: "Serveur" default ≤ 25 MiB, "Direct" selectable; > 25 MiB → Direct locked. Text = server only. P2P TTL 1/2/8/24 h, default 2 h. |
| 12 | Fallback | In place: same shareId/link/K1/K2/expiry; sender uploads v2 blob via `PUT /api/shares/:id/ciphertext` (sender secret, ≤ 25 MiB); share switches to server mode; recipient's verified session claims normally (no new proof). |
| 13 | Recipient sink | Tiered: Chromium `showSaveFilePicker` → same-origin service worker under `/dl/<id>` (octet-stream, `CSP: sandbox`, kill switch) on Firefox/Safari/Android/Brave → memory sink capped 1 GiB desktop / 256 MiB mobile, checked before the proof. An incomplete file is never presented as complete. |
| 14 | Size cap | None in P2P. Recipient enforces declared size + authenticated size in record 0. UI shows rate + ETA, promises no max. CI 40 MiB/PR, 1 GiB nightly; multi-GB manual. |
| 15 | Mobile | Allowed everywhere: Wake Lock, Web Share before mailto, "revenez sur cette page" step, ETA confirm > 1 GiB for mobile senders. Measure iOS sender-tab discard rate during internal phase; restrict iOS senders if high. |
| 16 | TURN creds + budget | Credentials only after pairing (authenticated sender + DKIM-verified recipient joined), TTL 10–20 min refreshed over WS. Env-configurable: `TURN_MAX_BPS` (default 25M), `user-quota 12`, `total-quota 120`, `P2P_MAX_RELAY_ROOMS` (default 4). |
| 17 | Privacy | `iceTransportPolicy: 'all'`; IPs exposed only post-DKIM (sender creates RTCPeerConnection on `peer-ready`). Notice on both P2P pages. "Masquer mon IP" (force relay) in 1b. `P2P_MODE=on` gated on legal/privacy page, log rotation, DPO sign-off (+ DPIA if required). |
| 18 | TURN/TLS 443 | Decoupled. P2P ships with STUN/TURN on 3478 udp/tcp. `turns:443` is a separate infra project (all-vhost move behind `stream`+`ssl_preread`+`proxy_protocol` with realip, or an additional IPv4), added by config only. CI edge replica + manual smoke. |
| 19 | Abuse | Operator tooling: `oss share-close <id>`, `P2P_MODE=off\|internal\|on`, IP/CIDR denylist (create + signaling), abuse contact on both pages. Sender DKIM proof kept as escalation. |
| 20 | Release slicing | No spikes. 1a (internal, desktop first) then 1b. iOS/Safari risks validated by manual testing during 1a; memory sink keeps iOS working up to 256 MiB meanwhile. |

## Release content

- **1a (`P2P_MODE=internal`, beta code)**: share-v2 both modes, one-read + ack model, signaling (WS + NOTIFY), OSP/1, key confirmation bound to DTLS fingerprints, Chromium picker + SW sink (Firefox/Android) + memory sink, TURN on 3478, fallback in place, telemetry, operator tooling, bug fixes below.
- **1b**: iOS SW sink, "Masquer mon IP", WebKit CI job, legal page + DPO sign-off → `P2P_MODE=on`.
- **Separate infra project**: TURN/TLS on 443.

## Defaults (apply unless vetoed)

- One file per P2P share (MANIFEST `entries[]` length 1 → multi-file possible later).
- No recipient reload-resume in v1; `beforeunload` during transfer; protocol keeps `START.fromRecord`.
- Key confirmation bound to both DTLS fingerprints → a MITM server never receives ciphertext.
- Feature flag `P2P_MODE=off|internal|on` enforced server-side (create + WS upgrade), exposed by `GET /api/config`; `internal` requires a server-checked beta code. Kill switches: flag off, empty `TURN_URLS`, SW self-unregister.
- Git SHA recorded as image label + in `/api/health`; `oss deploy` refuses a dirty tree without `--force`.
- Signaling envelope versioned `{sig, build}`; server accepts current + previous for ≥ max P2P TTL (24 h).
- Observability: `p2p_transfer` outcome table (no IP/email/filename, 30-day purge), `oss p2p-stats`, `/api/health` checks the LISTEN listener, `oss prod-status` checks STUN on 3478.
- TURN session revocation: bounded risk accepted (quotas, max-bps); coturn restart = manual kill.
- CI: PR = Chromium↔Chromium + one Chromium↔Firefox; nightly = all Chromium/Firefox pairs + 1 GiB; weekly = WebKit. Manual iOS/Android checklist per release.
- Test hooks injected via Playwright `addInitScript`; no test code shipped.
- Recipient: authenticated name + size shown, explicit "Enregistrer" click before first write; abort on index ≥ N, oversized record, total > declared, missing final record.
- Sender UX: Wake Lock, `beforeunload`, `bye` on pagehide, title/favicon change when hidden, opt-in sound/notification, one active P2P share per tab + "Arrêter", live verification attempts shown (outgoing mail disabled in prod).
- Accessibility: `role=status` regions, focus management per section, `prefers-reduced-motion`, `<progress>` + text.

## Bugs fixed in the same change

- `db.ts:40-44` LISTEN reconnect runs only once → backoff loop, re-LISTEN, `resync`; `/api/health` fails while listener down.
- 'verified' verifications never expire server-side → server deadline checked on WS join + claim, enforced by purge.
- `claim` on a NULL-ciphertext share → 410 + consumed verification; `Buffer.from(s.iv)` throws on NULL iv → P2P claim branch.
- e2e crypto mirror skips AAD trim/lowercase (`crypto.js:43` vs `e2e.ts:32`) → shared JSON vectors.

## Open inputs (before launch)

- OVH VPS model → tune `TURN_MAX_BPS`, `P2P_MAX_RELAY_ROOMS`.
- Host nginx inventory (other vhosts, `stream` modules, IPs) → prerequisite for the 443 project.
