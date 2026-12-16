# oneSafe Share

Send a sensitive text or file to an e-mail address that **only the owner of that mailbox** can open. No password,
no second channel: the recipient proves who they are by **sending** an e-mail from their mailbox, which their
provider signs with DKIM. The server checks the signature, then releases the second half of the key.

On the running service, the "Pourquoi c'est sûr" page (`/securite`) shows the build it runs and the sha256 of
every script and page it serves, so anyone can compare them with this repository.

Two modes:

- **Server**: up to 25 MB. The browser encrypts the content and uploads the ciphertext.
- **Direct**: peer to peer over WebRTC, no size limit. Sender and recipient must be online at the same time.

```
web (nginx, static + WebCrypto) ──/api──▶ backend (Node 22 + Fastify + mailauth) ──▶ postgres
                                            ▲ SMTP :2525 (MX of the verify. domain)
                                            └─ POST /inbound/email (HMAC webhook)

Direct mode: browser ◀══ WebRTC DataChannel (share-v2 encrypted) ══▶ browser
             signaling: WebSocket /api/…/signal; STUN / TURN: coturn :3478
```

## How it stays private

- The link is `/s/<shareId>#<K1>`. K1 lives in the URL fragment and never reaches the server.
- The server keeps K2, wrapped at rest, and hands it out only after a valid DKIM proof from the exact recipient
  address.
- The content key is `HKDF-SHA256(K1 ‖ K2, …)`. Encryption is AES-256-GCM in records of 65,472 bytes, so
  truncation, reordering and extra data are detected.
- One read: the server deletes the ciphertext and K2 once the recipient acknowledges decryption.

The exact byte format, the transfer protocol, the REST API and the test vectors are in [`protocol/`](protocol/). What
the server learns, what one read means and which attackers are covered: [`protocol/THREAT_MODEL.md`](protocol/THREAT_MODEL.md).

## Quick start (local)

Requirements: Docker with Compose, Python 3.11+, Node 22+ (only for unit tests).

```bash
./local-dev/install-oss.sh --link   # installs the `oss` CLI (venv + ~/.local/bin/oss)
oss setup                           # creates .env with fresh secrets, checks tools, builds
oss up                              # starts db, mail, backend, turn, web
oss                                 # interactive menu
```

| URL | |
|---|---|
| http://localhost:8600 | Web app |
| http://localhost:8625 | Mailpit (notifications sent to the sender) |
| smtp://localhost:2525 | Inbound proofs (`verify+<nonce>@verify.onesafe.test`) |

In development, `DEV_DNS_ZONE=true` serves a fake `*.test` DNS zone with a DKIM key generated at startup, so the
whole verification runs for real. `oss reply` sends a proof e-mail (valid, forged From, tampered body, replay…).
**Never set `DEV_DNS_ZONE=true` on a public server**: it lets anyone forge a proof.

Tests:

```bash
oss test            # acceptance tests against the stack
oss test-unit       # crypto and P2P engine unit tests (node --test)
oss test-browser    # Playwright browser tests (e2e-browser/)
```

The full developer guide, in French, is [`README.fr.md`](README.fr.md).

## Layout

| Path | |
|---|---|
| `backend/` | Fastify API, DKIM verification, inbound SMTP, signaling |
| `web/` | Static pages and the browser crypto (`web/public/crypto.js`) |
| `deploy/` | nginx, coturn and firewall configuration of the running instance |
| `e2e-browser/` | Playwright tests |
| `local-dev/` | the `oss` CLI |
| `protocol/` | protocol specification and test vectors |

Source comments refer to `oneSafe6_common/share-protocol/…`: that folder is `protocol/` here, with the design
decisions in `protocol/decisions/`. Some comments also mention internal task notes under `.docs/onesafe-share/`,
which are not published.

## About this repository

This repository is a mirror. Lunabee Studio develops oneSafe Share in a private repository, and every production
deploy publishes the deployed code here as one commit, tagged `deploy-<build>`. `<build>` is the 12-character build
shown on `/securite`, so the tag of the running build points at its exact source. Files are published byte for
byte: the sha256 of each `.js` and `.html` file under `web/public/` matches the manifest the running instance
serves at `/hashes.json`. To recompute its aggregate on a checkout of the tag:

```bash
cd web/public && find . -type f \( -name '*.js' -o -name '*.html' \) | sed 's|^\./||' \
  | LC_ALL=C sort | xargs sha256sum | sha256sum
```

Issues are welcome. Pull requests are read, and accepted changes are applied upstream, then come back here with the
next deploy.

## License

Apache License 2.0, see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
