# oneSafe Share threat model

What oneSafe Share protects, against whom, and what it does not protect. The byte format and the protocol are in
[`SPEC.md`](SPEC.md); the design decisions behind them are in [`decisions/`](decisions/).

## What is protected

The content of a share: a text, a file, or a oneSafe item. It must be readable only by whoever controls the
recipient's mailbox **and** holds the link.

## The two halves of the key

| Half | Where it lives | Who can get it |
|---|---|---|
| **K1** (32 bytes) | The URL fragment: `https://<host>/s/<shareId>#<K1>`. Browsers never send a fragment to the server; the apps keep it on the device. | Anyone the sender gives the link to, and anyone who sees the channel the link travels on. |
| **K2** (32 bytes) | On the server, wrapped at rest with the server key (`ONESAFE_KEK`). | Released once, to the session that proved control of the recipient address. |

The content key is derived from `K1 ‖ K2` with HKDF-SHA256 and bound to the share id, the normalized recipient
address and the mode. Content is encrypted with AES-256-GCM in fixed-size records, so truncation, reordering and
appended data are detected.

### The proof

The recipient proves control of the mailbox by **sending** a mail with a one-time code to the service. The service
accepts it only when:

- the mail carries a valid DKIM signature aligned with the `From` domain (strict alignment);
- the `From` address is exactly the recipient address;
- the code is fresh (20-minute window), unused, and the `Message-ID` was never seen before.

A DNS or provider failure keeps the proof pending: it never burns the code.

## What the server learns

| Data | Kept | Notes |
|---|---|---|
| Recipient address | Until the share is deleted (7 days after it closes) | Needed for the proof and for the sender notification. |
| Sender address and name | Same | Optional. Used only to notify the sender. |
| Ciphertext (server mode) | Until read, expiry or deletion | Never the plaintext. Deleted as soon as the recipient acknowledges decryption. |
| K2, wrapped | Same | Destroyed with the ciphertext. |
| Content size | Same | Known to the server (the ciphertext length gives it away anyway). Before the proof, a link holder sees it in server mode only rounded up to 64 KiB, and not at all under 64 KiB, so a short secret's length does not leak; in Direct mode the exact size is shown, the recipient's engine checks it. |
| Content kind, mode, lifetime, creation and expiry dates | Same | |
| Client IP and user agent of a proof attempt | 10 minutes | Only for the attempt limits. |
| Proof mail metadata (`Message-ID`, `From`, DKIM domain, result) | 30 days | Replay protection and abuse handling. |
| Per-domain proof counters | Kept | Domain only, no address. Drives the "this provider may not sign its mail" warning. |
| Direct-mode transfer outcome | 30 days | Status and reason only. |
| Logs | Rotated | No share id, no code, no address: a keyed short hash identifies a mailbox across lines. |

In **Direct** mode the content never touches the server. When the two peers cannot connect directly, it goes through
the TURN relay, still encrypted end to end; the relay sees sizes and timing.

## One read

- **Server mode**: a share can be claimed a few times (3) to survive a dropped download, but is deleted as soon as
  one recipient acknowledges a successful decryption. A share claimed and never acknowledged is destroyed 10 minutes
  after its last claim.
- **Direct mode**: the sender's device sends the content once, to the verified recipient session, then the share
  closes.
- Expired shares lose their ciphertext and K2 at expiry; their remaining metadata is deleted 7 days later.

## Attackers

| Attacker has | Result |
|---|---|
| The server's database and its key (`ONESAFE_KEK`) | Ciphertext and K2, but not K1: the content stays sealed. Metadata above is exposed. |
| The link only (K1) | Cannot pass the proof: no K2. |
| The recipient's mailbox only | Can pass the proof, but has no K1: the claimed ciphertext stays sealed. |
| **The link and the mailbox** | Reads the content. This is the trust assumption: see "The K1 channel". |
| The recipient's mail provider | Can sign mail for the address, so it holds the mailbox factor. Same as above. |
| A network observer | TLS everywhere; K1 is never sent to the server. |
| Someone who reads the recipient's screen or device | Out of scope. Mitigations: Android blocks screenshots and the app-switcher preview (`FLAG_SECURE`) and marks copies as sensitive (hidden from the clipboard preview); iOS covers the content in the app switcher and copies to a local-only pasteboard that expires after 60 s, but cannot block screenshots. |

### The K1 channel

The link carries K1. The scheme only adds a second factor if the link does **not** travel through the recipient's
mailbox: send it by another channel (a messaging app, SMS, in person). A link mailed to the same address gives
whoever controls that mailbox both halves.

### The web client

A browser runs the JavaScript the server sends. A compromised server could send a modified client that leaks K1.
Mitigations: the `/securite` page shows the running build and the sha256 of every served script and page, and the
public repository holds the exact source of each deployed build (tag `deploy-<build>`), so anyone can compare. The
native apps do not have this exposure: their crypto ships with the app.

## Not covered

- Malware on the sender's or recipient's device.
- A recipient who copies the content after reading it.
- Hiding who shares with whom from the service: it sees both addresses.
- Availability: the service can refuse or lose a share. The content is never recoverable without both halves.
