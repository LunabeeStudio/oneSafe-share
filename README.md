# oneSafe Share

Send a sensitive text or file to an e-mail address that **only the owner of that mailbox** can open. No password,
no second channel: the recipient proves who they are by **sending** an e-mail from their mailbox, which their
provider signs with DKIM. The server checks the signature, then releases the second half of the key.

Two modes:

- **Server**: up to 25 MB. The browser encrypts the content and uploads the ciphertext.
- **Direct**: peer to peer over WebRTC, no size limit. Sender and recipient must be online at the same time.

## How it stays private

- The link is `/s/<shareId>#<K1>`. K1 lives in the URL fragment and never reaches the server.
- The server keeps K2, wrapped at rest, and hands it out only after a valid DKIM proof from the exact recipient
  address.
- The content key is `HKDF-SHA256(K1 ‖ K2, …)`. Encryption is AES-256-GCM in records of 65,472 bytes, so
  truncation, reordering and extra data are detected.
- One read: the server deletes the ciphertext and K2 once the recipient acknowledges decryption.

## Source code

The code of the service (backend, web client, deployment configuration and protocol specification) will be
published here soon.

From then on, every production deploy will publish the deployed code as one commit, tagged `deploy-<build>`.
`<build>` is the build shown on the service's "Pourquoi c'est sûr" page (`/securite`), next to the sha256 of every
script and page the service serves, so anyone can compare what runs with what is published.

## License

Apache License 2.0, see [`LICENSE`](LICENSE).
