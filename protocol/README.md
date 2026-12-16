# oneSafe Share protocol

Implementation contract of oneSafe Share, shared by every client: the web client and backend in
`oneSafe6_ShareService/`, and the native apps.

- `SPEC.md` — share-v2 format, OSP/1 transfer protocol (Direct mode), signaling, REST API, web client.
- `AMENDMENT-native.md` — native-client contract (native-1 … native-13): app identification, bearer recipient session,
  sender status endpoint, error codes, app links, no gating.
- `AMENDMENT-item.md` — `item` container and item bundle.
- `THREAT_MODEL.md` — what the server learns, the K1 channel, one-read semantics, retention, attackers.

Byte-exact test vectors used by the web client live in `oneSafe6_ShareService/web/test/vectors/`.
Design decisions behind the contract: `decisions/`.
