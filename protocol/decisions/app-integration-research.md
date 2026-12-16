# oneSafe Share in the oneSafe 6 apps: grill-me decision tree

Path roots: `M/` is the oneSafe 6 repository root and `S/` is the oneSafe Share service repository as it was before it moved into `oneSafe6_ShareService/`. Snapshot date: 2026-10-13. Every `S/` line number points into the uncommitted `feat/p2p-mode` working tree, which another session is editing, so those numbers can drift.

## 0. Tree at a glance (dependency order)

```
Q1 Integration depth + privacy posture (go / no-go)
 ├─ Q2 v1 roles + roadmap (sender-only v1?)
 │   ├─ Q5 v1 send surface (content × entry points)
 │   │   └─ Q6 Sender-side state (history, K1 persistence)
 │   ├─ Q10 Native P2P peer: build it? transport?
 │   │   └─ [10a–10f conditional sub-branch, only if Q10 = A]
 │   └─ Q11 In-app receive shape (v2)  ← also needs Q3 and Q10
 ├─ Q3 Production share host + verify domain   (blocks any build that creates links)
 │   ├─ Q8 Rollout, gating, compatibility, store review  ← also needs Q1 and Q4
 │   │   └─ Q9 Localization at launch
 │   └─ Q11
 └─ Q4 Publication, ownership, protocol home
     ├─ Q7 share-v2 crypto backend in KMP
     └─ Q8
Q12 Spec amendments before the share-v2/OSP freeze  ← needs Q6, Q8, Q10, Q11
```

That makes 12 user-facing questions. Everything else is in section 4, "Defaults I will apply".

---

## 1. What the codebase already gives us

- **Offline encrypted sharing exists, but no server is involved.** "Partager avec chiffrement" exports a `.os6lss` archive (kind SHARING) protected by a generated 14-character password, and the user sends both through the share sheet over two channels. The recipient needs oneSafe 6 to open it. Sources: `M/oneSafe6_KMP/import-export/domain/src/jvmMain/.../ShareItemsUseCase.kt:36,44-113`, `ExportShareUseCase.kt:68-154`, `M/oneSafe6_Android/app/src/main/kotlin/studio/lunabee/onesafe/feature/share/file/ShareFileReducer.kt:40-83`, `M/oneSafe6_iOS/oneSafe/Views/Share/ShareViewModel.swift:27-56`. Bubbles reuses the same export with the Double Ratchet key (`M/oneSafe6_Android/messaging/.../CreateBubblesShareItemFileUseCase.kt:44-90`).
- **Item-action plumbing**
  - Android has a single source, `GetSafeItemActionHelper.getQuickActions()` (`.../feature/itemactions/GetSafeItemActionHelper.kt:88-200`). It feeds item detail, home long-press, search and grids. `SafeItemAction` and `ShareNavGraph` are at `.../feature/share/ShareNavGraph.kt:21-76`.
  - iOS has two places that must be kept in sync: `SafeItemDetailView.actionSection` (`M/oneSafe6_iOS/oneSafe/Views/SafeItemDetail/SafeItemDetailView.swift:221-239,478-497`) and `ContextMenuView` (`.../Views/Common/ContextMenu/ContextMenuView.swift:27-82`). Both use `SafeItemShareAlertView.Context {direct, bubbles}` (`.../SafeItemShareAlert/SafeItemShareAlertView.swift:16-19`).
  - Field menus: Android has `FileFieldAction {Share, Download}` (`.../feature/itemdetails/model/FileFieldAction.kt:8-24`). Text rows have no menu on either platform, and iOS file rows have no menu.
- **Verified https links that carry a payload in the fragment, released only after unlock.** Bubbles uses `https://www.onesafe-apps.com/bubbles#<b64>` on both platforms. Sources: `M/oneSafe6_Android/app/src/main/AndroidManifest.xml:63-73`, `MainActivity.kt:267-288,326-337`, `M/oneSafe6_iOS/oneSafe/oneSafeApp.swift:56-62,198-218`, `oneSafeAppViewModel.swift:123-143`. This is the same pattern `/s/<id>#K1` needs.
- **Cross-platform crypto injection pattern.** Engine interfaces live in KMP commonMain. Android implements them in Kotlin under Hilt; iOS implements them in Swift CoreCrypto and passes them into `initKoin`. Sources: `M/oneSafe6_KMP/bubbles/domain/.../BubblesCryptoEngine.kt:22-26`, `M/oneSafe6_iOS/Modules/CoreCrypto/CoreCrypto.swift:189-260`, `M/oneSafe6_KMP/shared/src/iosMain/.../di/KoinHelper.kt:40-85`.
- **Primitives exist as libraries, but no engine matches share-v2.**
  - JCE `AesCryptoEngine` (AES/GCM) is not bound in DI and handles AAD inconsistently (`.../AesCryptoEngine.kt:55,64-89,164-166`).
  - Every HKDF in the codebase is SHA-512: Tink, BouncyCastle, and CryptoKit `HKDF<SHA512>` without an info parameter (`CoreCrypto.swift:206-215`).
  - KMP `:crypto` holds no primitives.
- **Android can stream to and from the safe without a plaintext file.** `FileSavingData.ToSave` feeds `getEncryptStream`, and `getDecryptStream(cipherFile, SafeItemKey)` reads back (`M/oneSafe6_KMP/domain/src/jvmMain/.../FileSavingData.kt:46-49`, `AddAndRemoveFileUseCase.kt:66-77`, `FileCryptoRepository.kt:29-41`). iOS is whole-file and in-memory, working from a plaintext temp URL (`M/oneSafe6_iOS/Modules/UseCases/UseCase+File.swift:18-44`).
- **50 MiB cap on safe files, on both platforms.** `M/oneSafe6_KMP/domain/src/commonMain/.../Constant.kt:31-32` and `M/oneSafe6_iOS/Modules/UseCases/UseCasesConstant.swift:81`. This is twice the 25 MiB server-mode cap.
- **Remote-layer template.** Force-upgrade follows `:domain` contract, `:repository`, then `:remote` (Ktor 3.6.0), with URL qualifiers. Sources: `M/oneSafe6_KMP/remote/.../ForceUpgradeApi.kt:30-47`, `domain/qualifier/ForceUpgradeUrl.kt:26`. iOS does not link `:remote` and uses Swift `URLSession` in `Modules/Server`.
- **Gating and lock hooks.**
  - Android has static KMP `FeatureFlags` (`M/oneSafe6_Android/app/src/main/kotlin/studio/lunabee/onesafe/FeatureFlagsModule.kt:16-40`).
  - iOS has only `#if DEV || PLUS`; `FeatureFlagRepository.swift:9-12` is an empty protocol.
  - iOS has `AppState.preventAutolock` (`M/oneSafe6_iOS/oneSafe/AppState/AppState.swift:113-115`).
  - Android has the dataSync foreground-service precedent from backups (`M/oneSafe6_Android/import-export/android/src/main/AndroidManifest.xml:6,11-14`).
- **Create-item-from-file flows exist** on both platforms (Android `ItemCreationFromFileUrl`, iOS `createFilesItem`). Named accessibility actions already exist on field rows (`.../Fields/ReadableField.swift:86`, Android `AccessibilityExt.kt`).
- **Test precedents.** KMP has commonTest and `local-room/src/appleTest`, which builds iosSimulatorArm64Test. The iOS app has no XCTest target.
- **Missing today:**
  - a WebSocket-capable Ktor engine and any Darwin engine;
  - connectivity handling;
  - an in-app privacy-policy link on Android;
  - `PrivacyInfo.xcprivacy`;
  - share-host app associations;
  - an `ACTION_SEND` receiver in oneSafe's own code (FlorisBoard contributes two through `:ime-android`).

## 2. Hard constraints

1. **Only WebRTC reaches a browser peer.** iroh's WASM build is relay-only, so QUIC/iroh cannot talk to the web client (https://docs.iroh.computer/deployment/wasm-browser-support). Decision 1 ("QUIC/iroh-style", `S/grill-me/p2p-decisions.md:10`) and SPEC §3.8 (`S/docs/p2p/SPEC.md:711-712`) contradict this for app↔browser transfers.
2. **One container, one recipient.** share-v2 carries exactly one text or one file, and anything else fails with `bad_container` (SPEC §2.5, 213-229). The recipient E is bound into the HKDF info (§2.3, 172-191), so a share serves exactly one recipient and N recipients means N shares, links and proofs.
3. **Size limits.** Server mode holds at most 25 MiB of content. Text is server-only. A user may pick Direct for any file, and files over 25 MiB are Direct-only (decision 11). Safe files are at most 50 MiB.
4. **Byte parity with `S/web/public/crypto.js`.** This covers the JS `trim()+toLowerCase()` normalization, the nonce layout, `ct‖tag` with no nonce prefix, and the container-head quirks. The spec and vectors freeze before phase 4, and any later byte change needs a new version byte (SPEC:462). Kotlin `trim()` and `\s` diverge from JS.
5. **The verified session belongs to the client that started it.** It is an HttpOnly cookie `osv_<nonce>`, so the browser-or-app choice must be made before the proof. Further requirements:
   - claim and ack need `X-Share-Client: 2`;
   - the recipient WebSocket needs `Origin === PUBLIC_URL`;
   - a telemetry `client` that fails `^(chromium|firefox|webkit|other)/(desktop|mobile)$` makes the whole report fail.
6. **Unacked shares are purged.** An unacked server share is exhausted 10 min after the last claim, and the sender is not notified (`S/backend/src/purge.ts:96-100`). The ack must therefore follow decryption promptly. Server-mode shares cannot be revoked by the sender (409 `not_p2p`).
7. **Production host candidates must be mDNS.** A raw-IP `a=candidate` line rejects the whole SDP with `bad_sdp` (`S/backend/src/p2p/sanitize.ts:104,160-165`), so a native peer must use NOHOST.
8. **iOS background limits.**
   - A suspended app loses all networking, WebRTC included. `beginBackgroundTask` gives about 30 s.
   - `BGContinuedProcessingTask` exists only on iOS 26+, while the deployment target is 16.4.
   - The app logs the safe out on resign-active unless `preventAutolock` is set (`AppState.swift:88-101`).
9. **Android limits.**
   - The Ktor Android engine has no WebSockets.
   - On Android 15+, a background dataSync foreground service gets 6 h per 24 h, shared with backups.
   - UIDT jobs need a user tap and are capped at about 12 h.
   - Android 17 enforces `ACCESS_LOCAL_NETWORK` at targetSdk 37.
   - `setForegroundSafe` does nothing below API 31 (`.../commonui/utils/CoroutineWorkerExt.kt:12-24`).
10. **Existing privacy claims become false.**
    - Onboarding: "No servers, no data collection, no tracking." (`M/oneSafe6_Android/app/common-ui/src/main/res/values/strings.xml:72`)
    - The privacy policy says "does not operate any servers".
    - `M/CLAUDE.md:7`.
    - Apple has no E2E carve-out, so the recipient e-mail must be declared. Google exempts E2E content but not the e-mail or IP.
11. **Store rules.**
    - Apple 2.1: the backend must be live during review.
    - Apple 2.3.1: no dormant features.
    - Apple 5.1.1(i) and Play User Data: an in-app privacy link, plus Play's prominent disclosure.
    - Apple 3.1.1: any paid unlock goes through IAP.
12. **Open-source stripping.** The publication scripts remove Android `app/src`, iOS `oneSafe/` and `Features/`, and all iOS extensions (`M/opensource.py:70-93`, `M/oneSafe6_iOS/scripts/opensource_cleanup.yml:4-102`). The public `oneSafe6_iOS` mirror has no KMP.
13. **App links are verified per host and compiled into binaries.**
    - Universal Links do not fire on a same-domain tap.
    - AASA and assetlinks must be served as `application/json` with no redirects.
    - On Android 7–11, verification is all-or-nothing across every autoVerify host (minSdk 24).
14. **Randomness.** The commonMain `SecureRandom` iOS and macOS actuals are not CSPRNGs (`M/oneSafe6_KMP/common/src/iosMain/.../SecureRandom.ios.kt:24-33`). The Swift `RandomKeyProvider` fails open and returns empty Data (`M/oneSafe6_iOS/Modules/CoreCrypto/RandomKeyProvider.swift:25-30`).
15. **The production contract does not exist yet.** Production (`main`) returns 404 for `/api/config` and has no `X-Share-Client` gate.

---

## 3. Open decisions (in order)

### Q1. Integration depth and privacy posture (go / no-go)
**Question:** Do the apps talk to a Lunabee server for the first time? That means sending the recipient e-mail, ciphertext of 25 MiB or less, wrapped K2, IPs and user agents, and keeping proof-mail From addresses for 30 days.
- **A.** Full in-app client. Rewrite the claims (onboarding, Notion manifesto, policy, store texts, `CLAUDE.md:7`) to something like: "your safe never leaves your device; Share passes through a relay that cannot read content, and keeps the recipient address and connection data for a limited time (7 days after close, 30 days for proof logs)". Store-prod release is gated on legal and store artefacts.
- **B.** Link-out only: the app opens the web page and makes no in-app calls.
- **C.** Do not integrate.

**Recommendation:** A, with a release gate on the first store build that calls the share host, not only on P2P. The gate covers:
- privacy policy, App Privacy label, Play Data safety, a new `PrivacyInfo.xcprivacy` (Email Address, App Functionality), and an in-app privacy link (missing on Android);
- a one-time disclosure before the first share;
- Share terms of use, a legal notice and a recipient-facing notice on `s.html` and in the proof flow (GDPR Art 14);
- DSA hosting duties: point of contact, notice-and-action, statement-of-reasons template, and a non-empty `ABUSE_CONTACT`;
- a record-of-processing entry, DPIA screening and DPO sign-off;
- host nginx log rotation.

Do not promise "deleted after the share".

**Why:** Option B forces a plaintext export from the safe into a browser, which defeats the product. The current copy and policy are factually incompatible with any in-app call. The server stores more than "encrypted data plus the address" (`S/backend/src/schema.sql:3-41`, `S/backend/src/routes/verifications.ts:141-144`, `S/backend/src/purge.ts:123-125`). The web pages have no legal links today.

**Depends on:** nothing. **Unblocks:** everything.

### Q2. v1 roles and roadmap
**Question:** What does the first app release do, and how does Share relate to the existing sharing?
- **A.** The app is sender only, in server mode. Recipients always use the web. In-app receive comes in v2 (Q11), and the native P2P peer comes per Q10. Share is a new, separate action. The `.os6lss` share and Bubbles stay unchanged.
- **B.** Sender and recipient (server mode) in v1.
- **C.** Recipient only in v1.
- **D.** Replace "Partager avec chiffrement".

**Recommendation:** A.

**Why:**
- In-app receive needs several things that are not settled: a final host with association files, a frozen recipient-session contract, a Data-based save path on iOS, and the Bubbles AASA fix.
- Most recipients will not have oneSafe, so the web flow carries v1 anyway.
- `.os6lss` is still the only way to move structured items (children, icons) from one oneSafe to another.
- Bubbles is repeated, ratcheted messaging, while Share is one-shot.
- This resolves the conflict between A1:D5, A4:D2 and A6:R1/R3.

**Depends on:** Q1.

### Q3. Production share host and verify domain
**Question:** Which host appears in app-created links and in the `verify+<nonce>@` proof address? It will be compiled into the entitlements and manifests.
- **A.** `share.example.com` / `verify.example.com`.
- **B.** `onesafe-share.com` + `verify.onesafe-share.com`, each with its own AASA (`/s/*`) and assetlinks on the share host.
- **C.** `www.onesafe-apps.com/s/` on the Apache marketing host.

**Recommendation:** B, live before the first app build that creates links, even for a sender-only v1.
- The app builds links from `/api/config.linkBase` instead of `location.origin` (`S/web/public/create.js:101`).
- Keep `example.com` as the staging host, associated only with dev builds, and as a page-only 301 alias for at least 7 days.
- Accept both verify domains during the cutover, because `extractNonce` matches only one domain today.
- The production assetlinks lists only `studio.lunabee.onesafe` with its Play signing key, never the `.dev` package signed with the committed debug keystore.

**Why:**
- Links sit in mailboxes for up to 7 days, and recipients must e-mail a `.ovh` studio address, which reads as phishing.
- `PUBLIC_URL` drives the Origin check, the cookies and the CSP.
- Option C ties the share backend to the Apache marketing host. An AASA change on www also reaches old app versions, which drop unknown URLs silently.
- Shipped binaries keep claiming whatever host they were built with.

**Depends on:** Q1, Q2. **Unblocks:** Q8, Q9, Q11.

### Q4. Publication, ownership and protocol home
**Question:** Where do the app share code, the web client, the server and the protocol spec live, and when do they become public (U8, O1b)?
- **A.** As U8 says: app code "later" in the mirrors, web location undecided, server private.
- **B.** Move `onesafe-share` from the personal account `tkubasik-luna` to the LunabeeStudio org now.
  - Create a public spec repo with the protocol doc, `share-v2.json`, a new `osp-v1.json` and a new `signaling-v1.json`. Share CI pins a tag of it, and the monorepo vendors it into `oneSafe6_common/share-protocol/`.
  - Publish the web client and server (Apache-2.0, secrets scrubbed) before app GA.
  - Mirror the app share code in the same release as the first store build that contains it, as a release gate.
  - Make the iOS mirror include or point to the KMP code.
- **C.** Publish the clients only; the server stays private.

**Recommendation:** B. If the server cannot go public, publish at least `web/`, the spec and the vectors, and state that the retention claims cannot be audited.

**Why:**
- `M/CLAUDE.md:7` says the repo exists so claims can be audited, yet the mirrors are pushed by hand and months behind (SDK Android last pushed 2026-01-07).
- The monorepo is private, so share CI cannot pin vectors from it.
- The JS hash check on "Pourquoi c'est sûr" is meaningless until the web JS is public.
- A personal-account repo is a bus-factor problem.
- All protocol code must sit in KMP or library modules, never in the stripped folders.

**Depends on:** Q1. **Unblocks:** Q7, Q8, Q12.

### Q5. v1 send surface (what can be sent, and from where)
**Question:** Which content and which entry points ship in v1?
- **A.** Item level only, sending the item rendered as text.
- **B.** A, plus file, photo and video fields (Android `FileFieldAction.SendSecurely`, a new iOS context menu on file rows and tiles).
- **C.** B, plus a single text field value through a new long-press menu on text rows (first entry "Copier", plus a named accessibility action). "Item as text" sends one "Libellé : valeur" per text field; file fields are listed and offered as separate shares.
- **D.** C, plus the OS share sheet for content from other apps, without storing it in the safe.

**Recommendation:** C in v1, D in a later release.
- Hide the action for items in the bin and corrupted items on both platforms. iOS currently shows Share for bin items, which is a parity bug.
- One recipient per share. No sending from the AutoFill, IME or Share extensions.
- Show a preview of exactly what will be sent.
- Disable files over `serverMaxBytes` before the recipient is entered, with copy explaining the 25–50 MiB gap.
- No `.os6lss` and no zip.
- For D later: remove FlorisBoard's two exported SEND filters with `tools:node="remove"` in `M/oneSafe6_Android/ime/android/src/main/AndroidManifest.xml`. On iOS, keep encryption and upload in the main app and add a fallback for the unsupported extension-to-app launch.

**Why:** One-text-or-one-file maps directly onto share-v2, and every web recipient can read it. Field-level sending (a password or an IBAN to one person) is the core value. The text-row menu is the only new UI pattern.

**Depends on:** Q2.

### Q6. Sender-side state: history and secret persistence
**Question:** Should the app remember sent shares, and may it keep K1 (and, for P2P, K2 and `senderSecret`)?
- **A.** Fire-and-forget: show the link once.
- **B.** A status-only list per safe (shareId, masked recipient, expiry, mode), polled through `/api/shares/:id/meta`, with no secrets stored.
- **C.** B, plus K1 encrypted under the safe key hierarchy for "Re-copier le lien". P2P shares additionally keep K2, `senderSecret` and `cancelToken`. Everything is wiped on done, closed or expiry. The ackToken is never stored.

**Recommendation:** C. It requires amending SPEC §1.1 (`S/docs/p2p/SPEC.md:49-52`: "sender JS memory only (never storage)").

**Why:**
- The content already lives in the safe, so a K1 held under the safe key adds almost no exposure.
- The sender delivers the link themselves, so re-copying it is a real need.
- P2P resume needs the keys.
- An off-server K1 still needs the recipient's DKIM proof to be useful.
- This resolves A1:D8 against A3:CRY-2 and A5. There is no "Annuler l'envoi" in server mode (409 `not_p2p`), so the UI offers only expiry.

**Depends on:** Q2, Q5. **Feeds:** Q12.

### Q7. share-v2 crypto backend in KMP
**Question:** How do AES-256-GCM, HKDF-SHA256, HMAC-SHA256, SHA-256 and the CSPRNG reach commonMain on both platforms?
- **A.** `dev.whyoleg.cryptography` 0.6.0, pinned, behind an internal `ShareCipherSuite`: the JDK provider in jvmMain and the CryptoKit provider in iosMain. Comparisons use an in-house constant-time compare; the library's HMAC verify (`contentEquals`) is never used. Swift linker options are set through the plugin.
- **B.** Native engines (Bubbles pattern): JCA in KMP jvmMain, Swift CryptoKit passed into `initKoin`.
- **D.** Hybrid: Kotlin/Native over CommonCrypto for SHA, HMAC, HKDF and random; only AES-GCM comes from a CryptoKit shim.

**Recommendation:** A, gated by a spike that proves three things:
1. the Xcode Run Script link of the static `oneSafeKmp` framework with the Swift shim (`project.pbxproj:8792`);
2. the iosSimulatorArm64Test link;
3. the vectors passing as an Android instrumented test on API 24 and on the current API level.

If the spike fails, fall back to D. Avoid B.

**Why:** A runs the same Kotlin code against the vectors on JVM and on the iOS simulator. With B, the iOS path would ship untested, because the app has no XCTest target, and AAD drift has already happened between the platforms (`CoreCrypto.swift:190-196`). Known costs of A: the library is pre-1.0, keys sit in a ByteArray that cannot be zeroized, the klib hardcodes the Xcode path, and it is built with Kotlin 2.3.20 while the app uses 2.4.20.

**Depends on:** Q4.

### Q8. Rollout, gating, compatibility and store review
**Question:** How are server, Android and iOS sequenced, switched off, and kept compatible with installed apps?
- **A.** Ship dark behind a server flag and turn it on after approval. Use global force-upgrade on protocol bumps.
- **B.** Contract first, then a coordinated train:
  1. Deploy `/api/config` to production with per-platform flags (web/android/ios: `off|internal|on`), `minClient`/`softClient`, `linkBase` and `protocols`. Apps self-declare with `X-Share-App: android/<versionCode>|ios/<build>`.
  2. Run the internal phase on Android beta and iOS Dev/TestFlight against the staging host.
  3. Submit both stores in the same train, with the platform flag on at submission and review notes giving a gmail.com recipient path.
  4. Use the kill switch for incidents only. A too-old app gets a new 426 `upgrade_required` and a "mettez à jour" message on the Share screen only. Global force-upgrade is reserved for crypto or security defects.
  5. The server accepts the previous protocol major (REST, `sig`, OSP `vmin`) for 12 months.
- **C.** Gate only in the app (flavors) and keep the server global.

**Recommendation:** B.

**Why:**
- Apple 2.3.1 forbids dormant features, which rules out A.
- Global force-upgrade locks users out of their safe (`M/oneSafe6_KMP/remote/.../ForceUpgradeApi.kt:36-40`).
- `sig` acceptance ("at least 24 h", SPEC:744-748) and the 409 `reload` copy assume browser reload cadence.
- `P2P_MODE` is one global flag (`S/backend/src/config.ts:30-33`).
- iOS has no runtime flags.
- Android `storeBeta` shares the production package, so beta testers hit production links.
- A beta code compiled into a build can be recovered, so testers type it on a beta-only screen.

**Depends on:** Q1, Q3, Q4.

### Q9. Localization at launch
**Question:** The apps ship 14 locales, including Arabic (RTL). The share web pages, the proof mail and the server texts are French only (SPEC:18), and the eligibility list is French/global (`S/backend/src/eligibility.ts:15-25`). What ships at GA?
- **A.** French only everywhere.
- **B.** English and French web, mail and error texts at GA (machine error codes, apps localize on `code`). The app entry point is enabled per locale through Q8 flags as each web locale lands. Language comes from the recipient's browser, never from the sender and never from a link parameter. Known-signing domains are extended per market after `oss check-eml` (gmx.de, web.de, t-online.de, libero.it, wp.pl, mail.ru, yandex.ru, naver.com, qq.com and so on).
- **C.** All 14 locales before GA.

**Recommendation:** B. Keep the `[nonce8]` tag and the anti-phishing sentence in every language; the server never checks the subject text (`S/backend/src/inbound/rules.ts:49,76-78`).

**Why:** A French page asking a German recipient to mail a `.ovh` address reads as phishing, and every failed proof burns one of the 10 attempts per 10 min.

**Depends on:** Q3, Q8.

### Q10. Native P2P peer: build it, and on which transport?
**Question:** Phase 4 originally meant a native app peer over QUIC/iroh. Is a native peer worth building?
- **A.** Build a native WebRTC peer for sender and recipient: prebuilt libwebrtc, OSP/1, the same signaling and TURN, CONFIRM bound to SDP fingerprints.
- **B.** No native peer for now. The app sends in server mode only. Direct links opened in the app hand off to the browser before the proof. Lock "native = WebRTC" in decision 1 and SPEC §3.8 now anyway, and revisit when share-sheet sending (content not bounded by the safe cap) or telemetry justifies it.
- **C.** B, plus app-created server shares allowed up to 50 MiB so every safe file fits. This reopens decision 11 and storage cost (see the capacity default).
- **D.** iroh/QUIC: it cannot reach browser peers.

**Recommendation:** B, with C as the cheap fix if the 25–50 MiB gap matters to users.

**Why:**
- In the app, native P2P buys little: the sender gains only 25–50 MiB files (safe cap), and the recipient gains Direct shares of at most 50 MiB into the safe.
- The costs are large:
  - two full-media prebuilts (49 MB AAR, 45 MB xcframework zip) with their supply-chain cadence;
  - iOS logout on resign-active, and background transfer only on iOS 26+;
  - Android foreground-service and UIDT limits;
  - the 15-min sender grace, which kills app-sender shares;
  - a native compatibility window.
- Every share has a browser on at least one side, so iroh is moot.
- This resolves A1:D7, A5 and A7:D5.

**Depends on:** Q2, Q5.

**Conditional branch, only if Q10 = A** (each line is my default unless challenged):
- **10a Binary.** `io.github.webrtc-sdk:android` 150.x and `stasel/WebRTC` through SPM at exact versions, on the main app target only. Before GA, measure installed size per ABI and slice, check 16 KB ELF alignment, and review the supply chain. Reject libdatachannel (no NOHOST, no ICE restart), webrtc-kmp (stuck on M125) and Pion (needs the multicast entitlement).
- **10b LAN path.** NOHOST, drop `.local` candidates, no local-network permissions. Expect more TURN use behind CGNAT, and `relay_unavailable` once 4 relayed rooms exist.
- **10c iOS sender.** Allowed on every version. Use `BGContinuedProcessingTask` on iOS 26+, foreground plus `deactivateAutolock` below, and hold the per-item `SafeItemKey` so transfers survive logout.
- **10d Waiting.** Direct is offered from the app only for files over 25 MiB. App senders get a per-share grace up to `expires_at`, which needs a new column because the grace is the global constant at `S/backend/src/db.ts:320-322`. Recipients see "l'expéditeur doit rouvrir oneSafe". Android 34+ uses a UIDT job; older Android uses a dataSync foreground service with `setForeground` called directly. No push tokens. An e-mail wake-up waits for outgoing SMTP in production and for U10.
- **10e Compatibility and telemetry.** As in Q8 and the telemetry default.
- **10f DKIM self-verification by the sender.** Deferred (see Q12).

### Q11. In-app receive (v2) shape
**Question:** When the app receives shares, which links open it, and where does the content go?
- **A.** Claim all `/s/*` links on the Q3 host.
  - Android uses a dedicated trampoline `ShareLinkActivity` (noHistory, validates host, `/s/[A-Za-z0-9_-]{22}` and a 43-character fragment, passes K1 through memory only). iOS adds a `handleUrl` branch.
  - After `GET /meta` and before any proof, the app hands the unchanged URL to the real default browser when: the mode is p2p (no native peer), the size exceeds the safe cap, no safe exists, or the server sends a hint. Android needs a `<queries>` entry to resolve the browser.
  - The proof needs no unlock; the claim requires one.
  - The ack is sent right after full decryption, the container check and encrypted staging. The pre-filled item screen then offers "Ne pas enregistrer".
  - An explicit "Coller un lien de partage" action exists. No clipboard auto-read, no web button, no custom scheme, no Smart App Banner.
- **B.** An explicit "Recevoir dans oneSafe" button on the web page, bouncing through `www.onesafe-apps.com/share/`.
- **C.** Paste only.

**Recommendation:** A. For the proof mail:
- iOS uses `MFMailComposeViewController` when available, otherwise `mailto:`. The user must confirm their address against the masked one, because `setPreferredSendingEmailAddress` silently falls back to the default account.
- Android uses `ACTION_SENDTO` without `NEW_TASK`.
- Wrap the flow in `preventAutolock` on iOS.
- Show "Envoyez depuis {adresse masquée}", because rule 6 rejects any other From address and e-mails the sender.

**Why:**
- The cookie cannot move between clients, so the handoff must happen before the proof.
- Same-domain taps never trigger a Universal Link, which makes B useless unless it goes cross-domain, and the www bounce conflicts with Q3.
- A custom scheme can be claimed by any other app.
- Acking late hits the 10-min unacked purge (`S/backend/src/purge.ts:96-100`). This corrects the earlier "ack after commit" advice.

**Depends on:** Q2, Q3, Q10.

### Q12. Spec amendments to land before the share-v2/OSP freeze
**Question:** What native-client changes go into `S/docs/p2p/SPEC.md` before freezing (SPEC:462)?
- **A.** A minimal native-readiness set:
  1. §3.8 and decision 1: native transport is WebRTC.
  2. §1.1: native secrets may be persisted encrypted under the safe key and are wiped on any terminal state (Q6).
  3. §4.1 and §5: a bearer recipient session. `POST /verifications` returns `sessionToken` on request, the server accepts `Authorization: Bearer` (no schema change, `session_token_hash`), and Origin is checked only for cookie upgrades. Native clients never set Origin.
  4. §4.2 and §5.7: per-client-class compatibility window, `X-Share-App`, 426 `upgrade_required`, and a share `format` in `/meta` (Q8).
  5. §11.1: `client` and `sink` enums widened to `android|ios` and `file|vault`.
  6. §2.3: create rejects a non-canonical recipient (400 `bad_recipient`), and vectors are added for U+FEFF, U+001C, final Σ, İ, a BOM in the head, and non-ASCII fingerprint lines.
  7. Extensibility: an unknown container type gives a readable "update / open in oneSafe" result; unknown HELLO caps and JSON keys are ignored.
  8. Machine `code` on every error (rate limit, session, eligibility, proof `rejectCode`).
- **B.** A, plus concrete reservations for sender-side DKIM verification: a DTLS-hash binding in the signed Subject (R5), plus a `dkim-proof` cap and a proof-retrieval endpoint (D9).
- **C.** Freeze as is and amend later with version bumps.

**Recommendation:** A. Defer DKIM hardening and rely on item 7 for forward compatibility.

**Why:**
- Item 3 settles the four-way conflict over the recipient session (A2 in-memory cookie, A6 Keychain token, A7 bearer, A4 persist K1 + cookie). The user leaves the app to send the proof mail, the OS may kill it, and a bearer token keeps the browser CSWSH defence intact.
- The B reservations are unsettled. The web recipient page is served by the same server, so the binding fully protects only native recipients. It needs raw-mail retention, and DoH shifts trust to the resolver.
- Also implement U9 (20-min proof window), U10/U11 (30-min windows) and U4 ("received" stage) in SPEC and code before the apps rely on them. Today the code has 10 min and created_at + 15 min (`S/backend/src/config.ts:82-85`).

**Depends on:** Q6, Q8, Q10, Q11.

---

## 4. Defaults I will apply (unless challenged)

1. **Business:** free for everyone, no entitlement check, never branded "Plus". In code, Plus is a build variant, and Android has no billing. Costs are bounded by server quotas.
2. **Coexistence:** the `.os6lss` share and Bubbles stay unchanged and separate. Backlog idea: "deliver the archive password through a Share link".
3. **Sender identity:** optional display name only, "se souvenir" off by default, stored in encrypted safe settings, never pre-filled from vault items. No sender e-mail until production has outgoing SMTP and `/meta` returns `sender_email` only to verified sessions (today `/meta` is unauthenticated and the shareId travels in clear).
4. **Module layout:**
   - New KMP modules `:oneSafe6_KMP:linkshare-{crypto,domain,repository,remote}`. Avoid `share` and `shared`, which are already the `:shared` module, the iOS Share extension and Android `feature/share`.
   - Export them through `M/oneSafe6_KMP/shared/build.gradle.kts` and add a Koin module in iosMain.
   - Add a `@LinkShareServiceUrl` qualifier and a new `OSError` subclass with a `Code` enum.
   - Keep tests out of `:common`, which `allTests` excludes (`M/build.gradle.kts:76`).
   - Put link parsing and validation in commonMain.
5. **HTTP:**
   - A dedicated Ktor client in KMP: OkHttp engine on Android (OkHttp 4.12.0 already ships through Coil; check whether the 3.6.0 adapter pulls OkHttp 5), Darwin on iOS.
   - `LogLevel.NONE`, no redirects, fixed User-Agent, in-memory cookies, singleton scope.
   - Never reuse `M/oneSafe6_Android/dependency-injection/.../RemoteModule.kt:47-70` (unscoped, `LogLevel.ALL`).
   - iOS ATS `NSExceptionDomains` for the share host in all three Info.plists.
   - No Let's Encrypt leaf or intermediate pinning. If pinning is ever added, pin the SPKI of a reused key plus a backup key.
6. **Secret hygiene:**
   - K1, the link and the ackToken never go into nav routes or SavedStateHandle (unlike `ShareFileDestination.kt:13-20`), logs, Crashlytics keys (scrubbing does not cover `#`), custom schemes or clipboard auto-read.
   - Wipe ByteArrays with `ByteArray.use{}`.
   - Use a commonMain constant-time compare.
   - Use a fail-closed CSPRNG. Fix or ban `SecureRandom.ios/macos.kt` and never route share keys through `RandomKeyProvider`.
7. **Normalization:** one commonMain implementation of the exact ECMAScript trim set plus invariant `lowercase()`, and an `EMAIL_RE` port with an explicit Unicode `\s`.
8. **Vectors:** vendor a pinned `share-v2.json` (sha256 and `vectorsVersion` checked) into `M/oneSafe6_common/share-protocol/` once frozen. It is untracked today. Run it on jvmTest, iosSimulatorArm64Test, and Android instrumented tests on API 24 and current. Generate a Kotlin source that embeds the JSON.
9. **Limits from config:** read `serverMaxBytes`, TTLs, `maxClaims` and `abuseContact` from `/api/config` at feature entry. That one call is also the reachability check and the kill switch. Check size before asking for the recipient.
10. **Upload:**
    - Encrypt fully into a temp ciphertext file first, so the safe can lock afterwards.
    - Upload with a background `URLSession` on iOS, or UIDT (34+) / dataSync foreground service on Android, with `Content-Length = 24 + L + 16·N`, progress and a cancel button.
    - Never show the link before the 201.
    - On retry, `409 conflict_id` followed by `/meta` showing active counts as success.
    - Delete the temp file afterwards.
11. **Offline:** online-only with explicit states ("connexion requise", "service indisponible", "partage expiré"). No offline queue.
12. **Accessibility:** every new menu entry is also a named accessibility action (`accessibilityAction(named:)`, `CustomAccessibilityAction`). Announce state changes and countdowns, support Dynamic Type and font scale, and run a TalkBack/VoiceOver pass at release.
13. **Parity checklist:** entry points, bin and corrupted rules, limits, strings, disclosure, minimum OS (Android 24, iOS 16.4).
14. **Server hygiene:**
    - Eligibility takes a domain only (`?domain=`), called on field exit, because today full addresses land in nginx and Fastify logs (`S/backend/src/routes/shares.ts:241-246`).
    - Keep the rate-limit plugin's default /64 key generator and raise IPv4 limits only on evidence of CGNAT collisions.
    - IPv6 denylist entries are written as /64.
    - The denylist also applies to server-mode create and to the WebSocket upgrades.
15. **Capacity before app GA:** a global stored-bytes cap returning 503 `capacity`, alerts on disk, DB size and relayed rooms, and a per-platform percentage ramp. The safe must stay fully usable when the share host is down.
16. **No attestation** (Play Integrity / App Attest) in v1. Self-declared client class is a rollout gate, not a security boundary.
17. **Telemetry:** until the regexes at `S/backend/src/routes/shares.ts:21` and `S/backend/src/p2p/protocol.ts:139` are widened, apps send `other/mobile` or omit `client`. The envelope `build` is `android-<versionCode>` / `ios-<build>`.
18. **Abuse:** "Signaler un abus" (from `abuseContact`) and "Supprimer" on any in-app received-content screen. Review notes explain that senders are anonymous, so no per-user blocking exists.
19. **Pre-existing defects fixed alongside:**
    - AASA `"/bubbles"` plus `"/bubbles/*"`;
    - stop listing the debug-keystore `.dev` package on any new host, and propose dropping it from www (cost: dev builds lose Bubbles auto-open);
    - resume the continuation at `M/oneSafe6_iOS/oneSafe/oneSafeAppViewModel.swift:129,131`;
    - Android in-app privacy link;
    - doc drift (Kotlin 2.4.20 at `M/CLAUDE.md:96`; "no SPM" at `M/CLAUDE.md:15`; KMP `CLAUDE.md:18`);
    - remove the dead Clearbit fallback.
20. **iOS packaging:** any new internal-only module or package goes into `opensource_cleanup.yml`. If an SPM package is added, regenerate `patches/crashlytics_remove.patch` when its hunk fails.
21. **Web promotion of the app:** none until in-app receive exists. After that, a dismissible mobile block shown only before the proof step.

## 5. Key facts (with sources)

| # | Fact | Source | Status |
|---|---|---|---|
| 1 | Safe files are capped at 50 MiB on both platforms; server mode holds 25 MiB; files over 25 MiB are Direct-only, and Direct is selectable for smaller files | `M/oneSafe6_KMP/domain/src/commonMain/.../Constant.kt:31-32`; `M/oneSafe6_iOS/Modules/UseCases/UseCasesConstant.swift:81`; `S/grill-me/p2p-decisions.md:20` | verified (re-read today) |
| 2 | Root doc: "no Lunabee server stores user data — the only remote calls are force-upgrade checks and URL-metadata lookups"; the inventory already omits the IAP config, the IANA TLD list, Drive/iCloud and Crashlytics | `M/CLAUDE.md:7`; `M/oneSafe6_iOS/oneSafe/StoreKit/IAPConstant.swift:13-17` | verified |
| 3 | Onboarding and the privacy policy claim "no servers / does not operate any servers" | `.../values/strings.xml:72`; `Localizable.strings:728`; https://www.onesafe-apps.com/privacy | verified |
| 4 | Favicon lookup sends the full item URL to Google, and to Clearbit, which shut down on 2025-12-08 | `M/oneSafe6_KMP/remote/.../UrlMetadataRemoteDataSourceImpl.kt:53-58`; https://developers.hubspot.com/changelog/upcoming-sunset-of-clearbits-free-logo-api | FACTCHECK: corrected (full URL, not domain) |
| 5 | Android HttpClient: Ktor Android engine (no WebSocket), unscoped, `LogLevel.ALL`; log writers survive only in devDebug builds | `M/oneSafe6_Android/dependency-injection/.../RemoteModule.kt:47-70`; `M/oneSafe6_Android/app/src/main/kotlin/studio/lunabee/onesafe/OneSafeApp.kt:95-102`; https://ktor.io/docs/client-engines.html | FACTCHECK: corrected scope (devDebug only) |
| 6 | iOS ATS disabled globally (`NSAllowsArbitraryLoads=true`); no pinning on either platform; no `PrivacyInfo.xcprivacy` | `M/oneSafe6_iOS/oneSafe/Resources/InfoPlist/Info.plist:75-79` | verified; reason for the ATS flag undocumented |
| 7 | `:shared` exports only bubbles-*, messaging-*, error and crypto; `:remote` is not linked on iOS | `M/oneSafe6_KMP/shared/build.gradle.kts:35-75` | verified |
| 8 | Existing HKDF engines are SHA-512 only; the JCE AES-GCM engine is unbound with inconsistent AAD; iOS has no AES or HMAC usage | `.../HKDFTinkHashEngine.kt:46,57`; `.../AesCryptoEngine.kt:55-166`; `CoreCrypto.swift:206-215` | FACTCHECK: corrected |
| 9 | The iOS `SecureRandom` actual uses `kotlin.random.Random`; the Swift `RandomKeyProvider` returns empty Data on failure | `M/oneSafe6_KMP/common/src/iosMain/.../SecureRandom.ios.kt:24-33`; `M/oneSafe6_iOS/Modules/CoreCrypto/RandomKeyProvider.swift:13-31` | verified |
| 10 | The iOS app has no XCTest target; the KMP appleTest precedent exists | `M/oneSafe6_iOS/oneSafe.xcodeproj/project.pbxproj`; `M/oneSafe6_KMP/local-room/src/appleTest/` | verified |
| 11 | Kotlin `trim()` / `isWhitespace` differ from JS `trim()` on U+001C–U+001F and U+FEFF; JVM `\s` is ASCII-only | https://kotlinlang.org/api/core/kotlin-stdlib/kotlin.text/is-whitespace.html ; https://tc39.es/ecma262/#sec-string.prototype.trim | verified; Kotlin/Native final-sigma behaviour is FACTCHECK: unverified |
| 12 | cryptography-kotlin 0.6.0: CryptoKit AES-GCM with explicit IV emits `ct‖tag`; HMAC verify uses `contentEquals`; the klib hardcodes the Xcode path | https://whyoleg.github.io/cryptography-kotlin/ ; `.../CryptoKitHmac.kt:105-107` (main branch) | FACTCHECK: re-check verify at the 0.6.0 tag |
| 13 | SPEC handling table: `senderSecret` in "sender JS memory only (never storage, never URL)" | `S/docs/p2p/SPEC.md:49-52` | verified (re-read today) |
| 14 | Decision 1 says Phase 4 is "QUIC/iroh-style"; SPEC §3.8 describes OSP over QUIC with a TLS-exporter binding but defines no bytes | `S/grill-me/p2p-decisions.md:10`; `S/docs/p2p/SPEC.md:711-712` | verified (re-read today) |
| 15 | iroh in the browser (WASM) is relay-only | https://docs.iroh.computer/deployment/wasm-browser-support | verified |
| 16 | Unacked server share: ciphertext and K2 set to NULL 10 min after the last claim, no e-mail; a later ack gets 410 | `S/backend/src/purge.ts:96-100`; `S/backend/src/routes/verifications.ts:343` | verified (re-read today) |
| 17 | The recipient session cookie `osv_<nonce>` is HttpOnly, SameSite=Strict, path-scoped; claim and ack need `X-Share-Client: 2`; the recipient WebSocket needs an exact Origin | `S/backend/src/routes/verifications.ts:31,38-46,217,324`; `S/docs/p2p/SPEC.md:720-725` | verified; the signal route is not written yet |
| 18 | Telemetry: an app `client` value makes the WebSocket report fail whole (`bad_message`) | `S/backend/src/p2p/protocol.ts:139-148`; `S/backend/src/routes/shares.ts:21,202` | FACTCHECK: corrected (not stored as NULL) |
| 19 | Production rejects raw-IP host candidates; one bad `a=candidate` line rejects the whole SDP | `S/backend/src/p2p/sanitize.ts:14-15,104,160-165` | FACTCHECK: corrected; that native libwebrtc emits raw host IPs is an inference to test |
| 20 | Rate limiting keys IPv6 on /64 (`@fastify/rate-limit` 11.2.0); creates are limited to 30/h per IP | `S/backend/node_modules/@fastify/rate-limit/index.js:14,32-58`; `S/README.md:142-145` | FACTCHECK: corrected (not /128) |
| 21 | `/api/config` returns 404 in production; the contract exists only in the uncommitted branch | curl `https://share.example.com/api/config` (2026-10-13) | verified |
| 22 | The live AASA lists `/bubbles/*` while links use `/bubbles`; Apple's `*` matches zero or more characters | https://www.onesafe-apps.com/.well-known/apple-app-site-association ; https://developer.apple.com/documentation/bundleresources/applinks | FACTCHECK: unverified on device |
| 23 | The www assetlinks verifies `.dev` with the debug keystore committed to the private repo | https://www.onesafe-apps.com/.well-known/assetlinks.json ; `M/oneSafe6_Android/app/build.gradle.kts:33-47` | verified; signing key of distributed dev builds FACTCHECK: unverified |
| 24 | The share host serves no AASA or assetlinks (404); the extensionless AASA needs `default_type application/json` | curl (2026-10-13); `S/web/default.conf.template:61-66` | verified |
| 25 | FlorisBoard adds two exported `ACTION_SEND` filters to the merged manifest | `M/oneSafe6_Android/ime/android/src/main/AndroidManifest.xml:17-35`; merged devBetaDebug manifest :369,395 | confirmed from manifests; FACTCHECK: not observed on device |
| 26 | The iOS Share extension launches the host app through an unsupported responder-chain `UIApplication.open`; the "120 MB extension limit" is from React Native docs, not Apple | `M/oneSafe6_iOS/Share/ShareViewController.swift:14-99`; https://developer.apple.com/forums/thread/848791 ; https://reactnative.dev/docs/app-extensions | FACTCHECK: corrected |
| 27 | iOS logs out on resign-active unless `preventAutolock` is set | `M/oneSafe6_iOS/oneSafe/AppState/AppState.swift:88-129` | verified |
| 28 | `BGContinuedProcessingTask`: iOS 26+, starts from a user action in the foreground, the system cancels it aggressively | https://developer.apple.com/tutorials/data/documentation/backgroundtasks/bgcontinuedprocessingtask.md ; https://developer.apple.com/forums/thread/805554 | FACTCHECK: reliability reports are anecdotal |
| 29 | Android: dataSync foreground service gets 6 h per 24 h on 15+; UIDT capped around 12 h; `ACCESS_LOCAL_NETWORK` on 17 | https://developer.android.com/develop/background-work/services/fgs/timeout ; https://developer.android.com/develop/background-work/background-tasks/uidt ; https://developer.android.com/privacy-and-security/local-network-permission | verified; WebRTC impact of the local-network rule is inferred |
| 30 | Prebuilts: webrtc-sdk/android 150.7871.01 (49 MB AAR), stasel/WebRTC 155.0.0 (45 MB zip) | https://repo1.maven.org/maven2/io/github/webrtc-sdk/android/150.7871.01/ ; https://api.github.com/repos/stasel/WebRTC/releases | ABI list and 16 KB alignment FACTCHECK: unverified |
| 31 | Apple 2.1, 2.3.1, 1.2, 3.1.1, 5.1.1(i); Play in-app privacy link and prominent disclosure; Play exempts E2E content only | https://developer.apple.com/app-store/review/guidelines/ ; https://support.google.com/googleplay/android-developer/answer/10144311 ; https://support.google.com/googleplay/answer/11416267 | verified; whether 1.2 and UGC apply is FACTCHECK: unclear |
| 32 | DSA hosting duties (Arts 11-12, 14, 16, 17) apply regardless of company size | https://eur-lex.europa.eu/eli/reg/2022/2065/oj | FACTCHECK: secondary analysis, needs counsel |
| 33 | Let's Encrypt certificates drop to 64 days (2027-02) and 45 days (2028-02); the Gen Y hierarchy is coming | https://isrg.org/post/from-90-to-45/ ; https://letsencrypt.org/2025/11/24/gen-y-hierarchy | verified |
| 34 | `onesafe-share` is private under a personal account; the monorepo is private; the public mirrors are pushed by hand, and the iOS mirror has no KMP | `git remote -v` (`tkubasik-luna`); https://github.com/LunabeeStudio/oneSafe6_iOS | verified by `gh` and the GitHub listing |
| 35 | The apps ship 14 locales; the share web and server texts are French only; the eligibility list is French/global | `M/oneSafe6_iOS/Modules/Assets/Strings/*.lproj`; `S/docs/p2p/SPEC.md:18`; `S/backend/src/eligibility.ts:15-25` | verified |

## 6. Top risks

1. **Claims and compliance gap.** Onboarding, the policy, the store labels and `M/CLAUDE.md:7` become false. Android has no in-app privacy link, and the service has no terms, legal notice or DSA intake. Reviewers and auditors will compare network traffic with the copy.
2. **Host lock-in and phishing look.** Shipping `example.com` in entitlements or manifests freezes it in installed binaries, and recipients are asked to e-mail a `.ovh` address.
3. **Byte-parity drift.** Normalization, nonce layout or container-head differences produce shares that fail with `auth` after a proof has already been spent. The vectors are untracked and SPEC rev 1a-r2 is dated today.
4. **Weak randomness.** If share keys or salts come from the iOS `SecureRandom` or `RandomKeyProvider`, keys become predictable and a salt collision means GCM nonce reuse.
5. **Secret leakage on device.**
   - Ktor `LogLevel.ALL` in devDebug logs `X-Share-Meta` (K2), `X-Share-K2`, the cookie and the ackToken.
   - Nav-route arguments end up in the saved state.
   - The else branch of `MainActivity` logs the full URI, fragment included.
   - Plaintext temp files: FileProvider, QuickLook, `openInInbox`.
6. **Version coupling.** Web-cadence rules (sig accepted at least 24 h, `X-Share-Client: 2`, 409 `reload`) break installed apps, production has no `/api/config` yet, and global force-upgrade would lock people out of their safe.
7. **Apple 2.3.1 vs ship-dark.** A reviewer also cannot complete a DKIM proof without a prepared path.
8. **Open-source promise drift.** Code placed in stripped folders becomes private, the mirrors lag by months, and the service code is under a personal account.
9. **Capacity.** There is no global storage cap on a single VPS, so a full disk takes down web and app shares together.
10. **Localization and trust.** French-only pages and mail, plus a French-centric provider list, mean low completion, phishing reports and burned proof attempts in other markets.
11. **Mobile networks.** IPv4 CGNAT shares one rate-limit bucket among many users. For native P2P (if built), NOHOST pushes traffic to TURN, which hits `relay_unavailable` beyond 4 relayed rooms.
12. **iOS lifecycle.** Logout on resign-active and suspension break any transfer that reads from the safe in the background. App-sender P2P shares die after the 15-min grace.
13. **Late ack.** If the ack waits for the item form, the share is purged as `unacked`, the ack gets 410, and the sender is never told the share was opened.
14. **Supply chain (only if Q10 = A).** Third-party libwebrtc prebuilts with their CVE cadence, 5 milestones apart between platforms, plus app-size growth and breakage of the Crashlytics-removal patch.

## 7. Touchpoints

**oneSafe6: KMP and build** (`M/`)
- New `oneSafe6_KMP/linkshare-{crypto,domain,repository,remote}/`; `settings.gradle.kts`; `oneSafe6_KMP/shared/build.gradle.kts:35-75`; `oneSafe6_KMP/shared/src/iosMain/kotlin/studio/lunabee/onesafe/di/KoinHelper.kt`
- `oneSafe6_KMP/domain/src/commonMain/.../common/FeatureFlags.kt:22-38`, `.../Constant.kt:31-32`, `.../qualifier/ForceUpgradeUrl.kt` (add a service-URL qualifier alongside); `oneSafe6_KMP/error/src/commonMain/.../` (new error type)
- `oneSafe6_KMP/common/src/{iosMain,macosMain}/.../SecureRandom.*.kt`, `.../commonMain/.../ByteArrayExt.kt`
- `oneSafe6_KMP/domain/src/jvmMain/.../{FileCryptoRepository,AddAndRemoveFileUseCase,FileSavingData}.kt`; `oneSafe6_KMP/remote/` (pattern only); `oneSafe6_KMP/local-room/src/appleTest/` (precedent)
- `gradle/libs.versions.toml` (ktor-client-okhttp/-darwin/websockets, cryptography-kotlin, WebRTC only if Q10 = A); `build.gradle.kts:66-77`; `buildSrc/src/main/kotlin/application-flavors.gradle.kts` (per-flavor `shareHost`)
- `oneSafe6_common/share-protocol/` (vendored spec and vectors); `opensource.py`; `CLAUDE.md:7,15,96`; `oneSafe6_KMP/CLAUDE.md:18`; `oneSafe6_Android/CLAUDE.md:156`

**oneSafe6: Android** (`M/oneSafe6_Android/`)
- `app/src/main/kotlin/studio/lunabee/onesafe/feature/itemactions/{GetSafeItemActionHelper,ComposeItemAction}.kt`, `feature/itemdetails/model/{SafeItemAction,FileFieldAction}.kt`, `feature/itemdetails/{ItemDetailsTextInformationRow,ItemDetailsFieldInformationRow,FileFieldSection,PhotoFieldSection}.kt`, `feature/fileviewer/FileViewerScreen.kt`, `feature/share/ShareNavGraph.kt`, `feature/share/file/ShareFileDestination.kt` (anti-pattern)
- `app/src/main/AndroidManifest.xml` (`ShareLinkActivity`, autoVerify `/s/`, `<queries>`); `MainActivity.kt` (extra-based branch, else-branch log at 358-364); `MainActivityViewModel.kt`
- `ime/android/src/main/AndroidManifest.xml` (FlorisBoard SEND filters); `FeatureFlagsModule.kt`; `OneSafeApp.kt:95-102`; `app/src/beta/.../crashlytics/CrashlyticsHelper.kt`
- `dependency-injection/src/main/kotlin/studio/lunabee/di/{RemoteModule,CryptoModule}.kt`; `feature/autolock/AndroidAutoLockAppChangeManager.kt`; `app/common-ui/.../utils/CoroutineWorkerExt.kt`; `app/common-ui/.../notification/OSNotificationManager.kt`
- `app/common-ui/src/main/res/values{,-fr}/strings.xml:72-73,274-275` (through Loco); settings privacy link; `crypto-android/src/androidTest/`; `benchmark-android/`

**oneSafe6: iOS** (`M/oneSafe6_iOS/`)
- `oneSafe/Views/SafeItemDetail/SafeItemDetailView.swift`, `Views/Common/ContextMenu/ContextMenuView.swift`, `Views/SafeItemCommon/SafeItemShareAlert/SafeItemShareAlertView.swift`, `Coordinators/Home/HomeCoordinator.swift`, `Views/Common/SafeItemFieldView/Readable/{SafeItemReadableFieldView,SafeItemReadableFileFieldView}.swift`
- `oneSafe/oneSafeApp.swift` (`handleUrl`), `oneSafe/oneSafeAppViewModel.swift:123-143`, `oneSafe/AppState/AppState.swift:88-129`
- `oneSafe/Resources/Entitlements/{oneSafe,oneSafe-Dev}.entitlements`; `oneSafe/Resources/InfoPlist/{Info,Info-Dev,Info-Plus}.plist` (ATS exception; `BGTaskSchedulerPermittedIdentifiers` only if Q10 = A); new `PrivacyInfo.xcprivacy`
- `Modules/CoreCrypto/{CoreCrypto,RandomKeyProvider}.swift`; `Modules/UseCases/{UseCase+File,UseCasesConstant,UseCase+Authentication}.swift`; `Modules/Protocols/Repositories/FeatureFlagRepository.swift`; `Modules/Assets/Strings/*.lproj/Localizable.strings:728`
- `Share/ShareViewController.swift` (later, Q5 D); `scripts/opensource_cleanup.yml`; `patches/crashlytics_remove.patch`; `license_plist.yml`; `oneSafe.xcodeproj/project.pbxproj:8792`

**onesafe-share: backend** (`S/backend/src/`)
- `server.ts:22-29,37-49` (`/api/config` fields, rate-limit `code`); `config.ts:30-54,82-85,104,108,130-137`; `db.ts:320-322`; `schema.sql` (per-share grace, client class)
- `routes/shares.ts:21,24-59,136-238,241-246,249-277`; `routes/verifications.ts:101-114,122-160,216-217,308,324`; `routes/signal.ts` (to be written: Origin only for cookies, bearer, denylist)
- `p2p/protocol.ts:11-15,139-148`; `p2p/sanitize.ts`; `inbound/{explain,rules,verify}.ts` (`rejectCode`, dual verify domain); `eligibility.ts:15-25`; `purge.ts`

**onesafe-share: web, deploy, docs** (`S/`)
- `web/public/create.js:101` (`linkBase`); `web/public/{index,s}.html` (legal links, localization); new `web/public/.well-known/{apple-app-site-association,assetlinks.json}` per environment; `web/default.conf.template:61-66`; `web/test/vectors/share-v2.json`, `web/test/gen-vectors.mjs`
- `docker-compose.prod.yml` (association files, log rotation); `deploy/nginx-demo.conf` (new host, certificate, verify-domain mail routing)
- `oneSafe6_common/share-protocol/SPEC.md` §1.1 (49-52), §2.3, §2.5, §2.10 (462), §3.8 (711-712), §4.1-4.2 (720-748), §4.7, §5.x, §11.1 (~2099); `p2p-decisions.md` rows 1, 2, 11; `p2p-ux-addendum.md` (U4, U8, U9-U11, O1b)

**External**
- `https://www.onesafe-apps.com/.well-known/{apple-app-site-association,assetlinks.json}` (fix `/bubbles`, drop `.dev`); `https://www.onesafe-apps.com/privacy`; the Notion manifesto behind `cgu_url`
- DNS and certificates for `share.` / `verify.onesafe-share.com`; App Store Connect (privacy label, export compliance, review notes); Play Console (Data safety, privacy link, foreground-service declaration); LunabeeStudio GitHub org (repo transfer, public spec repo)