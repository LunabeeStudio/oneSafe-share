# P2P mode — UX addendum (grill-me fork session, 2026-10-13)

Complements [p2p-decisions.md](p2p-decisions.md). Goal: make the flow easier without weakening the guarantees.
Context given by the user: the target is a **single share** (not repeat recipients); the recipient typically has **webmail open on the same computer**.

## Locked

| # | Item | Decision |
|---|---|---|
| U1 | Webmail compose links | Next to "Ouvrir ma messagerie", offer pre-filled compose links for webmail, chosen from the recipient domain: Gmail (`gmail.com`, `googlemail.com`, Google Workspace via `usesGoogleMx`), Outlook (`outlook.*`, `hotmail.*`, `live.*`, `msn.com`, Microsoft 365). Same for the sender when sending the share link. Zero security change: proof is still a DKIM-signed mail from the exact address. Primary path on desktop. |
| U2 | QR code to phone | Dropped (recipient's webmail is on the same computer). |
| U3 | Cross-share identity session | Dropped (single-share target). |
| U4 | Live proof progress | New SSE stages on the recipient page: "e-mail reçu" → "vérification de la signature" → "validé" / rejected reason. Server emits a `received` event when the proof mail arrives, before the verdict. |
| U5 | Transfer animation | Animated progress during sharing (both sides; P2P and server mode) with a completion animation. Uses the oneSafe visual identity (Jamy illustrations in `web/public/img/`). Respects `prefers-reduced-motion`; progress stays readable as text + `<progress>`. CSS-only (CSP: no inline, no third-party). |
| U6 | Steps overview | A stepper showing every step of the journey and the current one, on both pages. Sender: créer → envoyer le lien → (P2P: rester en ligne) → destinataire vérifié → transfert → terminé. Recipient: ouvrir → prouver par e-mail → (P2P: connexion) → enregistrer/afficher → terminé. Accessible (`aria-current="step"`, list semantics). |
| U7 | "Pourquoi c'est sûr" page | Side page explaining the design in plain French: K1 in the fragment never reaches the server, K2 only after DKIM proof, one read, server never stores P2P bytes, IP visibility in direct mode, what the server can and cannot see, limits (`Écarts assumés`). Linked from both pages. Source-code link: see open question O1. |

| U8 | Source-code link (was O1) | The share code will be published later in the public oneSafe repos (both already public, Apache-2.0): <https://github.com/LunabeeStudio/oneSafe6_SDK_Android> and <https://github.com/LunabeeStudio/oneSafe6_iOS>. The page links to both and states honestly that oneSafe is open source (Apache-2.0) and that the oneSafe Share code **will be** published there — no claim that the running code is already public. A "Version en cours" block shows the running git SHA (from `/api/health`) and the sha256 of the served JS (`crypto.js`, `p2p/*.js`) so it becomes verifiable as soon as the code is published. URLs in config (`SOURCE_REPOS`), not hard-coded. |

| U9 | Proof window (was O2) | 10 → **20 min** to send the proof mail (`verificationTtlMinutes`). Nonce stays single-use, cookie-bound, wrong `From` rejected. |
| U10 | Verified session while sender offline (was O3) | Direct mode: the recipient's verified session stays valid while the sender is OFFLINE, up to the sender grace, **capped at 30 min after the proof**. Server deadline for 'verified' follows this cap. |
| U11 | Re-claim after a drop (was O4) | Direct mode, **same share, same browser**: re-claims within **30 min after the proof** need no new e-mail (same HttpOnly verification cookie). The 3-claim cap per share still applies. Amends decision 7 ("each claim needs a fresh DKIM proof") for that window only. |
| U12 | Remember the sender (was O5) | "Se souvenir de moi" checkbox, **unchecked by default**, on the sender form: when checked, name + e-mail saved in `localStorage` (try/catch, renders fine without it); unchecking clears them. |

## Open

- O1b — the web client JS (the part that carries the E2E guarantee in the browser) is not in the Android/iOS repos. For the hash check to be verifiable, the web client must be published too (location to decide by Lunabee).
