# Tests navigateur (Playwright)

Parcours réels dans Chromium et Firefox, sur l'hôte, contre la stack locale (`http://localhost:8600`).
Contrat : `oneSafe6_common/share-protocol/SPEC.md` §12.4 et §13.2 (identifiants DOM), plus §18.11 et §18.13 pour la révision r3.

```bash
oss up                                   # la stack doit tourner
oss test-browser --install               # 1re fois : npm ci + navigateurs
oss test-browser -g @pr                  # ce que lance la CI à chaque PR
oss test-browser -g @nightly             # longs (1 Gio, reprise, coturn en pause…)
oss test-browser -p firefox              # un seul projet
# ou directement : cd e2e-browser && npm ci && npx playwright install chromium firefox && npm run test:pr
```

- Le setup global lance `docker compose restart backend` : derrière nginx, toutes les requêtes des navigateurs
  arrivent du même IP, et les limites par IP (création 30/h, vérifications 20/10 min, WS 20/min) seraient sinon
  partagées avec les exécutions précédentes. `E2E_SKIP_RESTART=1` le saute.
- La preuve DKIM du destinataire : `docker compose exec -T backend node dist/dev/simulate-reply.js --nonce … --from …`
  (nonce lu dans `#manual-to`). Destinataire `alice@dev.test` (zone DKIM factice, `DEV_DNS_ZONE=true`).
- Le mode Direct et l'accès des applications sont toujours actifs (plus de `P2P_MODE` ni de code bêta) : les tests
  Direct tournent toujours.
- Navigation : `gotoPage` (`support/flows.ts`) plutôt que `page.goto` dans les parcours Firefox. Firefox perd parfois
  la navigation d'un onglet neuf (`goto` ne se termine jamais, même avec `waitUntil: 'commit'`, alors que la page est
  chargée) ; `gotoPage` repasse alors par `about:blank` puis recharge l'URL.
- Relais forcé : sauté avec un message si le coturn de dev ne répond pas en STUN à l'adresse de `TURN_URLS`.
- Fichiers de test : flux de clé AES-CTR déterministe, générés une fois dans le dossier temporaire du système et
  passés par chemin (Playwright refuse les buffers ≥ 50 Mo).
- Aucun code de test n'est livré dans `web/public` : tout passe par `addInitScript` (`support/hooks.ts`) —
  `__ONESAFE_TEST__` (délais), enveloppe de `RTCPeerConnection` (relais forcé ou injoignable), altération d'une
  trame DATA, `showSaveFilePicker` vers un fichier OPFS, journal des `data-state` et des violations CSP.
- r3 (§18.13) : `ux-server.spec.ts` (stepper, étapes de la preuve, lien webmail de l'expéditeur, seul lien messagerie côté destinataire, animation, lien vers
  `/securite` depuis `s.html`), `ux-direct.spec.ts` (stepper et animation d'un transfert Direct, mouvement réduit,
  reprise sans nouvel e-mail après une erreur d'intégrité, un rechargement avant la réclamation ou pendant le
  transfert, second onglet tenu à l'écart, `auth_failed`), `remember-me.spec.ts` (plus de nom d’expéditeur, un ancien nom gardé est effacé, phrase et
  « Pourquoi ? » sous l’adresse du destinataire), `security-page.spec.ts` (aussi
  dans Firefox : manifeste `/hashes.json` recalculé côté test et côté page). Les enregistreurs `addInitScript`
  (`window.__e2e.steps`, `.attrs`, `.stepErrors`) suivent `aria-current`, `data-stage` et `data-anim` à chaque
  changement. Aucun test n'ouvre un webmail : seuls les `href` sont comparés.
- Destinataire Google Workspace (`<x>@gws.test`) : la preuve est signée par la clé par défaut
  `gws-test.<date>.gappssmtp.com` de la zone de dev (`simulateReply(…, { signingDomain })`, qui appelle
  `dist/dev/reply.js` dans le conteneur). Les indices Outlook / Microsoft 365 côté destinataire viennent d'une
  réponse interceptée : la page n'en tire aucun lien, seul « Ouvrir ma messagerie » reste (le classement lui-même est
  testé côté serveur, cas 25).
- r4 (`oneSafe6_common/share-protocol/AMENDMENT-item.md`, `AMENDMENT-native.md` §17.2) : `items.spec.ts` (Chromium) — partage `item`
  construit dans la page avec `crypto.js` à partir du vecteur `i-basic` et créé par l'API (champs masqués,
  « Afficher », copie, accusé), paquet d'élément (`itemBundle`, avertissement `#bundle-note`), type inconnu
  (`#unsupported-type`, aucun accusé, session gardée), langue anglaise (contexte `locale: 'en-US'`, option `locale`
  de `peers.open`) sur les trois pages, section `#application` de `/securite`, et copie « rouvrir oneSafe » d'un
  partage Direct créé avec `X-Share-App` (toujours exécuté). Seul le cas `item`
  fait une vraie preuve ; les autres remplacent preuve, claim et accusé dans la page (`stubProof`,
  `support/items.ts`) pour tenir dans le budget ci-dessous.
- Budget par IP d'une exécution `@pr` complète (backend redémarré au début) : environ 26 créations de partage sur
  30/h et 19 vérifications sur 20/10 min. Un nouveau test qui crée un partage ou une preuve doit en tenir compte.
- Chaque test échoue s'il voit une violation CSP. Rapport et traces : `playwright-report/`, `test-results/`
  (`npm run report`).

| Variable | Défaut | Rôle |
|---|---|---|
| `E2E_BASE_URL` | `http://localhost:$WEB_PORT` | URL de la webapp |
| `E2E_SKIP_RESTART` | — | `1` : pas de redémarrage du backend |
| `E2E_RECIPIENT` | `alice@dev.test` | destinataire des partages |
| `TURN_URLS` | `.env` | coturn à sonder |

Vérification de type : `npm run typecheck`.
