# OneSafe Share — MVP

Envoyer un texte ou un fichier sensible à une adresse e-mail, que **seul le propriétaire de la boîte** peut ouvrir.
Pas de mot de passe, pas de second canal : le destinataire prouve son identité en **envoyant** un e-mail
depuis sa boîte, signé DKIM par son fournisseur. Spec : *Partage sécurisé — preuve d'identité par réponse DKIM*.

Deux modes d'envoi : **Serveur** (25 Mo max, le chiffré est déposé sur le serveur) et **Direct** (pair à pair
WebRTC, pas de limite de taille, l'expéditeur et le destinataire doivent être en ligne en même temps : l'onglet de
l'expéditeur reste ouvert jusqu'à la fin du transfert). Contrat du mode Direct :
[`oneSafe6_common/share-protocol/SPEC.md`](../oneSafe6_common/share-protocol/SPEC.md).

```
web (nginx, statique + WebCrypto) ──/api──▶ backend (Node 22 + Fastify + mailauth) ──▶ postgres
                                              ▲ SMTP :2525 (MX du domaine verify.)
                                              └─ POST /inbound/email (webhook HMAC)
                                              ──▶ mailpit (notifications expéditeur, dev)

mode Direct : navigateur ◀══ WebRTC DataChannel (chiffré share-v2) ══▶ navigateur
              signalisation : WebSocket /api/…/signal, relayée entre instances par LISTEN/NOTIFY
              STUN / TURN : coturn :3478 (service `turn`)
```

## Démarrage

```bash
./local-dev/install-oss.sh --link   # installe la CLI `oss` (venv + ~/.local/bin/oss)
oss setup                           # crée .env (secrets frais), doctor, build
oss up                              # démarre tout
oss                                 # menu interactif
```

| URL | |
|---|---|
| http://localhost:8600 | Webapp (création + page destinataire `/s/<id>#<K1>`) |
| http://localhost:8625 | Mailpit (notifications envoyées à l'expéditeur) |
| smtp://localhost:2525 | Réception des preuves (`verify+<nonce>@verify.onesafe.test`) |
| localhost:5442 | Postgres (`onesafe` / mot de passe dans `.env`) |
| udp/tcp :3478 | coturn (STUN/TURN du mode Direct) |

### Tester le parcours en local

En dev, `DEV_DNS_ZONE=true` active une **fausse zone DNS `*.test`** côté backend (clé DKIM 2048 bits
générée au démarrage du conteneur) : `dev.test` (`p=reject`), `weak.test` (`p=none`, comme gmail.com),
`nodmarc.test` (pas de DMARC → refusé à la création), `custom.test` (`p=none`, domaine non répertorié →
avertissement expéditeur). Toute la vérification tourne pour de vrai.

1. Créer un partage pour `alice@dev.test` sur http://localhost:8600, ouvrir le lien.
2. Cliquer « Prouver que c'est moi ».
3. `oss reply` → choisir la vérification + un scénario (valide, From falsifié, corps modifié, rejeu, autre boîte).
4. La page affiche « E-mail reçu » → « Vérification de la signature » → « Validé » (ou la règle violée).
   `oss inbound` montre le journal.

Indices webmail en dev : `gws.test` (MX Google, accepté comme Workspace) donne l'indice `gmail` (lu par les apps ;
la page web de preuve n'affiche que « Ouvrir ma messagerie ») ; `m365.test` (MX Microsoft 365, sans DMARC : refusé à
la création) ne sert qu'aux tests du classement. En local, la preuve passe toujours par `oss reply`.

`oss test` lance les tests d'acceptation (critères de la spec) contre la stack.

Mode Direct en local (toujours actif, sans code bêta) :
Choisir « Direct » pour un fichier, garder l'onglet ouvert, ouvrir le lien dans un autre navigateur ou une fenêtre
privée, faire la preuve (`oss reply`), puis cliquer « Enregistrer ». Firefox sur `http://localhost` ne collecte
aucun candidat ICE (sans permission micro/caméra il ne garde que l'adresse de la route par défaut, qu'il cherche à
partir de l'hôte de la page) : pour le tester à la main, `permissions.default.microphone = 1` dans `about:config`
(les tests navigateur le font). En production le problème ne se pose pas.

## CLI `oss`

```
oss                 menu interactif (Stack / Dev / Data / Setup)
oss up [--no-build] build + démarre db, mail, backend, turn, web
oss down            arrête (volume DB conservé)
oss restart [-t web|backend|db|mail|turn] [--build]
oss status          état des services
oss logs [-t backend] [-n 200] [--no-follow]
oss open [web|mail]
oss reply [-s valid|unsigned|tampered|replay|wrong-box] [--nonce …] [--from …]
oss test            tests d'acceptation (serveur, dans le conteneur backend)
oss test-unit       tests unitaires crypto + moteur P2P (node --test, Node 22+)
oss test-browser [-p chromium|firefox] [-g @pr|@nightly] [--install]
                    tests navigateur Playwright (e2e-browser/)
oss check-eml F…    lot 1 : règles DKIM 1–4 sur de vrais .eml (DNS réel)
oss shares | oss inbound | oss psql
oss share-close <id|lien> [--prod]    ferme un partage tout de suite (abus, opérateur)
oss stats [--days N] [--prod] [--json]       transferts des deux modes : nombre et taille, en cours et passés
oss p2p-stats [--days N] [--prod] [--json]   statistiques des transferts Direct
oss reset [-y]      efface la base (down -v)
oss setup | oss doctor | oss ping
```

Même architecture que `lidf` : Typer + Rich + Questionary, une action = un fichier dans
`local-dev/oss/src/oss/actions/` (auto-découverte, aucun registre à modifier).

`oss` complète automatiquement un `.env` antérieur au mode Direct avant chaque commande (`TURN_SECRET` hex,
`TURN_URLS`/`STUN_URLS` sur l'IPv4 LAN de la machine : Firefox ignore les serveurs
ICE en loopback). Sans `oss`, `docker compose` refuse de démarrer tant que `TURN_SECRET` est vide.

## Cryptographie (`share-v2`, les deux modes)

```
K1, K2       = 32 octets aléatoires (navigateur) ; lien = /s/{shareId}#{base64url(K1)}
en-tête      = 24 o en clair : "OS" ‖ version 0x02 ‖ flags ‖ réservé ‖ sel (16 o tirés à chaque chiffrement)
clé          = HKDF-SHA256(K1 ‖ K2, salt = sel,
                           info = "share-v2" ‖ 0x00 ‖ mode ‖ shareId ‖ destinataire (trim + minuscules) ‖ en-tête)
enregistrem. = AES-256-GCM par blocs de 65 472 o de clair, nonce = index (88 bits) ‖ drapeau « dernier »
ack          = HKDF-SHA256(K1 ‖ K2, salt = shareId, info = "share-v2-ack") ; le serveur ne garde que sha256(ack)
```

Format exact, vecteurs de test (`web/test/vectors/share-v2.json`) et règles du décodeur :
[`oneSafe6_common/share-protocol/SPEC.md` §2](../oneSafe6_common/share-protocol/SPEC.md). Le clair est un conteneur `u32 longueur | en-tête JSON {v, type, name,
mime, size} | contenu` : le nom et le type d'un fichier sont chiffrés avec lui. Chiffrement en flux : un fichier
Direct est lu et écrit par blocs (sauf destination mémoire, plafonnée). Troncature, réordonnancement et données en trop sont détectés
(index, drapeau « dernier », taille annoncée).

r4 (applications oneSafe, [`oneSafe6_common/share-protocol/AMENDMENT-item.md`](../oneSafe6_common/share-protocol/AMENDMENT-item.md)) : trois formes de plus, que
seules les applications envoient et que la page destinataire sait afficher (le serveur ne voit toujours rien) :

- conteneur `item` (`{"v":2,"type":"item","size":n}`, mode Serveur seulement) : un élément du coffre en JSON
  (`{"v":1,"name","icon?","fields":[{"label","kind","value","secret"}]}`, ≤ 1 Mio, ≤ 1024 champs). La page affiche le
  nom, l'icône (PNG ou JPEG reconnus à leurs octets magiques, en URL `data:` du type détecté, jamais SVG/HTML : CSP
  `img-src 'self' data:` inchangée) et une ligne par champ avec « Copier » ; un champ `secret` ou d'un type sensible
  (`password`, `creditCardNumber`, `iban`, `socialSecurityNumber`, `otp`) est masqué, sa valeur n'entre dans le DOM
  qu'au clic sur « Afficher » ; un type inconnu s'affiche comme du texte ; aucune valeur dans l'URL, le titre ou la
  console. Puis accusé de réception comme pour un texte ;
- « paquet d'élément » : un conteneur `file` (zip) avec `"itemBundle":true` (Serveur ou Direct) : téléchargement
  normal + l'avertissement « Ce fichier contient un fichier texte avec les valeurs en clair… » ;
- un `type` inconnu (version future) → code `unsupported_type`, distinct de `bad_container` : message « Ce contenu
  nécessite une version plus récente… », la session, K1 et l'entrée stockée sont gardées, **aucun accusé**.

Vecteurs : `web/test/vectors/item-v1.json` (référence Python indépendante `web/test/tools/item_v1_vectors.py`,
copie à l'identique de celle du monorepo), vérifiés octet par octet par `web/test/item.test.mjs`.

Le serveur garde K2 (rechiffrée au repos par `ONESAFE_KEK`, substitut KMS du MVP), jamais K1. K2 n'est remise
qu'à la session navigateur (cookie `HttpOnly` lié au nonce) après une preuve DKIM valide. Modèle de lecture
(les deux modes) : `claim` remet K2 (et le chiffré en mode Serveur) **sans** consommer la lecture ; la lecture
n'est comptée qu'à l'accusé de réception (le destinataire, après avoir tout déchiffré, envoie `ack` ; le serveur
compare son sha256 à l'engagement reçu à la création). Alors chiffré et K2 passent à `NULL`. Sans accusé, le mode
Serveur détruit chiffré et K2 10 min après le `claim`. 3 ouvertures (`claim`) max par partage, chacune avec une
nouvelle preuve DKIM, sauf, en mode Direct, une nouvelle tentative depuis le même navigateur dans les 30 min
suivant la preuve (même cookie `HttpOnly`, `POST /api/verifications/:nonce/resume`). Le destinataire a **20 minutes**
pour envoyer l'e-mail de preuve (nonce à usage unique, lié au cookie ; un `From` différent est refusé).

## Parcours (les deux pages)

Contrat détaillé : [`oneSafe6_common/share-protocol/SPEC.md` §18](../oneSafe6_common/share-protocol/SPEC.md). Aucun script ni style en ligne, aucune ressource
tierce : la CSP reste inchangée.

- **Étapes** : une liste d'étapes sur chaque page (`<ol>`, étape courante en `aria-current="step"`, état
  aussi donné en texte masqué, jamais par la couleur seule). Expéditeur : créer → envoyer le lien → (Direct : rester
  en ligne) → destinataire vérifié → transfert → terminé. Destinataire : ouvrir → prouver par e-mail → (Direct :
  connexion) → enregistrer / afficher → terminé. Les étapes Direct sont masquées en mode Serveur.
- **Liens webmail** : à côté de « Envoyer depuis ma messagerie » (expéditeur, lien complet), un bouton « Envoyer
  avec Gmail ou Outlook » ouvre la fenêtre de rédaction du webmail dans un nouvel onglet. Côté destinataire, la page
  web de preuve n'offre que « Ouvrir ma messagerie » (e-mail pré-rempli : à, objet, corps) et la copie manuelle ;
  l'indice de la création de vérification sert aux apps natives. Le fournisseur est **indiqué
  par le serveur** (`webmail` dans `GET /api/eligibility` et dans la réponse de création de vérification ; code :
  `backend/src/webmail.ts`), jamais deviné par le navigateur (aucune requête DNS ni vers le webmail depuis la page) :
  Gmail pour `gmail.com`, `googlemail.com` et Google Workspace (MX Google), Outlook pour `outlook.*`, `hotmail.*`,
  `live.*`, `msn.com`, Microsoft 365 pour un MX `*.mail.protection.outlook.com`. Sans indice (autre fournisseur, pas
  d'e-mail expéditeur, réponse DNS au-delà de 1,5 s), pas de bouton. Sur ordinateur le bouton webmail passe en
  premier, sur mobile la messagerie de l'appareil reste en premier. Aucun changement de sécurité : la preuve reste un
  e-mail signé DKIM depuis l'adresse exacte.
- **Preuve en direct** : dès que l'e-mail de preuve arrive, avant le verdict, le serveur note `received_at` et le
  SSE envoie `{"status":"pending","stage":"received"}` ; la page affiche « E-mail reçu » → « Vérification de la
  signature » → « Validé » ou le motif du refus. Le SSE ne saute jamais l'étape `received` d'une preuve envoyée ; le
  polling de secours (2 s) renvoie les mêmes états mais peut passer directement au verdict. Le compte à rebours
  (20 min) reste hors de la zone annoncée aux lecteurs d'écran (annonces à 5 min, 1 min et 0).
- **Animation du transfert** : illustrations Jamy (`web/public/img/`) animées en CSS seul pendant le chiffrement /
  dépôt (Serveur) ou le transfert (Direct), des deux côtés, puis un court moment « terminé ». Bouton « Mettre
  l'animation en pause » ; rien ne bouge avec `prefers-reduced-motion`. Le texte et la `<progress>` restent la
  référence (l'animation est `aria-hidden`).
- **Pas de nom d'expéditeur** : le formulaire ne demande ni nom ni e-mail à l'expéditeur ; une ancienne entrée
  `localStorage['oss.sender']` (le nom gardé par une version précédente) est effacée au chargement. Sans stockage
  disponible, le formulaire fonctionne pareil. Sous l'adresse du destinataire, une phrase et « Pourquoi ? » disent
  pourquoi elle est nécessaire et pourquoi c'est l'expéditeur qui envoie le lien.
- **Reprise côté destinataire (Direct)** : la page garde `localStorage['oss.rx.<shareId>']` (nonce et indice
  webmail ; adresse, objet et corps de l'e-mail de preuve seulement tant que la preuve est en attente ; jamais K1, K2
  ni le cookie), effacé à la fin, sur refus ou au bout de 50 min. Un rechargement reprend seul une preuve en attente
  (un e-mail déjà envoyé débloque toujours la page) ou une session vérifiée pas encore ouverte ; un rechargement
  pendant le transfert propose « Reprendre la réception (sans nouvel e-mail) ». Un seul onglet par
  partage : un second onglet du même navigateur affiche « Ce partage est déjà ouvert dans un autre onglet ».
- **Français / anglais** (r4, `web/public/i18n.js`) : chaque page choisit sa langue d'après `navigator.languages`
  (première entrée `fr*` ou `en*` ; aucune → anglais), jamais d'après l'URL ni le partage, et règle `<html lang>`.
  Le français reste le texte écrit dans le HTML ; l'anglais le remplace au chargement (`data-i18n`,
  `data-i18n-attr`, aucun script en ligne). Les textes des scripts passent par `t(clé)` ; une erreur du serveur est
  affichée d'après son `code` (table FR/EN d'`AMENDMENT-native.md` §8.3), le texte du serveur (déjà dans la langue
  du navigateur via `Accept-Language`) seulement pour un code inconnu. Le message d'invitation de l'expéditeur suit
  la langue de sa page. `web/test/i18n.test.mjs` vérifie que les deux dictionnaires ont les mêmes clés et que chaque
  clé utilisée existe.
- **Expéditeur dans l'application** (Direct) : `/meta.senderKind = "app"` → la page dit « L'expéditeur doit
  rouvrir oneSafe pour que le transfert démarre » au lieu de « rouvrir sa page », et « Direct (depuis l'application
  oneSafe) ».

### Page « Pourquoi c'est sûr » (`/securite`)

Page statique en français simple (anglais selon le navigateur), liée depuis les deux pages (nouvel onglet, pour ne pas couper un transfert ni une
preuve en attente) : les deux moitiés de clé (K1 dans le fragment, jamais envoyée au serveur ; K2 remise seulement
après la preuve DKIM), une seule lecture, le mode Direct (le serveur ne stocke jamais les octets d'un transfert
direct ; IP visible), l'application oneSafe (section `#application` : même protocole, contenu reçu directement
dans le stockage chiffré du coffre, clés et session chiffrées par le coffre puis effacées, même compte rendu
anonyme), ce que le serveur voit et ne voit pas (dont le type d'application et sa version), limites assumées (reprises de « Écarts assumés »), liens
vers les dépôts `SOURCE_REPOS` (oneSafe est open source sous Apache-2.0 ; le code de oneSafe Share **sera** publié
dans ces dépôts, la page ne dit jamais qu'il l'est déjà) et bloc « Version en cours » : SHA du build
(`/api/health`) et sha256 des fichiers servis. L'image `web` génère au build le manifeste `/hashes.json` (sha256 de
chaque `.js` / `.html` servi, dont `crypto.js` et `p2p/*.js`, + agrégat) ; la page recalcule ces empreintes dans le
navigateur (WebCrypto) et affiche les deux. Un build `dev` ou `-dirty` est signalé comme invérifiable ; en-têtes
(CSP), styles et images ne sont pas couverts. Agrégat reproductible depuis le dépôt :

```bash
cd web/public && find . -type f \( -name '*.js' -o -name '*.html' \) | sed 's|^\./||' | LC_ALL=C sort | xargs sha256sum | sha256sum
```

Ces empreintes ne seront vérifiables par un tiers qu'une fois le code du client web publié (emplacement à décider,
voir « Ouvert » : O1b). D'ici là, elles disent seulement que ce que la page a reçu correspond au manifeste annoncé.

## Mode Direct (P2P)

- L'expéditeur choisit « Direct » pour un fichier (imposé au-delà de 25 Mo ; un texte reste en mode Serveur). Le
  partage est lié à son onglet : fermer la page ou « Arrêter » ferme le partage ; une perte de connexion le met
  hors ligne avec 15 min de grâce. Pendant ce temps la session vérifiée du destinataire reste valable, au plus
  30 min après sa preuve (`verification.deadline_at` = preuve + 30 min en Direct, + 5 min en mode Serveur, borné
  par l'expiration du partage) : le transfert démarre dès que l'expéditeur revient.
- Signalisation par WebSocket (`/api/shares/:id/signal` pour l'expéditeur, `/api/verifications/:nonce/signal`
  pour le destinataire), relayée entre instances par Postgres `LISTEN/NOTIFY`. Le serveur n'annonce `peer-ready`
  et ne remet des identifiants TURN qu'une fois le destinataire **vérifié DKIM** connecté : aucune IP n'est
  échangée avant la preuve. SDP et candidats ICE sont assainis par le serveur.
- Transfert (protocole OSP/1) sur un DataChannel WebRTC : confirmation de clé liée aux empreintes DTLS des deux
  pairs (un serveur de signalisation malveillant ne reçoit jamais le chiffré), puis métadonnées chiffrées, clic
  « Enregistrer » du destinataire, données avec contrôle de flux, accusé de réception.
- ICE : `iceTransportPolicy: 'all'` (direct si possible, sinon relais coturn). L'expéditeur ne crée sa
  `RTCPeerConnection` qu'à `peer-ready` ; candidats `host` en mDNS uniquement, `srflx`/`relay` en IP publique
  (plages privées et spéciales refusées, `raddr` effacé). **Visibilité IP** : une fois la preuve faite, chaque côté
  voit l'IP publique de l'autre (sauf relais) ; les deux pages Direct l'annoncent : côté expéditeur, la carte d'état
  du partage direct (`#p2p-privacy`, « Le destinataire pourra voir votre adresse IP. »), pas le formulaire, dont
  l'aide du mode Direct dit « Pair à pair, non stocké chez nous » ; côté destinataire, l'accueil avant la preuve
  (`#p2p-privacy`). Pas d'option « Masquer mon IP » en 1a.
- Destination côté destinataire : `showSaveFilePicker` (Chromium bureau), sinon service worker sous `/dl/<id>`
  (Firefox, Android), sinon mémoire (1 Gio bureau, 256 Mio mobile, vérifié avant la preuve). Safari et tous les
  navigateurs iOS utilisent la mémoire en 1a.
- Repli : si la connexion échoue et que le fichier fait 25 Mo ou moins, l'expéditeur peut déposer le chiffré sur
  le serveur (`PUT /api/shares/:id/ciphertext`), même lien ; la session déjà vérifiée du destinataire l'ouvre
  sans nouvelle preuve.
- Le mode Direct est **toujours actif** : plus de `P2P_MODE` (`off` / `internal` / `on`) ni de `P2P_BETA_CODE` ;
  l'option « Direct » est proposée pour tout fichier (Serveur par défaut jusqu'à 25 Mo, Direct obligatoire au-delà)
  dès que le navigateur a WebRTC. Un `betaCode` envoyé par un ancien client est ignoré ; une variable `P2P_MODE`,
  `P2P_BETA_CODE`, `APP_ANDROID_MODE` ou `APP_IOS_MODE` restante est ignorée (avertissement au démarrage).
  `GET /api/config` garde `p2p: "on"` (constant, obsolète : le parseur de l'application l'exige). `/api/health`
  renvoie le SHA du build et échoue tant que la connexion `LISTEN` est coupée.

### Variables d'environnement

| Variable | Défaut | Rôle |
|---|---|---|
| `UPLOAD_MAX_CONCURRENT` | `8` | envois de contenu chiffré lus en même temps (chacun jusqu'à ~25 Mio en mémoire) ; au-delà : 503 `server_busy` |
| `UPLOAD_BYTES_PER_HOUR` | `536870912` | octets de contenu chiffré qu'un client (adresse IPv4 ou /48 IPv6) peut envoyer par heure ; au-delà : 429 `rate_limited` |
| `UPLOAD_MAX_STORED_BYTES` | `10737418240` | octets de contenu chiffré stockés, tous partages confondus, à régler selon le disque de la base ; au-delà : 507 `storage_full` |
| `P2P_SENDER_GRACE_MIN` | `15` | grâce (min) d'un expéditeur hors ligne |
| `P2P_APP_SENDER_GRACE_MIN` | `15` | même grâce pour un expéditeur dans l'app oneSafe Share (pas de reprise après la fin de l'app) |
| `P2P_MAX_RELAY_ROOMS` | `4` | partages relayés simultanés (les deux côtés connectés, identifiants TURN encore valides) avant de ne plus remettre d'identifiants TURN |
| `P2P_IP_DENYLIST` | vide | IP ou CIDR refusés (création Direct, WebSocket, repli) |
| `P2P_SW_SINK` | `on` | `off` désactive le téléchargement par service worker |
| `TURN_SECRET` | — | `static-auth-secret` coturn, hexadécimal (`openssl rand -hex 32`) |
| `TURN_URLS` / `STUN_URLS` | vide | URLs ICE remises aux navigateurs ; `TURN_URLS` vide = STUN seul |
| `TURN_TTL` | `900` | durée de vie (s) des identifiants TURN |
| `TURN_MAX_MINTS_PER_ROLE` | `3` | noms d'utilisateur TURN distincts par côté et par partage (un par essai sur une connexion stable) |
| `TURN_MAX_BPS` | `3125000` | débit max coturn par session, en **octets/s** (25 Mbit/s) |
| `TURN_USER_QUOTA` / `TURN_TOTAL_QUOTA` | `12` / `120` | allocations coturn par nom d'utilisateur / au total (prod : `TURN_TOTAL_QUOTA=800`) |
| `TURN_PORT` | `3478` | port publié en dev, vérifié par `oss doctor` |
| `ABUSE_CONTACT` | vide | e-mail ou URL affiché sur les deux pages |
| `GIT_SHA` | `dev` | build affiché par `/api/health` et `/api/config`, label d'image |
| `PUBLIC_WS_ORIGIN` | `ws://localhost:8600` | origine WebSocket ajoutée au CSP `connect-src` (prod `wss://share.example.com`) |
| `SOURCE_REPOS` | les trois dépôts oneSafe | URLs `https://` séparées par des virgules (5 max) liées depuis la page « Pourquoi c'est sûr » ; non définie : `oneSafe-share`, `oneSafe6_SDK_Android` et `oneSafe6_iOS` ; définie vide : aucun lien ; valeur invalide : refus de démarrer |

### coturn

Service `turn` (image épinglée par digest), configuré par `deploy/turnserver.dev.conf` et
`deploy/turnserver.prod.conf` : identifiants REST éphémères (`use-auth-secret`), pas de TLS (le 443 est un projet
séparé), pas de relais TCP, quotas `TURN_USER_QUOTA` / `TURN_TOTAL_QUOTA` passés en ligne de commande, allocations
non rafraîchies libérées après 10 min (`max-allocate-lifetime=600`), relais interdit vers les plages privées et
spéciales. Un partage peut tenir au plus 2 × `TURN_MAX_MINTS_PER_ROLE` × `TURN_USER_QUOTA` allocations (72 par
défaut) : en prod `TURN_TOTAL_QUOTA=800` (840 ports de relais) en limite la part à 9 %. En dev seul 3478 udp/tcp est publié : seul le relais relais↔relais fonctionne (tests en relais forcé).

## Exploitation du mode Direct

- Fermer un partage (abus) : `oss share-close <id> [--prod]` (= `node dist/p2p/admin.js close <id>`).
- Statistiques (sans IP, e-mail ni nom de fichier, 30 jours) : `oss p2p-stats [--days N] [--prod]`.
- Interrupteurs (il n'y a plus de mode `off` / `internal`) : liste de refus `P2P_IP_DENYLIST`,
  `oss share-close <id>`, `TURN_URLS` vide (STUN seul), ou arrêt du service. Aussi : `P2P_SW_SINK=off` ;
  `KILL = true` dans `web/public/sw.js` (le service worker se désinstalle).
- **Retour arrière** : ne jamais redéployer une version antérieure à celle-ci tant que des lignes P2P existent
  (format v1 purgé au démarrage, schéma étendu).

## Applications oneSafe (Android, iOS) — r4

Contrat : [`oneSafe6_common/share-protocol/AMENDMENT-native.md`](../oneSafe6_common/share-protocol/AMENDMENT-native.md) (native-1 … native-13). Les applications
parlent le même protocole (share-v2, signalisation, OSP/1 sur DataChannel WebRTC, coturn) que les pages ; ce qui
change côté service :

- **Identification** : chaque requête d'une application porte `X-Share-App: android/<versionCode>` ou
  `ios/<CFBundleVersion>` (les pages ne l'envoient jamais). Malformé → 400 `bad_app` ; build sous `minClient` →
  **426 `upgrade_required`** (aussi sur `/api/config` et avant les WebSocket). L'accès des applications n'a pas
  d'interrupteur par plateforme (plus de `APP_*_MODE` ni de 503 `app_disabled`). `/api/config` ajoute
  `minClient`, `softClient`, `linkBase`, `appP2pTtlHours`, `protocols`.
- **Session destinataire** : les applications ne gardent aucun cookie ; la création de vérification leur rend un
  `sessionToken`, envoyé ensuite en `Authorization: Bearer` (status, events, claim, ack, resume, WebSocket
  destinataire, sans contrôle d'`Origin`). Les pages gardent le cookie, renommé `__Host-osv_<nonce>` (`Path=/`).
- **Expéditeur dans l'application** (Direct) : durée 1/2/8 h, grâce hors ligne courte
  (`P2P_APP_SENDER_GRACE_MIN`, 15 min) : l'app ne reprend pas un partage après la fin de son processus,
  `GET /api/shares/:id/status` pour le statut côté expéditeur.
- **Erreurs** : tout refus porte `{error, code}` ; `error` en français ou en anglais selon `Accept-Language`
  (absent ou vide → français ; sinon la plage `fr`/`en` de plus fort `q`, le joker `*` valant français ; aucune →
  anglais ; une plage `q=0` n'est jamais retenue).
- **Liens d'application** : `GET /.well-known/apple-app-site-association` et `/.well-known/assetlinks.json`,
  servis par le backend depuis `APPLINKS_*` (404 si vide ou pour un autre `Host` que celui de `PUBLIC_URL`). Le
  nginx de l'app les transmet par deux `location =` exactes (`web/default.conf.template`), sans redirection ; le nginx
  de l'hôte les transmet par son `location /` (n'y ajouter aucune redirection de `/.well-known/`). Les applications
  ne revendiquent que `/s/*`. Vérifier après déploiement :
  `curl -si https://<hôte>/.well-known/assetlinks.json` (200, `application/json`, pas de 3xx),
  `https://app-site-association.cdn-apple.com/a/v1/<hôte>` (cache Apple) et `adb shell pm get-app-links <package>`.
- **Domaines** : démo `share.example.com` + `verify.example.com` (vhost `deploy/nginx-demo.conf`,
  inchangé) ; production `onesafe-share.com` + `verify.onesafe-share.com`, déploiement et base séparés, vhost
  `deploy/nginx-onesafe-share.com.conf` (même forme ; prérequis DNS/MX, certificat, port et TURN en tête du
  fichier).

| Variable (backend) | Défaut | Rôle |
|---|---|---|
| `APP_ANDROID_MIN_CLIENT` / `APP_IOS_MIN_CLIENT` | vide | build minimal (`versionCode` / `CFBundleVersion`) : en dessous → 426 `upgrade_required` |
| `APP_ANDROID_SOFT_CLIENT` / `APP_IOS_SOFT_CLIENT` | vide | build en dessous duquel l'application peut suggérer une mise à jour |
| `APPLINKS_IOS_APP_IDS` | vide | `<TeamID>.<bundleId>` séparés par des virgules (démo `VH79XGK7M2.studio.lunabee.oneSafe.ios.dev`, production `VH79XGK7M2.studio.lunabee.oneSafe.ios,VH79XGK7M2.studio.lunabee.oneSafeShare.ios`, l'app oneSafe Share comprise) ; vide → 404 |
| `APPLINKS_IOS_APP_CLIP_IDS` | vide | App Clips que les liens de partage peuvent lancer (entrée `appclips` du même fichier), même format (production `VH79XGK7M2.studio.lunabee.oneSafeShare.ios.Clip`) ; vide → pas d'entrée |
| `APPLINKS_ANDROID` | vide | `<package>=<SHA-256>[\|<SHA-256>…]` séparés par des virgules (démo `studio.lunabee.onesafe.dev=…,studio.lunabee.onesafe=…`, production `studio.lunabee.onesafe=…,studio.lunabee.onesafe.share=…,studio.lunabee.onesafe.share.dev=…`, les apps oneSafe Share comprises : leur build debug signe avec la clé debug de oneSafe) ; empreintes `AA:BB:…` (32 paires, majuscules), reprises de l'App Link Bubbles déjà publié (`https://www.onesafe-apps.com/.well-known/assetlinks.json`) : `studio.lunabee.onesafe` = `F7:E7:06:86:…:AC:CE:24`, `studio.lunabee.onesafe.dev` = `A5:6C:B6:FE:…:1B:65:57` (valeurs complètes dans `.env.example`) ; vide → 404 |
| `VERIFY_DOMAIN_ALIASES` | vide | domaines de preuve acceptés en plus de `VERIFY_DOMAIN` pendant un changement de domaine (garder l'ancien ≥ 1 h) |
| `PUBLIC_URL_ALIASES` | vide | origines exactes acceptées en plus de `PUBLIC_URL` par les contrôles `Origin` des WebSocket pendant un déménagement d'hôte (lister aussi chaque `wss://` dans `PUBLIC_WS_ORIGIN`, séparées par des espaces) |
| `LEGACY_COOKIE_UNTIL` | vide → `2026-11-15T00:00:00Z` | date ISO 8601 jusqu'à laquelle l'ancien cookie `osv_<nonce>` (`Path=/api/verifications/<nonce>`) est encore lu (déploiement r4 + 8 jours) ; valeur illisible : refus de démarrer |

## Écarts assumés vs spec (MVP)

- **Règle 5 (DMARC `quarantine`/`reject`) supprimée, règle 2 en alignement strict.** Constat du lot 1 :
  gmail.com, outlook.com et hotmail.com publient `p=none` ; la règle 5 excluait les deux plus gros
  fournisseurs. Elle n'apportait rien : DMARC dit aux destinataires quoi faire des mails *non authentifiés*,
  et on les refuse déjà (règles 1–2). Le vrai risque était l'alignement relaxed (`d=mail.corp.com`, sous-domaine
  confié à un routeur, signant pour `ceo@corp.com`) : la règle 2 exige désormais `d=` = domaine exact du `From`.
  Éligibilité à la création : un enregistrement DMARC doit exister (toute politique).
- **Domaines hors grands fournisseurs : avertissement, pas refus.** Un domaine perso peut publier DMARC sans
  signer ses mails (constat lot 1 : Exchange OVH sans DKIM activé). L'expéditeur est prévenu dès la saisie
  (`GET /api/eligibility`) ; si la preuve échoue, le destinataire reçoit un message qui dit quoi demander à son
  administrateur (détail technique affiché en dessous). Liste des fournisseurs connus : `backend/src/eligibility.ts`.

- **Le lien est transmis par l'expéditeur** (bouton « Envoyer depuis ma messagerie » / copier), pas par le serveur.
  La spec dit à la fois « le serveur envoie l'e-mail contenant `#K1` » et « K1 n'arrive jamais au serveur » :
  incompatible. On garde la garantie crypto.
- KMS → clé locale `ONESAFE_KEK`. Réception → serveur SMTP intégré (pas de SES/S3). Pas de TLS SMTP.
- Pas de DNSSEC. ARC ignoré (mail transféré = refusé, conforme spec).
- Expéditeur sans compte : son e-mail (optionnel) sert aux notifications et n'est pas vérifié. N'importe qui peut
  donc y déclarer l'adresse d'un tiers : une boîte reçoit au plus 10 notifications par heure et 30 par jour, le
  service en envoie au plus 300 par heure, et chaque notification rappelle que l'adresse n'est pas vérifiée. Le nom
  et l'adresse de l'expéditeur affichés au destinataire restent des déclarations, jamais une identité prouvée.
- Mode Serveur : fichiers stockés en `bytea` Postgres (25 Mo max, pas de S3 au MVP). Pas de SRI (pas de script tiers ; CSP `script-src 'self'`).
- **Une seule lecture, comptée à l'accusé de réception** (les deux modes) : `maxReads` disparaît. Le serveur ne peut
  pas vérifier un MAC calculé sur K1 ‖ K2 (il n'a jamais K1) : il garde un **engagement** sha256 du jeton d'accusé
  (spec §2.9). Un destinataire qui ne renvoie pas l'accusé a lu sans que ce soit compté : en mode Serveur, chiffré et
  K2 sont détruits 10 min après le `claim` ; en mode Direct, le partage se ferme (`delivered`) 60 s après la fin
  du transfert annoncée dans le canal.
- **Format `share-v2` uniquement** : le format v1 (un seul bloc AES-GCM) est supprimé ; à la première mise à jour du
  schéma, les partages actifs antérieurs passent `expired` (chiffré et K2 effacés).
- **Mode Direct** : toujours actif (plus de code bêta), bureau d'abord ; IP visible par l'autre
  partie après la preuve (annoncé dans la carte d'état de l'expéditeur et à l'accueil du destinataire, pas de relais
  forcé) ; TURN sur 3478 uniquement (pas de `turns:` 443 : un réseau
  qui ne laisse sortir que le 443 échoue, l'expéditeur peut alors déposer sur le serveur si le fichier fait 25 Mo
  ou moins) ; Safari / iOS en destination mémoire (256 Mio) ; un rechargement de la page destinataire pendant le
  transfert recommence la réception depuis le début (une tentative de plus, 3 au maximum ; sans nouvel e-mail dans
  les 30 min suivant la preuve, voir plus bas).
- **Délai de preuve : 20 min** (au lieu de 10). Le destinataire a souvent son webmail ouvert, mais un e-mail peut
  mettre plusieurs minutes à partir ou à arriver, et 10 min laissaient peu de marge. Le code reste à
  usage unique, lié au cookie `HttpOnly` du navigateur qui l'a demandé, et un `From` différent est refusé : allonger
  la fenêtre ne permet pas de prouver depuis une autre boîte.
- **Session vérifiée maintenue pendant l'absence de l'expéditeur (mode Direct)** : si l'expéditeur est hors ligne
  (perte de connexion, 15 min de grâce), la session vérifiée du destinataire reste valable jusqu'à la fin de cette
  grâce, **au plus 30 min après la preuve** (en 1a, une session vérifiée expirait 15 min après la création de la
  vérification, expéditeur présent ou non). Le destinataire n'a pas à recommencer sa preuve parce que l'expéditeur a
  perdu sa connexion quelques minutes. Ancrer le délai sur la preuve, et non sur la création, évite qu'un
  e-mail lent raccourcisse l'attente. La clé K2 n'est toujours remise qu'à cette session, à un expéditeur en ligne
  et à une connexion de signalisation établie.
- **Nouvelle tentative sans nouvel e-mail (mode Direct)** : chaque ouverture demande une nouvelle preuve DKIM, sauf
  une nouvelle tentative depuis le même navigateur, pour le même partage, dans les 30 min suivant la preuve (même
  cookie `HttpOnly`, `POST /api/verifications/:nonce/resume` ; plafond de 3 ouvertures inchangé, chaque tentative
  compte). La cible est un partage unique avec un destinataire sur son propre ordinateur : renvoyer un e-mail après
  une coupure réseau ou un rechargement n'apportait aucune garantie de plus que le cookie déjà lié à la preuve.
  Contrepartie : quiconque a le lien et utilise ce même navigateur pendant cette fenêtre peut relancer la réception
  (sur un ordinateur partagé, fermer la page une fois terminé). Jamais après un échec de confirmation de clé
  (`auth_failed`) : une nouvelle preuve est alors exigée. Pas d'équivalent en mode Serveur.
- **Liens webmail de l'expéditeur** : le bouton « Envoyer avec Gmail / Outlook » place le lien complet (avec `#K1`)
  dans l'URL de rédaction du webmail de l'expéditeur, qui reste aussi dans l'historique de son navigateur. Même
  domaine de confiance que « Envoyer depuis ma messagerie » (ce fournisseur voit déjà le lien et le garde dans les
  éléments envoyés) ; K2 exige toujours la preuve DKIM du destinataire. Annoncé sur la page « Pourquoi c'est sûr ».

## Déploiement (VPS `ssh $OSS_DEPLOY_HOST`, https://$OSS_PUBLIC_HOST)

La cible vient de l'environnement, sans valeur par défaut (rien ne part vers un hôte deviné) : `OSS_DEPLOY_HOST`
(hôte ou alias ssh), `OSS_PUBLIC_HOST` (hôte web, ex. `share.example.com`), `OSS_VERIFY_DOMAIN` (domaine des mails
de preuve, ex. `verify.example.com`) et `OSS_TURN_HOST` (STUN/TURN, `OSS_PUBLIC_HOST` par défaut). Les valeurs de la
démo Lunabee sont dans le gestionnaire de mots de passe de l'équipe, pas dans ce dépôt public. `deploy/nginx-demo.conf`
et `deploy/turnserver.prod.conf` portent des noms d'hôte d'exemple : les adapter avant de les installer.

```bash
oss deploy        # tar des fichiers suivis par git → /opt/onesafe-share, build + up (docker-compose.prod.yml)
oss publish       # publie le code déployé sur github.com/LunabeeStudio/oneSafe-share (fait par oss deploy)
oss prod-status   # conteneurs, santé HTTPS + SHA du build, bannière SMTP :25, STUN turn.example.com:3478/udp
oss prod-logs     # logs (défaut : backend)
```

- `oss deploy` refuse un arbre de travail modifié (fichiers non suivis compris) sauf `--force`, enregistre le SHA
  git (`GIT_SHA`, visible dans `/api/health`) et ajoute à `.env.prod` les clés manquantes : `TURN_SECRET`
  aléatoire, URLs `turn.example.com`, `TURN_TOTAL_QUOTA=800`, `PUBLIC_WS_ORIGIN`,
  `ABUSE_CONTACT=`.
- Après le déploiement, `oss deploy` publie le code (`oss publish`, sauf `--no-publish` ou arbre modifié) sur le
  dépôt public https://github.com/LunabeeStudio/oneSafe-share : ce dossier à la racine, `oneSafe6_common/share-protocol`
  dans `protocol/`, octet pour octet (`git archive` du commit), en un commit étiqueté `deploy-<SHA>`, le SHA affiché
  par `/securite`. Jamais de force-push. `oss publish` seul vérifie d'abord que la prod tourne sur HEAD ;
  `--dry-run` prépare le commit dans le clone local (`~/.cache/oss/oneSafe-share`) sans rien pousser.

- `share.example.com` : nginx de l'hôte (TLS, vhost `deploy/nginx-demo.conf`) → `127.0.0.1:8640`
  (nginx de l'app) → backend. Le nginx de l'app ne fait confiance à `X-Forwarded-For` que depuis la passerelle
  Docker (`TRUSTED_PROXY_CIDR`), le nginx hôte l'écrase avec `$remote_addr` : l'IP client réelle arrive au backend.
- `verify.example.com` : pas d'enregistrement MX, le wildcard `*.example.com` lui donne un A → MX implicite
  (RFC 5321) → port 25 de l'hôte → SMTP du backend. Ajouter un vrai MX (`verify 10 share.example.com.`) est conseillé.
- Certificat Let's Encrypt `onesafe-share` (HTTP-01, webroot `/var/www/certbot`), renouvelé par le timer certbot,
  nginx rechargé par `/etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh`.
- `.env.prod` est créé sur le serveur au premier déploiement (secrets générés là-bas, jamais copiés).
- Notifications expéditeur désactivées (`SMTP_HOST` vide) tant qu'il n'y a pas de relais SMTP sortant. Une fois le
  relais configuré, il doit proposer STARTTLS (`SMTP_REQUIRE_TLS=on` par défaut) : sans TLS, rien n'est envoyé.
- Installation initiale du vhost : `sudo cp deploy/nginx-demo.conf /etc/nginx/sites-available/onesafe-share`,
  lien dans `sites-enabled`, `sudo nginx -t && sudo systemctl reload nginx`. À refaire après toute modification du
  fichier (le vhost n'est pas déployé par `oss deploy`).
- Journaux : ni identifiant de partage, ni code de vérification, ni adresse. Le backend journalise un hachage court
  (`shareHash`) et jamais la chaîne de requête ; les deux nginx (conteneur `web`, vhost hôte) utilisent un format
  d'accès qui remplace les identifiants par `-` (`/s/-`, `/api/shares/-/…`). La table `inbound_log` garde l'adresse
  d'envoi et le code 30 jours.
- TLS du SMTP entrant : désactivé tant que `INBOUND_TLS_CERT` et `INBOUND_TLS_KEY` sont vides (les mails de preuve
  arrivent alors en clair). Pour l'activer, donner au conteneur `backend` une copie du certificat de
  `verify.<domaine>` lisible par son utilisateur (uid 1000), par exemple un hook certbot `deploy` qui copie
  `fullchain.pem` et `privkey.pem` dans un dossier monté en lecture seule, puis renseigner les deux chemins dans
  `.env.prod`. Le backend relit les fichiers toutes les 12 h : pas de redémarrage au renouvellement.

### Prérequis avant le premier déploiement (le mode Direct est toujours actif)

1. Pare-feu : ouvrir 3478/udp, 3478/tcp et 49160-49999/udp (relais coturn, `network_mode: host`).
2. Garde nftables de coturn (coturn ne doit pas pouvoir relayer vers l'hôte lui-même). `deploy/nftables-coturn.nft`
   est un **modèle** : `oss deploy` réécrit `/opt/onesafe-share`, ne jamais remplir, charger ni inclure la copie qui
   s'y trouve. Installer une copie hors du dossier de déploiement :
   `sudo install -D -m 0644 deploy/nftables-coturn.nft /etc/nftables.d/onesafe-coturn.nft`, y remplir les IPv4/IPv6
   publiques du VPS (sans IPv6 : supprimer **à la fois** la ligne `define VPS_IPV6` et la règle `ip6`), puis
   `sudo nft -c -f /etc/nftables.d/onesafe-coturn.nft && sudo nft -f /etc/nftables.d/onesafe-coturn.nft`.
   Persistance : `include "/etc/nftables.d/onesafe-coturn.nft"` dans `/etc/nftables.conf`, vérifié par
   `sudo nft -c -f /etc/nftables.conf` (chargement atomique : un placeholder restant bloquerait tout le fichier au
   démarrage).
3. Vérification manuelle : depuis un client TURN, un relais vers `<IP du VPS>:3478` doit échouer, un relais
   relais↔relais doit fonctionner.
4. Réinstaller le vhost hôte (nouvelle `location` WebSocket) :
   `sudo cp deploy/nginx-demo.conf /etc/nginx/sites-available/onesafe-share && sudo nginx -t && sudo systemctl reload nginx`.
5. Renseigner `ABUSE_CONTACT` dans `.env.prod`.
6. `ip addr` : l'IP publique doit être sur l'interface (sinon fixer `external-ip`/`listening-ip` dans
   `deploy/turnserver.prod.conf`). coturn se lie aux interfaces présentes à son démarrage.
7. `oss deploy`. Les clés `P2P_MODE`, `P2P_BETA_CODE`, `APP_ANDROID_MODE` et `APP_IOS_MODE` d'un `.env.prod`
   existant ne sont plus lues (ni transmises par `docker-compose.prod.yml`) : Direct et l'accès des applications
   sont ouverts dès ce déploiement. Pour couper : liste de refus `P2P_IP_DENYLIST`, `oss share-close <id>`, `TURN_URLS` vide (STUN seul), ou arrêt du service.

### Ouvert / avant lancement public

- **Modèle du VPS OVH** (CPU, débit, trafic inclus) → régler `TURN_MAX_BPS` et `P2P_MAX_RELAY_ROOMS` (défauts
  prudents : 25 Mbit/s par session, 4 partages relayés).
- **Inventaire du nginx de l'hôte** (autres vhosts, modules `stream`, IP disponibles) : prérequis du projet TURN/TLS
  sur 443 (`stream` + `ssl_preread` + `proxy_protocol`, ou une IPv4 supplémentaire), séparé de la release 1a.
- **Page juridique / confidentialité + avis du DPO** (+ AIPD si nécessaire), rotation des journaux : le mode
  Direct n'a plus d'interrupteur de lancement (toujours actif), à traiter avant l'ouverture publique.
- **Release 1b** : destination service worker sur iOS, « Masquer mon IP » (relais forcé), job CI WebKit, page
  juridique.
- Validation manuelle pendant la 1a : Safari / iOS, vrais appareils Android, réseaux d'entreprise (443 seul).
- **O1b — publication du client web** : le JavaScript de la page (`web/public/`, qui porte la garantie de bout en
  bout dans le navigateur) n'est pas dans les dépôts Android / iOS de `SOURCE_REPOS`. Les empreintes du bloc
  « Version en cours » ne deviennent vérifiables qu'une fois ce code publié ; emplacement à décider par Lunabee.
  D'ici là, la page ne dit jamais que le code en service est public.
- Étape « e-mail reçu » côté expéditeur : reportée (le moteur P2P ne transmet que le statut de la vérification).

## CI

`.github/workflows/ci.yml` à chaque push / PR : build TypeScript, `node --check` des modules navigateur, garde
« aucun style en ligne » sur `web/public` (la CSP n'autorise pas `'unsafe-inline'` : classes et `data-*` seulement),
tests unitaires `node --test "web/test/**/*.test.mjs"` (glob entre guillemets : Node refuse un dossier),
`ruff` sur la CLI, puis stack Docker complète + tests d'acceptation (`dist/dev/e2e.js`) + tests navigateur
Playwright `@pr` (Chromium ↔ Chromium, un Chromium → Firefox). `.github/workflows/nightly.yml` lance `@nightly`
(1 Gio, toutes les paires, reprise, coturn en pause).

Les tests navigateur vivent dans `e2e-browser/` (voir [`e2e-browser/README.md`](e2e-browser/README.md)) :
`oss test-browser [-p chromium|firefox] [-g @pr|@nightly]`. Ils redémarrent d'abord le backend (limites par IP
remises à zéro ; `E2E_SKIP_RESTART=1` l'évite), demandent une fois `npx playwright install chromium firefox`
(ou `oss test-browser --install`) et sautent les tests en relais si le coturn de dev à `TURN_URLS` ne répond pas.

## Google Workspace sans DKIM configuré

Un domaine Workspace dont l'admin n'a pas activé DKIM (ex. lunabee.com) est quand même signé par Google, avec
`d=<domaine, points → tirets>.<AAAAMMJJ>.gappssmtp.com`. OneSafe l'accepte comme aligné **uniquement si le domaine
du From a exactement deux labels et aucun tiret** (`lunabee.com`, `exemple.fr`) : seul cas sans collision possible.
Ailleurs (`mail.x.com` ↔ `mail-x.com`, `x.co.uk` ↔ `x-co.uk`, `a-b.com` ↔ `a.b.com`), un autre tenant —
un essai Workspace suffit — obtiendrait le même nom de signature : refusé, message « activer DKIM dans Google Admin ».
Éligibilité : un tel domaine sans DMARC est accepté si son MX est chez Google. Code : `inbound/googleWorkspace.ts`.
Recommandation inchangée : activer DKIM + publier SPF/DMARC (sinon @domaine reste usurpable chez les destinataires).

## Durcissement (lot 5, partiel)

- **Statut en temps réel** : SSE `GET /api/verifications/{nonce}/events`, alimenté par Postgres
  `LISTEN/NOTIFY` (fonctionne avec plusieurs instances backend) ; la page retombe sur le polling 2 s si besoin.
  Étapes `waiting` → `received` (e-mail arrivé, avant le verdict) → `verified` / `rejected` ; le flux s'arrête à la
  fin du délai de preuve (20 min après la création + 1 s), même rouvert plus tard.
- **Limitation de débit par IP** (`@fastify/rate-limit`) : création 30/h, vérifications 20/10 min,
  éligibilité 60/min, statut 120/min, SSE 30/min, claim 30/min, reprise (`resume`) 30/min, WebSocket expéditeur 20/min et destinataire
  30/min ; + 10 vérifications / partage / 10 min ;
  SMTP entrant 60 connexions / IP / 10 min. nginx écrase `X-Forwarded-For` et le backend ne fait confiance
  qu'au pair direct : un `X-Forwarded-For` forgé ne contourne pas les limites.
- **Domaines appris** (`domain_stats`) : un domaine qui a fourni une preuve valide n'a plus d'avertissement ;
  un domaine dont un mail est arrivé non signé déclenche un avertissement renforcé (consultatif uniquement :
  n'importe qui peut envoyer un mail non signé, ça ne l'emporte jamais sur une preuve valide passée).

## Lot 1 — vrais fournisseurs

### Sans infra : `oss check-eml`

Les règles 1 à 4 (signature DKIM, alignement strict, en-têtes signés, taille de clé) ne dépendent que du
message et du DNS public : on peut les valider sur un vrai mail, sans domaine `verify.` ni MX.

1. Depuis chaque fournisseur (Gmail, Outlook/Hotmail, iCloud, Yahoo, Orange, Free), envoyer un mail
   vers n'importe quelle boîte à vous.
2. Exporter le message brut en `.eml` (Gmail : « Afficher l'original » → « Télécharger l'original » ;
   Outlook : « Afficher la source »…).
3. `oss check-eml ~/Downloads/*.eml` → verdict par fichier, détail par signature, résumé par domaine.

Faire le test rapidement après l'envoi : un fournisseur peut changer sa clé DKIM et invalider les anciens mails.
Les règles 6 à 9 (nonce, adresse visée, rejeu) sont couvertes par `oss test`.

### Avec infra : bout en bout

Déployé sur https://share.example.com (voir « Déploiement »). Créer un partage vers sa propre adresse, ouvrir le lien,
« Prouver que c'est moi », envoyer le mail pré-rempli. Le port 25 sortant est souvent bloqué par les FAI grand public :
tester depuis un poste perso via netcat ne prouve rien, seul un vrai envoi depuis Gmail/Outlook… fait foi.

1. Domaine `verify.<votre-domaine>` avec un MX vers la machine, port 25 → 2525 du backend
   (ou SES Inbound → webhook `POST /inbound/email`, signature `X-Signature: hex(HMAC-SHA256(secret, raw))`).
2. `.env` : `DEV_DNS_ZONE=false`, `VERIFY_DOMAIN=verify.<domaine>`, `PUBLIC_URL=https://…`.
3. Envoyer une réponse depuis Gmail, Outlook, iCloud, Yahoo, Orange, Free et vérifier `oss inbound`.
