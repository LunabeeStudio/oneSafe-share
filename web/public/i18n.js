// Page language (oneSafe6_common/share-protocol/AMENDMENT-native.md §8.2, §17.2): French or English, chosen from the browser's languages
// only (`navigator.languages`: the first `fr*` or `en*` entry wins, anything else → English). Never from the URL, the
// share or the sender. French stays the copy written in the HTML; English replaces it at load:
//   data-i18n="key"                 textContent ← STATIC_EN[key] (a string, or rich segments, see `segments`)
//   data-i18n-attr="attr:key;…"     attribute  ← STATIC_EN[key]
// Script texts go through t(key, vars) over FR / EN. Server errors are shown by their `code` (apiErrorText), the
// server's own text (already in the browser's language through Accept-Language) only for codes unknown here.
// No inline script anywhere (CSP script-src 'self'); no DOM access at module level outside a browser, so `node --test`
// can import the modules that use it (they then run in French).

export const LANGS = ['fr', 'en'];

/** First `fr*` / `en*` entry of a language list (primary subtag, case-insensitive), else 'en'. */
export function pickLang(list) {
  for (const tag of Array.isArray(list) ? list : []) {
    const primary = String(tag).trim().toLowerCase().split(/[-_]/)[0];
    if (primary === 'fr' || primary === 'en') return primary;
  }
  return 'en';
}

const browser = typeof document !== 'undefined' && typeof navigator !== 'undefined';
const languages = () => {
  const list = Array.isArray(navigator.languages) && navigator.languages.length ? navigator.languages : [navigator.language];
  return list.filter((l) => typeof l === 'string');
};

/** The page language: 'fr' | 'en' (French outside a browser, e.g. under `node --test`). */
export const LANG = browser ? pickLang(languages()) : 'fr';

/** Locale for dates and numbers: fr-FR, or the browser's first English locale. */
export const LOCALE = LANG === 'fr' ? 'fr-FR' : (browser && languages().find((l) => /^en\b/i.test(l))) || 'en';

// ---------------------------------------------------------------- script texts

const FR = {
  // shared
  'common.abuse': 'Signaler un abus : ',
  'common.copied': 'Copié',
  'common.selected': 'Sélectionné',
  'common.newTab': 'nouvel onglet',
  'common.copyFailed': 'Copie impossible',
  'common.of': '{done} sur {total}',
  'common.eta': 'encore {eta}',
  'common.httpError': 'Erreur {status}',
  'common.pathDirect': 'Connexion directe',
  'common.pathRelay': 'Via le relais oneSafe (toujours chiffré de bout en bout)',
  'size.b': '{n} o',
  'size.kb': '{n} Ko',
  'size.mb': '{n} Mo',
  'size.gb': '{n} Go',
  'step.current': ' — en cours',
  'step.done': ' — terminé',
  'step.error': ' — erreur',
  'step.todo': ' — en attente',
  // p2p/errors.js
  'engine.sender_offline': 'L’expéditeur n’est plus connecté.',
  'engine.claim_failed': 'Impossible d’obtenir la clé pour déchiffrer le secret.',
  'engine.auth_failed': 'La connexion n’a pas pu être authentifiée (lien altéré ?). Rouvrez le lien d’origine ou prévenez l’expéditeur.',
  'engine.integrity': 'Données altérées pendant le transfert : transfert interrompu.',
  'engine.size_mismatch': 'La taille du fichier ne correspond pas à celle annoncée.',
  'engine.disk_full': 'Espace disque insuffisant : libérez de la place, puis réessayez.',
  'engine.sink_error': 'Impossible d’écrire le fichier.',
  'engine.file_unreadable': 'Le fichier n’est plus lisible (modifié ou déplacé ?).',
  'engine.timeout': 'La connexion est trop instable : transfert abandonné.',
  'engine.version': 'Versions incompatibles : rechargez la page.',
  'engine.unsupported': 'Ce navigateur ne permet pas le transfert direct : ouvrez ce lien dans une version récente de Chrome, Edge, Firefox ou Safari.',
  'engine.relay_unavailable': 'La connexion directe a échoué et le relais oneSafe est surchargé : réessayez plus tard.',
  'engine.user_cancelled': 'Transfert annulé.',
  'engine.picker_cancelled': 'Enregistrement annulé.',
  'engine.closed': 'Le partage a été fermé.',
  'engine.protocol': 'Erreur technique : transfert interrompu, réessayez.',
  'engine.busy': 'Un autre appareil est déjà en train de recevoir ce partage.',
  'engine.network': 'Impossible de joindre oneSafe Share : vérifiez votre connexion, puis rechargez la page.',
  'engine.state': 'Action impossible pour le moment.',
  'engine.reloadAfter': 'Rechargez la page après le transfert.',

  // recipient page (receive.js)
  'rx.otherTab': 'Ce lien est déjà ouvert dans un autre onglet de ce navigateur. Continuez-y, ou fermez-le puis réessayez ici.',
  'rx.closedBySender': 'L’expéditeur a fermé sa page : ce lien ne fonctionne plus. Demandez-lui de vous le renvoyer.',
  'rx.closedByApp': 'L’expéditeur a arrêté ce partage : ce lien ne fonctionne plus. Demandez-lui de vous le renvoyer.',
  'rx.claimsExhausted': 'Ce partage a atteint le nombre maximal de tentatives.',
  'rx.exhausted': 'Ce lien a déjà servi : le secret a été effacé.',
  'rx.expired': 'Ce lien a expiré.',
  'rx.gone': 'Ce lien n’est plus disponible.',
  'rx.operator': 'Ce partage a été fermé par oneSafe.',
  'rx.replaced': 'La réception se poursuit dans un autre onglet de ce navigateur.',
  'rx.notFound': 'Ce lien n’existe pas ou a été supprimé.',
  'rx.presenceOnline': 'En ligne',
  'rx.presenceOffline': 'Hors ligne pour le moment',
  'rx.presenceClosed': 'Page d’envoi fermée',
  'rx.presenceClosedApp': 'Partage arrêté',
  'rx.presenceNoteWeb':
    'L’expéditeur n’a pas sa page ouverte en ce moment : le transfert ne pourra démarrer qu’à son retour. Vous pouvez quand même confirmer votre boîte maintenant.',
  'rx.presenceNoteApp':
    'L’expéditeur doit rouvrir oneSafe Share pour que le transfert démarre. Vous pouvez quand même confirmer votre boîte maintenant.',
  'rx.prove': 'Confirmer par e-mail',
  'rx.checkingBrowser': 'Vérification du navigateur…',
  // v4 (no scroll): the registered-mail model; {who} is the sender's name, else their e-mail, else « l’expéditeur ».
  'rx.who': 'l’expéditeur',
  'rx.whoCap': 'L’expéditeur',
  'rx.introTitle': '{who} vous a envoyé un secret chiffré',
  'rx.introTitleAnon': 'Quelqu’un vous a envoyé un secret chiffré',
  'rx.proveTitle': 'Confirmez votre boîte : {recipient}',
  'rx.proveBody':
    'Vous allez envoyer un e-mail tout prêt, depuis votre boîte, à notre service. Il sert seulement à confirmer qu’elle est bien la vôtre. {who} ne le reçoit pas.',
  'rx.ipNote':
    '{who} peut voir votre adresse IP, comme n’importe quel site que vous visitez : en direct, votre appareil se connecte au sien.',
  'rx.revealedTitle': 'Envoyé par {who}',
  'rx.revealedAnon': 'Voici ce qu’on vous a envoyé',
  'rx.directLead': '{who} vous envoie le secret en direct, depuis son appareil. Gardez cette page ouverte.',
  'rx.timeChip': 'Cet e-mail reste valable : {time}',
  'rx.timeOver': 'Le délai est écoulé',
  'rx.notYou': 'Si ce n’est pas vous qui l’avez déchiffré, prévenez {who} tout de suite.',
  'rx.writeTo': 'Écrire à {who}',
  'rx.senderDeclared': '{sender} (nom indiqué par l’expéditeur, non vérifié)',
  'rx.modeDirect': 'Direct (de navigateur à navigateur)',
  'rx.modeDirectApp': 'Direct (depuis l’application oneSafe Share)',
  'rx.modeServer': 'Différé',
  'rx.stepSave': 'Recevoir',
  'rx.stepShow': 'Afficher',
  'rx.invalidLink': 'Lien invalide.',
  'rx.noFragment': 'Le lien est incomplet : il en manque la fin. Copiez-le en entier depuis le message reçu, puis rouvrez-le.',
  'rx.badFragment': 'Le lien est incomplet ou a été modifié. Rouvrez-le tel que vous l’avez reçu, en entier.',
  'rx.loading': 'Chargement…',
  'rx.loadFailed': 'Chargement impossible : rechargez la page.',
  'rx.inAppHint':
    'Vous êtes dans le navigateur d’une application : il peut ne pas enregistrer le fichier. Copiez le lien complet ci-dessous et collez-le dans Safari, Chrome ou Firefox. Le bouton « Ouvrir dans le navigateur » de l’application en perd une partie.',
  'rx.iphoneHint': 'Sur iPhone, Safari enregistre les téléchargements dans iCloud Drive par défaut.',
  'rx.tooBig': 'Ce fichier ({size}) est trop volumineux pour ce navigateur. Ouvrez le lien reçu {where}.',
  'rx.tooBigMobile': 'sur un ordinateur',
  'rx.tooBigDesktop': 'dans Chrome, Edge ou Firefox',
  'rx.proofWaiting': 'En attente de votre e-mail… Cette page se met à jour toute seule.',
  'rx.proofReceived': 'E-mail reçu. Vérification en cours…',
  'rx.proofVerified': 'Boîte e-mail confirmée.',
  'rx.proofRejected': 'La confirmation a échoué.',
  'rx.left5': 'Cet e-mail reste valable encore 5 minutes.',
  'rx.left1': 'Cet e-mail reste valable encore 1 minute.',
  'rx.left0': 'Le délai est écoulé : appuyez sur « Nouvel e-mail » pour en obtenir un autre.',
  'rx.resuming': 'Reprise de la réception…',
  'rx.proofExpired': 'Votre confirmation a expiré : renvoyez un e-mail de confirmation.',
  'rx.decrypting': 'Déchiffrement…',
  'rx.decryptFailed': 'Impossible de déchiffrer le secret : le lien est incomplet ou modifié.',
  'rx.confirmingRead': 'Confirmation de la lecture…',
  'rx.keepFile': 'Téléchargez le fichier',
  'rx.keepText': 'Copiez-le si besoin',
  'rx.keepItem': 'Copiez les valeurs dont vous avez besoin',
  'rx.ackOk': 'C’était la dernière lecture : le secret est effacé du serveur. {keep} avant de fermer la page.',
  'rx.ackPending': 'Le secret sera effacé du serveur d’ici une dizaine de minutes. {keep} avant de fermer la page.',
  'rx.directReadDone': 'Reçu directement de l’expéditeur, sans passer par notre serveur de stockage. Ce partage est maintenant terminé. {keep} avant de fermer la page.',
  'rx.timeLeft': 'Temps restant : {time}',
  'rx.dlKeys': '(raccourci {keys})',
  'rx.keysFirefoxPc': 'Ctrl+Maj+Y',
  'rx.joining': 'Boîte confirmée. Connexion au service de transfert…',
  'rx.waitingSender': 'Boîte confirmée. En attente de l’expéditeur… Le transfert démarrera dès qu’il rouvrira sa page.',
  'rx.waitingSenderApp':
    'Boîte confirmée. En attente de l’expéditeur… L’expéditeur doit rouvrir oneSafe Share pour que le transfert démarre.',
  'rx.connecting': 'Boîte confirmée. Connexion directe à l’expéditeur…',
  'rx.claiming': 'Récupération de la clé…',
  'rx.confirming': 'Vérification de la connexion sécurisée…',
  'rx.ready': 'Prêt à recevoir {name} ({size}).',
  'rx.transferringPct': 'Réception en cours… {pct} %',
  'rx.transferring': 'Réception en cours…',
  'rx.reconnecting': 'Connexion interrompue, reprise en cours…',
  'rx.finalizing': 'Vérification finale…',
  'rx.done': 'Fichier reçu et vérifié.',
  'rx.failedFallback':
    'Le transfert direct a échoué. L’expéditeur peut déposer le secret sur le serveur : gardez cette page ouverte.',
  'rx.failed': 'Le transfert a échoué. {reason}.',
  'rx.switched': 'L’expéditeur a déposé le secret sur le serveur. Récupération…',
  'rx.expiredDirect':
    'L’expéditeur ne s’est pas reconnecté à temps. Réessayez plus tard : il faudra renvoyer un e-mail de confirmation.',
  'rx.notePicker': 'Si vous choisissez un fichier existant, il sera remplacé immédiatement.',
  'rx.noteSw': 'Le fichier s’enregistre dans vos téléchargements au fil de la réception.',
  'rx.noteMemory': 'Le fichier sera téléchargé à la fin du transfert : gardez cette page ouverte jusque-là.',
  'rx.save': 'Enregistrer {name} ({size})',
  'rx.incomplete': 'Le fichier enregistré est incomplet : ne l’utilisez pas.',
  'rx.doneUrlExpired': 'Le lien de téléchargement a expiré : le fichier se trouve dans vos téléchargements.',
  'rx.doneUrl': 'Téléchargement lancé : le fichier est dans vos téléchargements.',
  'rx.donePicker': 'Le fichier a été enregistré à l’emplacement choisi.',
  'rx.doneDownloads': 'Le fichier se trouve dans vos téléchargements.',
  'rx.doneEnd': ' Ce partage est maintenant terminé.',
  // item container and bundles (AMENDMENT-item §1.4, §2.3, §3)
  'item.reveal': 'Afficher',
  'item.hide': 'Masquer',
  'item.copy': 'Copier',
  'item.masked': 'valeur masquée',
  'item.noLabel': 'Sans titre',
  'item.empty': '(vide)',
  'item.bundleNote':
    'Ce fichier contient un fichier texte avec les valeurs en clair (mots de passe compris). Supprimez-le après usage.',
  'item.unsupported':
    'Ce contenu nécessite une version plus récente : mettez à jour oneSafe Share en rechargeant cette page plus tard, ou ouvrez le lien dans l’application oneSafe Share.',

  // sender page (create.js)
  'tx.hour1': '1 heure',
  'tx.hours': '{n} heures',
  'tx.days': '{n} jours',
  'tx.encryptFailed': 'Impossible de chiffrer le secret : rechargez la page.',
  'tx.unexpected': 'Erreur inattendue : réessayez.',
  'tx.tooBig': 'Fichier trop volumineux ({size}, 25 Mo max).',
  'tx.createDirect': 'Créer le lien direct',
  'tx.createServer': 'Créer le lien sécurisé',
  'tx.fileLimitDirect': '(25 Mo max sur le serveur ; bien plus en direct)',
  'tx.fileLimit': '(25 Mo max)',
  'tx.enterText': 'Saisissez le texte à partager.',
  'tx.chooseFile': 'Choisissez un fichier.',
  'tx.badRecipient': 'Cette adresse e-mail semble invalide : vérifiez-la.',
  'tx.directRunning': 'Un partage direct est déjà en cours dans cet onglet : ouvrez un nouvel onglet pour en créer un autre.',
  'tx.mobileConfirm':
    'Ce fichier pèse {size}. Depuis un téléphone, l’envoi direct peut durer environ {eta} (estimation). Gardez cette page ouverte et l’écran allumé jusqu’à la fin. Continuer ?',
  'tx.encrypting': 'Chiffrement…',
  'tx.textTooLong': 'Texte trop long (25 Mo max).',
  'tx.sending': 'Envoi…',
  'tx.creating': 'Création du partage…',
  'tx.fallbackNote': 'Le même lien continuera de fonctionner.',
  'tx.closedStop': 'Partage arrêté.',
  'tx.closedBye': 'Partage fermé : la page a été quittée.',
  'tx.closedReload': 'Partage fermé : la page a été rechargée.',
  'tx.closedExpired': 'Le partage a expiré.',
  'tx.closedOffline': 'Partage fermé : cette page est restée déconnectée trop longtemps.',
  'tx.closedOperator': 'Ce partage a été fermé par oneSafe.',
  'tx.closedClaims': 'Ce partage a atteint le nombre maximal de tentatives.',
  'tx.closedReplaced': 'Ce partage est désormais suivi dans un autre onglet.',
  'tx.closedNotFound': 'Ce partage n’existe plus.',
  'tx.closed': 'Le partage a été fermé.',
  'tx.verifPending': 'Le destinataire confirme sa boîte e-mail…',
  'tx.verifVerified': 'Le destinataire a confirmé sa boîte e-mail.',
  'tx.verifExpired': 'Une tentative de déchiffrement a expiré sans confirmation.',
  'tx.verifRejected': 'Une tentative de déchiffrement a échoué : {reason}',
  'tx.verifRejectedDefault': 'confirmation non valable.',
  'tx.titleOffline': 'Connexion perdue · oneSafe Share',
  'tx.titleConnected': 'Destinataire connecté · oneSafe Share',
  'tx.notifyTransmitted': 'Fichier transmis au destinataire.',
  'tx.notifyDelivered': 'Fichier remis au destinataire.',
  'tx.titleDelivered': 'Fichier remis · oneSafe Share',
  'tx.titleUploaded': 'Fichier déposé · oneSafe Share',
  'tx.notifyFailed': 'Le transfert direct a échoué.',
  'tx.titleFailed': 'Échec du transfert · oneSafe Share',
  'tx.titleClosed': 'Partage fermé · oneSafe Share',
  'tx.titlePct': '{pct} % envoyés · oneSafe Share',
  'tx.notifyVerified': 'Le destinataire a confirmé sa boîte e-mail : le transfert va commencer.',
  'tx.titleVerified': 'Boîte du destinataire confirmée · oneSafe Share',
  'tx.waiting': 'En attente du destinataire.',
  'tx.offline': 'Connexion perdue, reconnexion…',
  'tx.connecting': 'Connexion au destinataire…',
  'tx.awaitingAccept': 'Le destinataire choisit où enregistrer le fichier…',
  'tx.transferringPct': 'Envoi en cours… {pct} %',
  'tx.transferring': 'Envoi en cours…',
  'tx.reconnecting': 'Connexion interrompue, reprise en cours…',
  'tx.finalizing': 'Fichier transmis, confirmation en attente…',
  'tx.doneUnacked': 'Fichier transmis, réception non confirmée : vous pouvez fermer cette page.',
  'tx.done': 'Fichier remis : vous pouvez fermer cette page.',
  'tx.failedAuth': 'La connexion n’a pas pu être authentifiée : le transfert a été bloqué par sécurité.',
  'tx.failed': 'La connexion directe a échoué.',
  'tx.uploading': 'Dépôt du secret chiffré sur le serveur…',
  'tx.fallbackDone': 'Fichier déposé sur le serveur : le destinataire le déchiffrera avec le même lien.',
  'tx.checkLink': 'Vérifiez que le destinataire a ouvert le lien complet, sans modification.',
  // r5: a Direct text share (create.js picks the `…Text` variant of these keys).
  'tx.notifyTransmittedText': 'Texte transmis au destinataire.',
  'tx.notifyDeliveredText': 'Texte remis au destinataire.',
  'tx.titleDeliveredText': 'Texte remis · oneSafe Share',
  'tx.titleUploadedText': 'Texte déposé · oneSafe Share',
  'tx.awaitingAcceptText': 'Envoi du texte…',
  'tx.finalizingText': 'Texte transmis, confirmation en attente…',
  'tx.doneUnackedText': 'Texte transmis, réception non confirmée : vous pouvez fermer cette page.',
  'tx.doneText': 'Texte remis : vous pouvez fermer cette page.',
  'tx.fallbackDoneText': 'Texte déposé sur le serveur : le destinataire le déchiffrera avec le même lien.',
  'tx.finalFallback': 'Ce partage direct ne peut plus continuer : déposez le secret sur le serveur ou arrêtez le partage.',
  'tx.finalNoFallback': 'Ce partage direct ne peut plus continuer : arrêtez le partage et recréez-en un plus tard.',
  'tx.retryOpen': 'Le destinataire peut réessayer en rouvrant le lien : gardez cette page ouverte.',
  'tx.uploadedSr': ' — déposé sur le serveur',
  'tx.confirmStop': 'Arrêter le partage ? Le lien ne fonctionnera plus.',
  'tx.notifyOn': 'Notifications activées',
  'tx.notifyAsk': 'Me prévenir par une notification',
  'tx.readyDirect': 'Partage direct prêt',
  'tx.headMoving': 'Transfert en cours',
  'tx.ready': 'Lien prêt',
  'tx.awakeMobile': 'Gardez cette page ouverte et l’écran allumé pendant le partage.',
  'tx.awakeDesktop': 'Ne mettez pas votre ordinateur en veille pendant le partage.',
  'tx.mailSubject': 'Secret chiffré envoyé avec oneSafe Share',
  'tx.mailProof':
    'Pour le déchiffrer, vous enverrez un e-mail tout prêt depuis {recipient} : c’est normal, il confirme que cette boîte est bien la vôtre. Un doute ? Vérifiez auprès de l’expéditeur par un autre moyen avant de cliquer.',
  'tx.mailDirect': 'Je vous envoie un secret chiffré en direct : ouvrez le lien tant que ma page d’envoi reste ouverte.',
  'tx.mailServer': 'Je vous ai envoyé un secret chiffré.',
  'tx.mailOpen': 'Ouvrir : {link}',
  'tx.sendWith': 'Envoyer avec {provider}',
  'tx.reloadCancelledFor':
    'Votre partage pour {email} a été annulé car la page a été fermée ou rechargée. Le lien envoyé ne fonctionne plus.',
  'tx.reloadCancelled': 'Votre partage direct a été annulé car la page a été fermée ou rechargée. Le lien envoyé ne fonctionne plus.',
  'tx.recreateFor': 'Recréer un partage pour {email}',
  'tx.recreate': 'Recréer un partage',
  'typed.words': 'Secrets|Mots de passe|IBAN|Codes|Fichiers|Identifiants',

  // "Pourquoi c'est sûr" (securite.js)
  'sec.manifestMissing': 'manifeste introuvable ({status})',
  'sec.manifestFormat': 'manifeste de format inconnu',
  'sec.manifestInvalid': 'manifeste invalide',
  'sec.colResult': 'Résultat',
  'sec.colLocal': 'Recalculée',
  'sec.colFile': 'Fichier',
  'sec.colAnnounced': 'Annoncée',
  'sec.cannotCheck': 'Impossible de vérifier les fichiers : {reason}.',
  'sec.unexpected': 'erreur inattendue',
  'sec.groupCore': 'Chiffrement (cœur)',
  'sec.groupOther': 'Autres fichiers',
  'sec.noSubtle': 'Impossible de recalculer les empreintes : ce navigateur ne le permet pas sur cette connexion.',
  'sec.same': '✓ identique',
  'sec.different': '✗ différente',
  'sec.unreadable': '✗ illisible',
  'sec.downloadFailed': 'Impossible de télécharger certains fichiers : la comparaison n’a pas pu être faite.',
  'sec.aggregateFailed': 'Impossible de recalculer l’empreinte globale.',
  'sec.mismatch': 'Les fichiers reçus ne correspondent pas au manifeste.',
  'sec.match':
    'Les fichiers reçus par cette page correspondent au manifeste annoncé par le serveur. Ce n’est pas une preuve d’authenticité tant que le code n’est pas publié.',
  'sec.unknown': 'inconnue',
  'sec.skew': 'Le serveur ({sha}) et la page web ({build}) ne proviennent pas de la même version.',
};

const EN = {
  'common.abuse': 'Report abuse: ',
  'common.copied': 'Copied',
  'common.selected': 'Selected',
  'common.newTab': 'new tab',
  'common.copyFailed': 'Copy failed',
  'common.of': '{done} of {total}',
  'common.eta': '{eta} left',
  'common.httpError': 'Error {status}',
  'common.pathDirect': 'Direct connection',
  'common.pathRelay': 'Through the oneSafe relay (still end-to-end encrypted)',
  'size.b': '{n} B',
  'size.kb': '{n} KB',
  'size.mb': '{n} MB',
  'size.gb': '{n} GB',
  'step.current': ' — in progress',
  'step.done': ' — done',
  'step.error': ' — error',
  'step.todo': ' — pending',
  'engine.sender_offline': 'The sender is no longer connected.',
  'engine.claim_failed': 'Could not get the key to decrypt the secret.',
  'engine.auth_failed': 'The connection could not be authenticated (altered link?). Open your original link again, or tell the sender.',
  'engine.integrity': 'Data altered during the transfer: transfer stopped.',
  'engine.size_mismatch': 'The file size does not match the announced size.',
  'engine.disk_full': 'Not enough disk space: free some space, then try again.',
  'engine.sink_error': 'Could not write the file.',
  'engine.file_unreadable': 'The file can no longer be read (changed or moved?).',
  'engine.timeout': 'The connection is too unstable: transfer abandoned.',
  'engine.version': 'Incompatible versions: reload the page.',
  'engine.unsupported': 'This browser does not support direct transfer: open this link in a recent version of Chrome, Edge, Firefox or Safari.',
  'engine.relay_unavailable': 'The direct connection failed and the oneSafe relay is overloaded: try again later.',
  'engine.user_cancelled': 'Transfer cancelled.',
  'engine.picker_cancelled': 'Saving cancelled.',
  'engine.closed': 'The share has been closed.',
  'engine.protocol': 'Technical error: transfer stopped, try again.',
  'engine.busy': 'Another device is already receiving this share.',
  'engine.network': 'Cannot reach oneSafe Share: check your connection, then reload the page.',
  'engine.state': 'This action is not possible right now.',
  'engine.reloadAfter': 'Reload the page after the transfer.',

  'rx.otherTab': 'This link is already open in another tab of this browser. Continue there, or close it and try again here.',
  'rx.closedBySender': 'The sender closed their page: this link no longer works. Ask them to send it again.',
  'rx.closedByApp': 'The sender stopped this share: this link no longer works. Ask them to send it again.',
  'rx.claimsExhausted': 'This share has reached its maximum number of attempts.',
  'rx.exhausted': 'This link has already been used: the secret was erased.',
  'rx.expired': 'This link has expired.',
  'rx.gone': 'This share is no longer available.',
  'rx.operator': 'This share was closed by oneSafe.',
  'rx.replaced': 'Receiving continues in another tab of this browser.',
  'rx.notFound': 'This share does not exist or was deleted.',
  'rx.presenceOnline': 'Online',
  'rx.presenceOffline': 'Offline for now',
  'rx.presenceClosed': 'Sending page closed',
  'rx.presenceClosedApp': 'Share stopped',
  'rx.presenceNoteWeb':
    'The sender does not have their page open right now: the transfer can only start when they come back. You can still confirm your mailbox now.',
  'rx.presenceNoteApp': 'The sender must reopen oneSafe Share for the transfer to start. You can still confirm your mailbox now.',
  'rx.prove': 'Confirm by e-mail',
  'rx.checkingBrowser': 'Checking the browser…',
  'rx.who': 'the sender',
  'rx.whoCap': 'The sender',
  'rx.introTitle': '{who} sent you an encrypted secret',
  'rx.introTitleAnon': 'Someone sent you an encrypted secret',
  'rx.proveTitle': 'Confirm your mailbox: {recipient}',
  'rx.proveBody':
    'You will send a ready-made e-mail, from your mailbox, to our service. It is only used to confirm the mailbox is yours. {who} does not receive it.',
  'rx.ipNote': '{who} can see your IP address, like any website you visit: live, your device connects to theirs.',
  'rx.revealedTitle': 'From {who}',
  'rx.revealedAnon': 'Here is what was sent to you',
  'rx.directLead': '{who} is sending you the secret live, from their device. Keep this page open.',
  'rx.timeChip': 'This e-mail stays valid: {time}',
  'rx.timeOver': 'Time is up',
  'rx.notYou': 'If you did not decrypt it, tell {who} right away.',
  'rx.writeTo': 'E-mail {who}',
  'rx.senderDeclared': '{sender} (name given by the sender, not checked)',
  'rx.modeDirect': 'Live (browser to browser)',
  'rx.modeDirectApp': 'Live (from the oneSafe Share app)',
  'rx.modeServer': 'Stored',
  'rx.stepSave': 'Receive',
  'rx.stepShow': 'Show',
  'rx.invalidLink': 'Invalid link.',
  'rx.noFragment': 'The link is incomplete: the end is missing. Copy the whole link from the message you received, then open it again.',
  'rx.badFragment': 'The link is incomplete or was changed. Open it again exactly as you received it, in full.',
  'rx.loading': 'Loading…',
  'rx.loadFailed': 'Could not load the page: reload it.',
  'rx.inAppHint':
    'You are in an app’s built-in browser: it may not save the file. Copy the full link below and paste it into Safari, Chrome or Firefox. The app’s “Open in browser” button drops part of it.',
  'rx.iphoneHint': 'On iPhone, Safari saves downloads to iCloud Drive by default.',
  'rx.tooBig': 'This file ({size}) is too large for this browser. Open the link you received {where}.',
  'rx.tooBigMobile': 'on a computer',
  'rx.tooBigDesktop': 'in Chrome, Edge or Firefox',
  'rx.proofWaiting': 'Waiting for your e-mail… This page updates by itself.',
  'rx.proofReceived': 'E-mail received. Checking…',
  'rx.proofVerified': 'Mailbox confirmed.',
  'rx.proofRejected': 'Confirmation failed.',
  'rx.left5': 'This e-mail stays valid for 5 more minutes.',
  'rx.left1': 'This e-mail stays valid for 1 more minute.',
  'rx.left0': 'Time is up: press “New e-mail” to get another one.',
  'rx.resuming': 'Resuming the reception…',
  'rx.proofExpired': 'Your confirmation has expired: send a new confirmation e-mail.',
  'rx.decrypting': 'Decrypting…',
  'rx.decryptFailed': 'Could not decrypt the secret: the link is incomplete or changed.',
  'rx.confirmingRead': 'Confirming the read…',
  'rx.keepFile': 'Download the file',
  'rx.keepText': 'Copy it if needed',
  'rx.keepItem': 'Copy the values you need',
  'rx.ackOk': 'That was the last read: the secret has been erased from the server. {keep} before closing the page.',
  'rx.ackPending': 'The secret will be erased from the server within about ten minutes. {keep} before closing the page.',
  'rx.directReadDone': 'Received directly from the sender, without going through our storage server. This share has ended. {keep} before closing the page.',
  'rx.timeLeft': 'Time left: {time}',
  'rx.dlKeys': '(shortcut {keys})',
  'rx.keysFirefoxPc': 'Ctrl+Shift+Y',
  'rx.joining': 'Mailbox confirmed. Connecting to the transfer service…',
  'rx.waitingSender': 'Mailbox confirmed. Waiting for the sender… The transfer will start as soon as they reopen their page.',
  'rx.waitingSenderApp': 'Mailbox confirmed. Waiting for the sender… The sender must reopen oneSafe Share for the transfer to start.',
  'rx.connecting': 'Mailbox confirmed. Connecting directly to the sender…',
  'rx.claiming': 'Getting the key…',
  'rx.confirming': 'Checking the secure connection…',
  'rx.ready': 'Ready to receive {name} ({size}).',
  'rx.transferringPct': 'Receiving… {pct} %',
  'rx.transferring': 'Receiving…',
  'rx.reconnecting': 'Connection interrupted, resuming…',
  'rx.finalizing': 'Final check…',
  'rx.done': 'File received and verified.',
  'rx.failedFallback': 'The direct transfer failed. The sender can upload the secret to the server: keep this page open.',
  'rx.failed': 'The transfer failed. {reason}.',
  'rx.switched': 'The sender uploaded the secret to the server. Retrieving…',
  'rx.expiredDirect': 'The sender did not reconnect in time. Try again later: you will have to send a new confirmation e-mail.',
  'rx.notePicker': 'If you choose an existing file, it will be replaced immediately.',
  'rx.noteSw': 'The file is saved to your downloads as it arrives.',
  'rx.noteMemory': 'The file will be downloaded at the end of the transfer: keep this page open until then.',
  'rx.save': 'Save {name} ({size})',
  'rx.incomplete': 'The saved file is incomplete: do not use it.',
  'rx.doneUrlExpired': 'The download link has expired: the file is in your downloads.',
  'rx.doneUrl': 'Download started: the file is in your downloads.',
  'rx.donePicker': 'The file was saved to the chosen location.',
  'rx.doneDownloads': 'The file is in your downloads.',
  'rx.doneEnd': ' This share is now over.',
  'item.reveal': 'Show',
  'item.hide': 'Hide',
  'item.copy': 'Copy',
  'item.masked': 'hidden value',
  'item.noLabel': 'Untitled',
  'item.empty': '(empty)',
  'item.bundleNote': 'This file contains a text file with the values in plain text (passwords included). Delete it after use.',
  'item.unsupported':
    'This content needs a newer version: update oneSafe Share by reloading this page later, or open the link in the oneSafe Share app.',

  'tx.hour1': '1 hour',
  'tx.hours': '{n} hours',
  'tx.days': '{n} days',
  'tx.encryptFailed': 'Could not encrypt the secret: reload the page.',
  'tx.unexpected': 'Unexpected error: try again.',
  'tx.tooBig': 'File too large ({size}, 25 MB max).',
  'tx.createDirect': 'Create the direct link',
  'tx.createServer': 'Create the secure link',
  'tx.fileLimitDirect': '(25 MB max on the server; much more live)',
  'tx.fileLimit': '(25 MB max)',
  'tx.enterText': 'Enter the text to share.',
  'tx.chooseFile': 'Choose a file.',
  'tx.badRecipient': 'This e-mail address looks invalid: check it.',
  'tx.directRunning': 'A direct share is already running in this tab: open a new tab to create another one.',
  'tx.mobileConfirm':
    'This file is {size}. From a phone, sending it directly can take about {eta} (estimate). Keep this page open and the screen on until the end. Continue?',
  'tx.encrypting': 'Encrypting…',
  'tx.textTooLong': 'Text too long (25 MB max).',
  'tx.sending': 'Sending…',
  'tx.creating': 'Creating the share…',
  'tx.fallbackNote': 'The same link will keep working.',
  'tx.closedStop': 'Share stopped.',
  'tx.closedBye': 'Share closed: the page was left.',
  'tx.closedReload': 'Share closed: the page was reloaded.',
  'tx.closedExpired': 'The share has expired.',
  'tx.closedOffline': 'Share closed: this page stayed disconnected for too long.',
  'tx.closedOperator': 'This share was closed by oneSafe.',
  'tx.closedClaims': 'This share has reached its maximum number of attempts.',
  'tx.closedReplaced': 'This share is now followed in another tab.',
  'tx.closedNotFound': 'This share no longer exists.',
  'tx.closed': 'The share has been closed.',
  'tx.verifPending': 'The recipient is confirming their mailbox…',
  'tx.verifVerified': 'The recipient confirmed their mailbox.',
  'tx.verifExpired': 'A decryption attempt expired without confirmation.',
  'tx.verifRejected': 'A decryption attempt failed: {reason}',
  'tx.verifRejectedDefault': 'invalid confirmation.',
  'tx.titleOffline': 'Connection lost · oneSafe Share',
  'tx.titleConnected': 'Recipient connected · oneSafe Share',
  'tx.notifyTransmitted': 'File sent to the recipient.',
  'tx.notifyDelivered': 'File delivered to the recipient.',
  'tx.titleDelivered': 'File delivered · oneSafe Share',
  'tx.titleUploaded': 'File uploaded · oneSafe Share',
  'tx.notifyFailed': 'The direct transfer failed.',
  'tx.titleFailed': 'Transfer failed · oneSafe Share',
  'tx.titleClosed': 'Share closed · oneSafe Share',
  'tx.titlePct': '{pct} % sent · oneSafe Share',
  'tx.notifyVerified': 'The recipient confirmed their mailbox: the transfer is about to start.',
  'tx.titleVerified': 'Recipient’s mailbox confirmed · oneSafe Share',
  'tx.waiting': 'Waiting for the recipient.',
  'tx.offline': 'Connection lost, reconnecting…',
  'tx.connecting': 'Connecting to the recipient…',
  'tx.awaitingAccept': 'The recipient is choosing where to save the file…',
  'tx.transferringPct': 'Sending… {pct} %',
  'tx.transferring': 'Sending…',
  'tx.reconnecting': 'Connection interrupted, resuming…',
  'tx.finalizing': 'File sent, waiting for confirmation…',
  'tx.doneUnacked': 'File sent, receipt not confirmed: you can close this page.',
  'tx.done': 'File delivered: you can close this page.',
  'tx.failedAuth': 'The connection could not be authenticated: the transfer was blocked for security.',
  'tx.failed': 'The direct connection failed.',
  'tx.uploading': 'Uploading the encrypted secret to the server…',
  'tx.fallbackDone': 'File uploaded to the server: the recipient will decrypt it with the same link.',
  'tx.checkLink': 'Check that the recipient opened the full link, unchanged.',
  'tx.notifyTransmittedText': 'Text sent to the recipient.',
  'tx.notifyDeliveredText': 'Text delivered to the recipient.',
  'tx.titleDeliveredText': 'Text delivered · oneSafe Share',
  'tx.titleUploadedText': 'Text uploaded · oneSafe Share',
  'tx.awaitingAcceptText': 'Sending the text…',
  'tx.finalizingText': 'Text sent, waiting for confirmation…',
  'tx.doneUnackedText': 'Text sent, receipt not confirmed: you can close this page.',
  'tx.doneText': 'Text delivered: you can close this page.',
  'tx.fallbackDoneText': 'Text uploaded to the server: the recipient will decrypt it with the same link.',
  'tx.finalFallback': 'This direct share cannot continue: upload the secret to the server or stop the share.',
  'tx.finalNoFallback': 'This direct share cannot continue: stop the share and create a new one later.',
  'tx.retryOpen': 'The recipient can try again by reopening the link: keep this page open.',
  'tx.uploadedSr': ' — uploaded to the server',
  'tx.confirmStop': 'Stop the share? The link will no longer work.',
  'tx.notifyOn': 'Notifications on',
  'tx.notifyAsk': 'Notify me',
  'tx.readyDirect': 'Direct share ready',
  'tx.headMoving': 'Transfer in progress',
  'tx.ready': 'Link ready',
  'tx.awakeMobile': 'Keep this page open and the screen on during the share.',
  'tx.awakeDesktop': 'Do not put your computer to sleep during the share.',
  'tx.mailSubject': 'Encrypted secret sent with oneSafe Share',
  'tx.mailProof':
    'To decrypt it, you will send a ready-made e-mail from {recipient}: that is expected, it confirms this mailbox is yours. In doubt? Check with the sender another way before you click.',
  'tx.mailDirect': 'I am sending you an encrypted secret live: open the link while my sending page stays open.',
  'tx.mailServer': 'I sent you an encrypted secret.',
  'tx.mailOpen': 'Open: {link}',
  'tx.sendWith': 'Send with {provider}',
  'tx.reloadCancelledFor': 'Your share for {email} was cancelled because the page was closed or reloaded. The link you sent no longer works.',
  'tx.reloadCancelled': 'Your direct share was cancelled because the page was closed or reloaded. The link you sent no longer works.',
  'tx.recreateFor': 'Create a new share for {email}',
  'tx.recreate': 'Create a new share',
  'typed.words': 'Secrets|Passwords|IBANs|Codes|Files|Logins',

  'sec.manifestMissing': 'manifest not found ({status})',
  'sec.manifestFormat': 'unknown manifest format',
  'sec.manifestInvalid': 'invalid manifest',
  'sec.colResult': 'Result',
  'sec.colLocal': 'Recomputed',
  'sec.colFile': 'File',
  'sec.colAnnounced': 'Announced',
  'sec.cannotCheck': 'Cannot check the files: {reason}.',
  'sec.unexpected': 'unexpected error',
  'sec.groupCore': 'Encryption (core)',
  'sec.groupOther': 'Other files',
  'sec.noSubtle': 'Cannot recompute the digests: this browser does not allow it on this connection.',
  'sec.same': '✓ identical',
  'sec.different': '✗ different',
  'sec.unreadable': '✗ unreadable',
  'sec.downloadFailed': 'Some files could not be downloaded: the comparison could not be made.',
  'sec.aggregateFailed': 'Cannot recompute the overall digest.',
  'sec.mismatch': 'The files received do not match the manifest.',
  'sec.match':
    'The files received by this page match the manifest announced by the server. This is no proof of authenticity until the code is published.',
  'sec.unknown': 'unknown',
  'sec.skew': 'The server ({sha}) and the web page ({build}) do not come from the same version.',
};

export const MESSAGES = Object.freeze({ fr: FR, en: EN });

/** `key` in `lang` (French when missing), `{name}` placeholders replaced by `vars.name`. */
export function translate(lang, key, vars) {
  const text = MESSAGES[lang]?.[key] ?? FR[key] ?? key;
  return vars ? text.replace(/\{(\w+)\}/g, (m, name) => (name in vars ? String(vars[name]) : m)) : text;
}

/** A script text in the page language. */
export const t = (key, vars) => translate(LANG, key, vars);

// ---------------------------------------------------------------- server error codes (AMENDMENT-native §8.3)

// Codes whose text carries a value from the server (`rate_limited`: seconds, `domain_not_eligible`: the reason) keep
// the server's own text, which follows the browser's Accept-Language anyway.
const API_ERRORS = {
  bad_meta: ['Erreur technique : rechargez la page et réessayez.', 'Technical error: reload the page and try again.'],
  bad_share_id: ['Erreur technique : rechargez la page et réessayez.', 'Technical error: reload the page and try again.'],
  bad_nonce: ['Vérification introuvable', 'Verification not found'],
  bad_recipient: ['Adresse du destinataire invalide', 'Invalid recipient address'],
  bad_sender: ['Adresse de l’expéditeur invalide', 'Invalid sender address'],
  bad_keys: ['Erreur technique : rechargez la page et réessayez.', 'Technical error: reload the page and try again.'],
  bad_ciphertext: ['Format chiffré non reconnu : rechargez la page.', 'Unrecognized encrypted format: reload the page.'],
  bad_ttl: ['Durée invalide', 'Invalid lifetime'],
  bad_size: ['Erreur technique : rechargez la page et réessayez.', 'Technical error: reload the page and try again.'],
  unexpected_body: ['Erreur technique : rechargez la page et réessayez.', 'Technical error: reload the page and try again.'],
  bad_body: ['Requête invalide', 'Invalid request'],
  bad_app: ['Erreur technique : rechargez la page et réessayez.', 'Technical error: reload the page and try again.'],
  denied: ['Action refusée depuis cette adresse.', 'Action refused from this address.'],
  bad_secret: ['Erreur technique : rechargez la page et réessayez.', 'Technical error: reload the page and try again.'],
  ack_invalid: ['Accusé de réception invalide', 'Invalid read receipt'],
  forbidden: ['Origine refusée', 'Origin refused'],
  session_invalid: ['Session de vérification absente ou invalide', 'Missing or invalid verification session'],
  not_found: ['Partage introuvable ou supprimé', 'Share not found or deleted'],
  verification_not_found: ['Vérification introuvable', 'Verification not found'],
  conflict_id: ['Erreur technique : rechargez la page et réessayez.', 'Technical error: reload the page and try again.'],
  not_verified: ['Vérification non validée ou déjà utilisée', 'Verification not validated or already used'],
  sender_offline: ['L’expéditeur n’est pas connecté.', 'The sender is not connected.'],
  not_joined: ['Connexion au transfert absente.', 'Transfer connection missing.'],
  not_claimed: ['Aucune tentative en cours pour cette vérification.', 'No attempt in progress for this verification.'],
  not_p2p: ['Ce partage n’est pas en mode direct.', 'This share is not in Live mode.'],
  sender_online: ['La page d’envoi est toujours ouverte.', 'The sending page is still open.'],
  reload: ['Rechargez la page.', 'Reload the page.'],
  busy: [
    'La réception est déjà en cours dans un autre onglet de ce navigateur.',
    'Receiving is already in progress in another tab of this browser.',
  ],
  gone: ['Ce partage n’est plus disponible', 'This share is no longer available'],
  claims_exhausted: ['Ce partage a atteint le nombre maximal de tentatives.', 'This share has reached its maximum number of attempts.'],
  verification_expired: ['La confirmation a expiré : recommencez.', 'The confirmation has expired: start again.'],
  too_large: ['Secret trop volumineux (25 Mo max)', 'Secret too large (25 MB max)'],
  bad_content_type: ['Erreur technique : rechargez la page et réessayez.', 'Technical error: reload the page and try again.'],
  upgrade_required: [
    'Cette version de oneSafe est trop ancienne pour oneSafe Share : mettez l’application à jour.',
    'This version of oneSafe is too old for oneSafe Share: update the app.',
  ],
  too_many_attempts: ['Trop de tentatives, réessayez dans quelques minutes', 'Too many attempts, try again in a few minutes'],
  server_error: ['Erreur inattendue du serveur', 'Unexpected server error'],
};
export const API_ERROR_CODES = Object.freeze(Object.keys(API_ERRORS));

/** The text of a server error in `lang`: by its `code` when known here, else the server's text, else "Erreur <status>". */
export function apiErrorTextIn(lang, code, serverText, status) {
  const known = typeof code === 'string' && Object.prototype.hasOwnProperty.call(API_ERRORS, code) ? API_ERRORS[code] : null;
  if (known) return known[lang === 'en' ? 1 : 0];
  if (typeof serverText === 'string' && serverText) return serverText;
  return translate(lang, 'common.httpError', { status });
}
export const apiErrorText = (code, serverText, status) => apiErrorTextIn(LANG, code, serverText, status);

// ---------------------------------------------------------------- formatting

const nf = (v, digits) => v.toLocaleString(LOCALE, { maximumFractionDigits: digits });

export function formatSize(n) {
  if (n < 1024) return t('size.b', { n });
  if (n < 1024 ** 2) return t('size.kb', { n: nf(n / 1024, 0) });
  if (n < 1024 ** 3) return t('size.mb', { n: nf(n / 1024 ** 2, 1) });
  return t('size.gb', { n: nf(n / 1024 ** 3, 2) });
}

export function formatDuration(seconds) {
  if (seconds < 60) return `${Math.max(1, Math.round(seconds))} s`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes} min`;
  const m = minutes % 60;
  return m ? `${Math.floor(minutes / 60)} h ${String(m).padStart(2, '0')}` : `${minutes / 60} h`;
}

export const formatDateTime = (date) => new Date(date).toLocaleString(LOCALE);
export const formatTime = (date) => new Date(date).toLocaleTimeString(LOCALE, { hour: '2-digit', minute: '2-digit' });

// ---------------------------------------------------------------- static HTML (English only: French is in the HTML)

// A value is a string (textContent) or rich segments: strings, and {b}, {em}, {code} or {a, href, blank} objects,
// rendered as elements (never parsed as HTML).
export const STATIC_EN = {
  // shared chrome
  'brand.home': 'oneSafe Share, home',
  'nav.security': 'Why is it secure?',
  'nav.securityNewTab': 'Why is it secure? (new tab)',
  'footer.madeBy': ['Made by ', { a: 'Lunabee Studio', href: 'https://www.lunabee.studio/', blank: true }, ' with ', { heart: '♥', label: 'love' }, ' in the Alps!'],
  'anim.pause': 'Pause the animation',
  'steps.label': 'Steps',

  // index.html
  'home.title': 'oneSafe Share · Secure sharing',
  'home.description':
    'Send a secret text or file that only the recipient can decrypt, with the link and access to their mailbox. Encrypted in your browser, no account, no password.',
  'home.heroSr': 'Your secrets, well kept',
  'home.heroKept': 'kept safe',
  'home.lead': 'Like registered mail: the recipient needs the link and access to their mailbox to decrypt the secret.',
  'home.story1': 'You write the secret, and the recipient’s e-mail',
  'home.story2': 'You send the link',
  'home.story3': 'The recipient confirms their identity through their mailbox',
  'home.story4': 'They decrypt the secret once, then the content is erased',
  'home.stepCreate': 'Create',
  'home.stepSendLink': 'Send the link',
  'home.stepOpen': 'Decrypted by the recipient',
  'home.stepTransfer': 'Transfer',
  'home.stepDone': 'Done',
  'home.recreate': 'Create a new share',
  'home.kindLabel': 'Secret type',
  'home.kindText': 'Text',
  'home.kindFile': 'File',
  'home.textLabel': 'Text to share',
  'home.textPlaceholder': 'Password, IBAN, code…',
  'home.fileLabel': 'File to share',
  'home.modeLegend': 'Sending mode',
  'home.modeServer': 'Stored',
  'home.modeServerHint': '25 MB max. Available while the link is valid.',
  'home.modeDirect': 'Live',
  'home.modeDirectHint': 'No size limit. Peer to peer, not stored. Page must be kept open.',
  'home.modeLocked': 'File over 25 MB: Live mode only.',
  'home.modesMore': 'Learn more',
  'home.modesMoreNewTab': 'Learn more about the two sending modes (new tab)',
  'home.recipientLabel': 'Recipient’s e-mail address',
  'home.recipientPlaceholder': 'alice@example.com',
  'home.recipientWhy': 'The recipient will need it to confirm their identity and decrypt the secret. We mustn’t see the full link, that’s why you have to send the e-mail.',
  'home.recipientWhyBtn': 'Why?',
  'home.recipientWhyMore':
    'To decrypt the secret, the recipient sends a ready-made e-mail from this address: that confirms it is theirs. The end of the link holds half of the key; your browser never sends it to us, so we can neither decrypt your secret nor send the link for you.',
  'home.ttl': 'Link valid for',
  'home.ttl1h': '1 hour',
  'home.ttl2h': '2 hours',
  'home.ttl4h': '4 hours',
  'home.ttl8h': '8 hours',
  'home.ttl12h': '12 hours',
  'home.ttl24h': '24 hours',
  'home.create': 'Create the secure link',
  'home.progress': 'Encrypting and uploading to the server…',
  'home.secureNote': 'Encrypted on your device, in the browser, before sending: we do not hold the key to read it.',
  'home.linkReady': 'Link ready',
  'home.sendTo': [
    'Send this link only to ', { id: 'created-recipient' },
    '. To decrypt the secret, they will send a ready-made e-mail from their mailbox: tell them, it is expected.',
  ],
  'home.stayLead': 'The secret leaves from this page: keep it open until the transfer ends. If you close it, the link stops working.',
  'home.copyLink': 'Copy the link',
  'home.shareLink': 'Share the link…',
  'home.mailto': 'Send by e-mail',
  'home.comeback': 'Come back to this page after sending the link: the secret leaves from here.',
  'home.expires': 'Expires on ',
  'home.notKept': 'We do not keep this link: copy it now.',
  'home.fallback': 'Upload to the server instead',
  'home.attempts': 'Decryption attempts',
  'home.awake': 'Do not put your computer to sleep during the share.',
  'home.p2pPrivacy': 'The recipient may see your IP address.',
  'home.sound': 'Sound when the recipient is verified and at the end',
  'home.notify': 'Notify me',
  'home.stop': 'Stop the share',
  'home.newShare': 'New share',
  'home.newShareTab': 'New share (in a new tab)',

  // s.html
  's.title': 'oneSafe Share · Encrypted secret',
  's.copyTo': 'Copy the address',
  's.copySubject': 'Copy the subject',
  's.stepProve': 'Confirm by e-mail',
  's.stepShow': 'Show',
  's.loading': 'Loading…',
  's.goneTitle': 'Link unavailable',
  's.goneLead': 'This link no longer works.',
  's.goneNext': 'Ask the sender for a new link.',
  's.ownShare': 'Create my own share',
  's.otherTabTitle': 'Already open in another tab',
  's.otherTab': 'This link is already open in another tab of this browser. Continue there, or close it and try again here.',
  's.otherTabRetry': 'Try again here',
  's.introTitle': 'An encrypted secret is waiting for you',
  's.introLead': 'It works like registered mail: to decrypt the secret, confirm that this mailbox is yours.',
  's.proveTitle': 'Confirm that this is your mailbox',
  's.once': 'It can be decrypted only once. Not expecting it? Close this page.',
  's.details': 'Details',
  's.from': 'From',
  's.to': 'To',
  's.expires': 'Expires',
  's.mode': 'Mode',
  's.sender': 'Sender',
  's.size': 'Size',
  's.claims': 'Attempts left',
  's.presenceNote':
    'The sender does not have their page open right now: the transfer can only start when they come back. You can still confirm your mailbox now.',
  's.p2pPrivacy': 'The sender can see your IP address, like any website you visit: live, your device connects to theirs.',
  's.copyFullLink': 'Copy the full link',
  's.resume': 'Resume receiving (no new e-mail)',
  's.prove': 'Confirm by e-mail',
  's.waitingTitle': 'Send the confirmation e-mail',
  's.waitingLead': [
    'The message is already written. Send it as is from ',
    { id: 'waiting-recipient' },
    ' (“From” field), then come back here.',
  ],
  's.openMail': 'Open my mail app',
  's.noButton': 'The button does not work?',
  's.man1': 'In your mail app, create a new message.',
  's.man2': ['Copy this address into the ', { b: '“To”' }, ' field:'],
  's.man3': ['Copy this text, with its code in square brackets, into the ', { b: '“Subject”' }, ' field:'],
  's.man4': 'Do not change the subject. The message body does not matter: send it, then come back here.',
  's.copy': 'Copy',
  's.proofProgress': 'Confirmation progress',
  's.proofReceived': 'E-mail received',
  's.proofSignature': 'Checking the e-mail',
  's.proofValid': 'Mailbox confirmed',
  's.proofWaiting': 'Waiting for your e-mail… This page updates by itself.',
  's.restart': 'New e-mail (do not use the old one)',
  's.antiPhishing': 'Only send this e-mail if you opened this link yourself.',
  's.rejectedTitle': 'Unable to decrypt this secret',
  's.rejectedLead': 'We could not decrypt this secret. Here is why.',
  's.why': 'Technical detail',
  's.retry': 'Try again',
  's.revealedTitle': 'Secret received',
  's.revealedLead': 'Copy or download it now: this secret can be decrypted only once.',
  's.textItem': 'Text',
  's.download': 'Download',
  's.dlStarted': 'Download started',
  's.dlWhere': 'The file is in your downloads.',
  's.dlAgain': 'Did the download not start? Try again',
  's.dlArrow': 'Your downloads',
  's.unsupportedTitle': 'Secret type not supported',
  's.reload': 'Reload the page',
  's.directTitle': 'Receiving live',
  's.directLead': 'The secret comes straight from the sender’s device. Keep this page open.',
  's.resumeNote': 'You already confirmed your mailbox in this browser less than 30 minutes ago: no need to send another e-mail.',
  's.save': 'Save',
  's.retryDirect': 'Start again',

  // securite.html
  'sec.title': 'oneSafe Share · Why is it secure',
  'sec.description':
    'How oneSafe Share protects your shares: encryption in the browser, a key in two halves, proof by signed e-mail, a single read.',
  'sec.h1': 'Why is it secure',
  'sec.l1': 'Your secret is encrypted in your browser with a key cut in two.',
  'sec.l2': 'One half travels in the link. We keep the other and hand it over only after an e-mail from the recipient’s mailbox.',
  'sec.l3': 'Once decrypted, the secret is erased from our server. Whoever has the link and access to the mailbox can decrypt it: send the link to the right person.',
  'sec.picLabel': 'The key is cut in two',
  'sec.pic1': 'The link',
  'sec.pic1b': '½ key',
  'sec.pic2': 'E-mail from the mailbox',
  'sec.pic2b': '½ key handed over',
  'sec.pic3': 'Decrypted',
  'sec.pic3b': 'once',
  'sec.pic4': 'Erased',
  'sec.halfLink': 'Half in the link',
  'sec.halfLinkB': 'Never sent to the server',
  'sec.halfUs': 'Half with us',
  'sec.halfUsB': 'Handed over only after the e-mail proof',
  'sec.more': 'For the curious: details, known limits and running version',
  'sec.keysTitle': 'Two halves of a key',
  'sec.keys1': 'The secret is encrypted in your browser, before anything is sent, with a key in two halves.',
  'sec.keysK1': [
    { b: 'The first half (K1)' },
    ' is in the link, after the “#”. Browsers never send that part of the address to the server, and our pages give it to nobody: no referrer, no third-party script. One exception: the service or app that carries the link (mail app, text message, the “Send with Gmail / Outlook” button) sees the full link, like any message you send. With that button, the link also stays in your browser history.',
  ],
  'sec.keysK2': [
    { b: 'The second half (K2)' },
    ' is kept by the server, encrypted on its disk with a key of its own. The server can therefore read it: that is why K1, which it never sees, is essential.',
  ],
  'sec.keysBoth': ['Neither is enough on its own: you need the full link ', { em: 'and' }, ' the key the server only hands to whoever proves they have the recipient’s mailbox.'],
  'sec.proofTitle': 'Proving the mailbox is yours',
  'sec.proof1': 'The server only hands out K2 after a proof: an e-mail sent from the recipient’s address and signed by their mail provider (DKIM signature). It confirms the mailbox, not the person.',
  'sec.proof2': 'The sender of that e-mail must be exactly the address chosen for the share.',
  'sec.proof3': 'The proof code works once, expires after 20 minutes and only works in the browser that asked for it.',
  'sec.proof4':
    'In Live mode, this browser stays recognized for 30 minutes after the proof. A new attempt needs no new e-mail. This holds in this browser only, and within the limit of 3 attempts per share.',
  'sec.readTitle': 'A single read',
  'sec.read1':
    'Once the secret is decrypted and verified, your browser sends a read receipt that the server cannot forge. The encrypted secret and K2 are then erased from our server. Whatever the recipient copied or downloaded stays with them.',
  'sec.read2': 'At most 3 decryption attempts are possible per share.',
  'sec.directTitle': 'Live mode',
  'sec.direct1':
    'The file goes straight from one browser to the other. If it goes through our relay, it stays encrypted and is not kept there. If the direct connection fails, the sender can upload the file to the server (25 MB max): it is then stored there, encrypted.',
  'sec.direct2': 'Both browsers check that they are really talking to each other before exchanging a single byte of the file.',
  'sec.direct3': 'Your IP address is visible to the other person as soon as the recipient’s mailbox is confirmed.',
  'sec.appTitle': 'In the oneSafe Share app',
  'sec.app1':
    'The oneSafe Share app (Android and iOS) uses the same protocol and the same server as these pages: the same encryption, the same proof by e-mail, the same single read.',
  'sec.app2': 'When the app is installed, it opens share links itself.',
  'sec.app3':
    'A received secret stays in memory, in a protected preview: it is written to the device only if you choose to save it as a file.',
  'sec.app4':
    'What the app keeps during a share (the list of sent shares, the keys to copy the link again, the recipient session) is encrypted with a key of this device (Keychain on iOS, Keystore on Android).',
  'sec.app5': 'The app sends the same technical outcome report as the web pages: no address, no file name, no secret.',
  'sec.serverTitle': 'What the server sees, and what it does not',
  'sec.sees': 'The server sees',
  'sec.neverSees': 'The server never sees',
  'sec.sees1': 'the recipient’s address;',
  'sec.sees2': 'the sender’s name or e-mail, only if a client sends them (neither these pages nor the app ask for them);',
  'sec.sees3': 'the size, dates and mode of the share;',
  'sec.sees4': 'the IP address and the browser used (technical logs and the share record);',
  'sec.sees5': 'the proof e-mail (headers and signature);',
  'sec.seesApp': 'the type of application (web, Android, iOS) and its version;',
  'sec.sees6': 'K2: it keeps it encrypted with its own key and decrypts it to hand it to the recipient after the proof.',
  'sec.never1': 'K1;',
  'sec.never2': 'the secret in plain text;',
  'sec.never3': 'the file name;',
  'sec.never4': 'the read receipt before it is sent (it only keeps its fingerprint).',
  'sec.limitsTitle': 'Known limits',
  'sec.limits1': 'Anyone who has both the full link and access to the recipient’s mailbox can decrypt the secret. That includes the case where the link was sent to that same mailbox: send it another way for real double protection.',
  'sec.limits2':
    'For 30 minutes after the proof (Live mode), anyone with the link in the same browser can restart the reception without a new e-mail. On a shared computer, close the page when you are done.',
  'sec.limits3':
    'The mail service the sender uses to send the link sees the full link; with the “Send with Gmail / Outlook” buttons, their browser history keeps it too.',
  'sec.limits4': 'You trust the code our site serves you at the moment you use it (see “Running version” below).',
  'sec.limits5': 'A mail provider that does not sign its e-mails (DKIM) cannot be used as proof; a forwarded e-mail is refused.',
  'sec.limits6': 'No DNSSEC; the server key that protects K2 is a local key.',
  'sec.limits7':
    'A read is counted when your browser confirms the receipt. Without that, the secret is erased anyway. In Stored mode, that is 10 minutes after the key is handed over. In Live mode, the share closes when the sender sees the delivery, otherwise at expiry.',
  'sec.limits8':
    'Live mode: your IP address is visible and the sending page must stay open. iPhone and iPad: 256 MB maximum when receiving. Safari on a computer: 1 GB maximum. A reload during the transfer restarts the reception: that is one more attempt, 3 at most. The relay only uses port 3478: on a heavily filtered network, the sender can upload the file to the server if it is 25 MB or less.',
  'sec.limits9': 'Proof e-mails are received without TLS encryption.',
  'sec.limits10': 'This is not a legally registered e-mail: no receipt, no legal value. In Stored mode, you will not know when the secret is decrypted and cannot cancel it.',
  'sec.keep': 'The share record (recipient address, dates, size, IP address and browser) is deleted 7 days after the share ends. The proof e-mail log and the direct-transfer reports are deleted after 30 days. Daily counters with no address or identifier are kept. The server’s technical logs also hold the IP address and are not covered by these periods.',
  'sec.sourceTitle': 'Source code',
  'sec.source1':
    'oneSafe is open source, under the Apache-2.0 license: the code of the oneSafe app and of the sharing modules the oneSafe Share app uses is public. The interface of the oneSafe Share app is not published.',
  'sec.source2': [
    'The code of oneSafe Share (server and web page) is published to the oneSafe-share repository at every production release: the tag ',
    { code: 'deploy-<version>' },
    ' matches the “Server” version shown below. The digests below let you compare the scripts and pages this site serves you with that code.',
  ],
  'sec.versionTitle': 'Running version',
  'sec.server': 'Server',
  'sec.webPage': 'Web page',
  'sec.aggregate': 'Announced overall digest',
  'sec.aggregateLocal': 'Recomputed overall digest',
  'sec.unverifiable': 'This version matches no published commit: it cannot be verified.',
  'sec.computing': 'Computing the digests…',
  'sec.caption': 'SHA-256 digests of the served files',
  'sec.thFile': 'File',
  'sec.thAnnounced': 'Announced digest',
  'sec.thLocal': 'Recomputed digest',
  'sec.thResult': 'Result',
  'sec.checkTitle': 'What this check shows, and what it does not',
  'sec.check1': ['The manifest (', { code: '/hashes.json' }, ') says what the published image announces: the SHA-256 digest of every script and every page.'],
  'sec.check2':
    'The recomputed digests are those of the files this page has just downloaded itself, not those of the scripts already running in another tab: a server can answer differently when loading a script and for this request.',
  'sec.check3': ['The server version (', { code: '/api/health' }, ') is declared by the server itself.'],
  'sec.check4': 'Response headers (including the content security policy), style sheets and images are not covered.',
  'sec.check5': 'A dishonest server could serve everything consistently: this check only makes sense once compared with the code in a public repository.',
  'sec.verifyFile': 'To check a file independently, for example:',
  'sec.verifyAll': 'The overall digest can be recomputed on a copy of the code of the same commit with:',
  'sec.createShare': 'Create a share',

  // fonctionnement.html (how the two sending modes work)
  'how.title': 'oneSafe Share · Stored or live',
  'how.description':
    'Stored or live: how oneSafe Share sends your text or file, where it waits for the recipient and when to choose each mode.',
  'how.h1': 'Stored or live',
  'how.lead':
    'Two ways to send a text or a file. Either way, the secret is encrypted on your device, in the browser, before it leaves. What changes: where it waits for the recipient.',
  'how.glanceTitle': 'At a glance',
  'how.server': 'Stored',
  'how.glanceServer1': 'The secret waits on our server, encrypted.',
  'how.glanceServer2': '25 MB max.',
  'how.glanceServer3': 'Once the link is sent, you can close the page.',
  'how.direct': 'Live',
  'how.glanceDirect1': 'The secret goes from your device to the recipient’s.',
  'how.glanceDirect2': 'Big files go through.',
  'how.glanceDirect3': 'Your page stays open until the end.',
  'how.more': 'Details, mode by mode',
  'how.commonTitle': 'In both modes',
  'how.common1': 'The secret is encrypted on your device, in the browser, before it leaves. We never hold the whole key: we cannot read it.',
  'how.common2': 'The key is cut in two. One half travels in the link. We keep the other.',
  'how.common3':
    'To decrypt the secret, the recipient sends a ready-made e-mail from their mailbox. Only the address you typed is accepted. That confirms their mailbox, and we hand them the other half of the key.',
  'how.common4': 'The secret can be decrypted only once. At most 3 decryption attempts are possible.',
  'how.common5': 'You choose how long the link stays valid. After that, it stops working.',
  'how.serverTitle': 'Stored mode',
  'how.serverIntro':
    'Your device encrypts the secret, then drops it off on our server. The recipient picks it up whenever they like, while the link is valid.',
  'how.where': 'Where the secret waits',
  'how.serverWhere': 'On our server, encrypted.',
  'how.size': 'Size',
  'how.serverSize': '25 MB max.',
  'how.time': 'Link lifetime',
  'how.serverTime': '1 to 24 hours, your choice.',
  'how.page': 'Your page',
  'how.serverPage': 'You can close it once the link is copied or sent.',
  'how.late': 'If the recipient takes a while',
  'how.serverLate': 'The secret waits for them until the link expires. Then it is erased and the link stops working.',
  'how.sees': 'What the recipient sees',
  'how.serverSees':
    'Once their mailbox is confirmed, the text is shown, or the file is offered for download. Once decrypted, the secret is erased from our server.',
  'how.ip': 'IP address',
  'how.serverIp': 'Neither you nor the recipient sees the other’s IP address. Our server sees each one, like any website.',
  'how.know': 'Will you be told?',
  'how.serverKnow': 'You will not know when the secret is decrypted, and you cannot cancel the share.',
  'how.directTitle': 'Live mode',
  'how.directIntro':
    'The secret stays on your device. Once the recipient has confirmed their mailbox, your browser sends it straight to them, still encrypted.',
  'how.directWhere': 'On your device, in the sending page. It is not stored on our server.',
  'how.directSize':
    'Files over 25 MB go through. The recipient’s browser may set a limit, for example 256 MB on iPhone and iPad or 1 GB with Safari on a computer. Before they confirm their mailbox, their page checks that their browser can receive the file. The oneSafe Share app sends up to 100 MB in Live mode and, on iPhone and iPad, receives up to 100 MB: above that, it offers to open the link in the browser.',
  'how.directTime': '1, 2, 8 or 24 hours, your choice, and as long as your page stays open.',
  'how.directPage':
    'Keep it open until the transfer ends. If you close or reload it, the link stops working. Sleep mode or a network outage that lasts too long also closes the share. On a phone, keep the screen on and come back to the page after sending the link.',
  'how.directLate':
    'They can come while the link is valid and your page is open. If your page is disconnected for a moment, theirs tells them the transfer will start when you are back.',
  'how.directSees':
    'Before confirming their mailbox, they are told that you will see their IP address. Then the secret arrives from your device. For a file, they choose “Save”, then a bar shows the progress. They keep their page open too.',
  'how.directIp':
    'The two browsers connect to each other: once the recipient’s mailbox is confirmed, each one sees the other’s IP address. When a direct connection is impossible, the data usually goes through our relay: it stays encrypted and is not kept there.',
  'how.directKnow': 'Your page tells you when the recipient confirms their mailbox, then when the secret is delivered. You can stop the share.',
  'how.fails': 'If the connection fails',
  'how.directFails':
    'Your page then offers to drop the secret off on our server instead, if it is 25 MB or less. The same link keeps working. This is not offered if the connection could not be authenticated: the transfer is then blocked for security.',
  'how.pickTitle': 'Which one to choose?',
  'how.pickServer': 'Stored, if…',
  'how.pickServer1': 'the recipient will decrypt the secret later, in a few hours for example.',
  'how.pickServer2': 'you do not want to keep the page open.',
  'how.pickServer3': 'the secret is 25 MB or less.',
  'how.pickServer4': 'you do not want the recipient to see your IP address.',
  'how.pickDirect': 'Live, if…',
  'how.pickDirect1': 'the file is over 25 MB.',
  'how.pickDirect2': 'you prefer the secret not to be stored on our server.',
  'how.pickDirect3': 'you can keep the page open until delivery.',
  'how.pickDirect4': 'you want to know when the secret is delivered.',
  'how.pickDirectNote': 'You and the recipient will then see each other’s IP address.',
  'how.security': ['Keys, the e-mail confirmation and the known limits are detailed in ', { a: 'Why is it secure?', href: '/securite' }],
};

/** Rich segments → nodes. Unknown objects render nothing; `id` reuses the existing element with that id. */
function segments(doc, parts, holder) {
  return parts.map((p) => {
    if (typeof p === 'string') return doc.createTextNode(p);
    if (p.id) return holder.querySelector(`#${p.id}`) ?? doc.createTextNode('');
    let node;
    if (p.b !== undefined) node = Object.assign(doc.createElement('strong'), { textContent: p.b });
    else if (p.em !== undefined) node = Object.assign(doc.createElement('em'), { textContent: p.em });
    else if (p.code !== undefined) node = Object.assign(doc.createElement('code'), { textContent: p.code });
    else if (p.heart !== undefined) {
      node = Object.assign(doc.createElement('span'), { className: 'heart', textContent: p.heart });
      node.setAttribute('role', 'img');
      node.setAttribute('aria-label', p.label);
    } else if (p.a !== undefined) {
      node = Object.assign(doc.createElement('a'), { textContent: p.a, href: p.href });
      if (p.blank) {
        node.target = '_blank';
        node.rel = 'noopener noreferrer';
      }
    } else node = doc.createTextNode('');
    return node;
  });
}

/** Sets `<html lang>` and, in English, replaces every marked text and attribute of `root`. */
export function localizePage(root = document) {
  const doc = root.ownerDocument ?? root;
  doc.documentElement.lang = LANG;
  if (LANG !== 'en') return;
  for (const el of root.querySelectorAll('[data-i18n]')) {
    const value = STATIC_EN[el.dataset.i18n];
    if (typeof value === 'string') el.textContent = value;
    else if (Array.isArray(value)) el.replaceChildren(...segments(doc, value, el));
  }
  for (const el of root.querySelectorAll('[data-i18n-attr]')) {
    for (const pair of el.dataset.i18nAttr.split(';')) {
      const [attr, key] = pair.split(':').map((s) => s.trim());
      if (attr && typeof STATIC_EN[key] === 'string') el.setAttribute(attr, STATIC_EN[key]);
    }
  }
}
