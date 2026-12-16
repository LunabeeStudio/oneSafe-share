// Turns a technical rejection reason ("règle 1 : …", stored in French) into a message the
// recipient can act on, in French or English (AMENDMENT-native §8.2). The technical reason
// stays available as `detail`.
import type { Lang } from '../i18n.js';

export function explainRejection(reason: string | null, recipientEmail: string, lang: Lang = 'fr'): string {
  const en = lang === 'en';
  const domain = recipientEmail.split('@')[1] ?? (en ? 'your domain' : 'votre domaine');
  const r = reason ?? '';
  if (/^règle 1 : aucune signature DKIM/.test(r)) {
    return en
      ? `Your mail service (${domain}) does not sign its e-mails with DKIM (a digital stamp showing where a message comes from), so we cannot confirm your mailbox. ` +
          `The administrator of ${domain} can turn this on; most hosts offer it (OVH, Google Workspace, Microsoft 365…). Meanwhile, ask the sender to use another of your addresses.`
      : `Votre messagerie (${domain}) ne signe pas ses e-mails avec DKIM (un cachet numérique qui atteste d'où vient un message) : nous ne pouvons donc pas confirmer votre boîte. ` +
          `L'administrateur de ${domain} peut activer cette option, proposée par la plupart des hébergeurs (OVH, Google Workspace, Microsoft 365…). En attendant, demandez à l'expéditeur d'utiliser une autre de vos adresses.`;
  }
  if (/^règle 1 :/.test(r)) {
    return en
      ? 'The message seems to have been modified on the way (forwarding, antivirus, mailing list…): its signature is no longer valid. ' +
          'Start again and send it directly from your mailbox, without forwarding or editing it.'
      : "Le message semble avoir été modifié en chemin (transfert, antivirus, liste de diffusion…) : sa signature n'est plus valide. " +
          'Recommencez et envoyez-le directement depuis votre boîte, sans le transférer ni le modifier.';
  }
  if (/^règle 2 : signature Google Workspace par défaut/.test(r)) {
    return en
      ? `Your Google Workspace mail (${domain}) does not sign your e-mails with your own domain yet. ` +
          `The administrator of ${domain} must enable DKIM in the Google Admin console (Apps → Google Workspace → Gmail → Authenticate email).`
      : `Votre messagerie Google Workspace (${domain}) ne signe pas encore vos e-mails avec votre propre domaine. ` +
          `L'administrateur de ${domain} doit activer DKIM dans la console Google Admin (Applications → Google Workspace → Gmail → Authentifier les e-mails).`;
  }
  if (/^règle 2 :/.test(r)) {
    return en
      ? `The message is not signed by ${domain} but by another domain (third-party sending service, subdomain…). ` +
          `Send it from your usual ${domain} mailbox.`
      : `Le message n'est pas signé par ${domain} mais par un autre domaine (service d'envoi tiers, sous-domaine…). ` +
          `Envoyez-le depuis votre messagerie ${domain} habituelle.`;
  }
  if (/^règle 3 :/.test(r)) {
    return en
      ? `Your mail service (${domain}) does not sign the subject or the recipient of the message: the confirmation is not strong enough. Contact the administrator of ${domain}.`
      : `Votre messagerie (${domain}) ne signe pas l'objet ou le destinataire du message : la confirmation n'est pas assez solide. Contactez l'administrateur de ${domain}.`;
  }
  if (/^règle 4 :/.test(r)) {
    return en
      ? `The DKIM signing key of ${domain} is too weak (under 2048 bits). The administrator of ${domain} must renew it.`
      : `La clé de signature DKIM de ${domain} est trop faible (moins de 2048 bits). L'administrateur de ${domain} doit la renouveler.`;
  }
  if (/^règle 6 :/.test(r)) {
    return en
      ? `The message was not sent from ${recipientEmail}, the address meant for this link. Pick it in the “From” field of your mail app, then start again from this page.`
      : `Le message n'est pas parti de ${recipientEmail}, l'adresse prévue pour ce lien. Choisissez-la dans le champ « De » de votre messagerie, puis recommencez depuis cette page.`;
  }
  if (/^règle 7 :|code expiré/.test(r)) {
    return en
      ? 'This e-mail is no longer valid (the code has expired or was already used). Ask for a new one and do not reuse the old one.'
      : "Cet e-mail n'est plus valable (délai dépassé ou déjà utilisé). Demandez-en un nouveau, sans réutiliser l'ancien.";
  }
  if (/^en-tête From /.test(r)) {
    return en
      ? 'The sender of the message is unreadable. Send a new message from your mailbox, without editing it.'
      : "L'expéditeur du message est illisible. Envoyez un nouveau message depuis votre boîte, sans le modifier.";
  }
  return en
    ? 'This e-mail was not accepted. Ask for a new one and send it as is, from the mailbox shown.'
    : "Cet e-mail n'a pas été accepté. Demandez-en un nouveau et envoyez-le tel quel, depuis la boîte indiquée.";
}
