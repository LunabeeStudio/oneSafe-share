// Server texts in French and English, and the `{error, code}` body of every /api/* refusal
// (oneSafe6_common/share-protocol/AMENDMENT-native.md §8). The language comes from the requesting client's Accept-Language only (never
// the share, the sender or a URL parameter). Codes, logs and comments stay English.
import type { FastifyError, FastifyReply, FastifyRequest } from 'fastify';

export type Lang = 'fr' | 'en';

/**
 * §8.2: absent or empty → French. Otherwise the range with the highest q whose primary subtag is `fr` or `en` (ties:
 * header order); no such range → English. `*` ("any language") is satisfied by the default, French. q=0 ranges are
 * "not acceptable" and never chosen.
 */
export function parseAcceptLanguage(header: string | string[] | undefined): Lang {
  const value = (Array.isArray(header) ? header.join(',') : (header ?? '')).trim();
  if (!value) return 'fr';
  let best: { lang: Lang; q: number } | null = null;
  for (const part of value.split(',')) {
    const [range, ...params] = part.trim().split(';');
    const primary = range.trim().toLowerCase().split('-')[0];
    const lang: Lang | null = primary === 'fr' || primary === '*' ? 'fr' : primary === 'en' ? 'en' : null;
    if (!lang) continue;
    let q = 1;
    for (const p of params) {
      const m = /^\s*q\s*=\s*([0-9.]+)\s*$/i.exec(p);
      if (m) q = Number(m[1]);
    }
    if (!Number.isFinite(q) || q <= 0) continue;
    if (!best || q > best.q) best = { lang, q };
  }
  return best?.lang ?? 'en';
}

export const lang = (req: FastifyRequest): Lang => parseAcceptLanguage(req.headers['accept-language']);

/** Marks a response whose body carries localized text (§8.2). */
export function withLang(reply: FastifyReply, l: Lang = lang(reply.request)): Lang {
  reply.header('Content-Language', l);
  reply.header('Vary', 'Accept-Language');
  return l;
}

/** Texts of the REST error codes (§8.3; FR = SPEC §5.12). */
export const API_ERRORS = {
  bad_meta: { fr: 'Erreur technique : rechargez la page et réessayez.', en: 'Technical error: reload the page and try again.' },
  bad_share_id: { fr: 'Erreur technique : rechargez la page et réessayez.', en: 'Technical error: reload the page and try again.' },
  bad_nonce: { fr: 'Vérification introuvable', en: 'Verification not found' },
  bad_recipient: { fr: 'Adresse du destinataire invalide', en: 'Invalid recipient address' },
  bad_sender: { fr: "Adresse de l'expéditeur invalide", en: 'Invalid sender address' },
  bad_keys: { fr: 'Erreur technique : rechargez la page et réessayez.', en: 'Technical error: reload the page and try again.' },
  bad_ciphertext: {
    fr: 'Format chiffré non reconnu : rechargez la page.',
    en: 'Unrecognized encrypted format: reload the page.',
  },
  bad_ttl: { fr: 'Durée invalide', en: 'Invalid lifetime' },
  bad_size: { fr: 'Erreur technique : rechargez la page et réessayez.', en: 'Technical error: reload the page and try again.' },
  unexpected_body: { fr: 'Erreur technique : rechargez la page et réessayez.', en: 'Technical error: reload the page and try again.' },
  bad_body: { fr: 'Requête invalide', en: 'Invalid request' },
  bad_app: { fr: 'Erreur technique : rechargez la page et réessayez.', en: 'Technical error: reload the page and try again.' },
  denied: { fr: 'Action refusée depuis cette adresse.', en: 'Action refused from this address.' },
  bad_secret: { fr: 'Erreur technique : rechargez la page et réessayez.', en: 'Technical error: reload the page and try again.' },
  ack_invalid: { fr: 'Accusé de réception invalide', en: 'Invalid read receipt' },
  forbidden: { fr: 'Origine refusée', en: 'Origin refused' },
  session_invalid: {
    fr: 'Session de vérification absente ou invalide',
    en: 'Missing or invalid verification session',
  },
  not_found: { fr: 'Partage introuvable ou supprimé', en: 'Share not found or deleted' },
  verification_not_found: { fr: 'Vérification introuvable', en: 'Verification not found' },
  conflict_id: { fr: 'Erreur technique : rechargez la page et réessayez.', en: 'Technical error: reload the page and try again.' },
  not_verified: {
    fr: 'Vérification non validée ou déjà utilisée',
    en: 'Verification not validated or already used',
  },
  sender_offline: { fr: "L'expéditeur n'est pas connecté.", en: 'The sender is not connected.' },
  not_joined: { fr: 'Connexion au transfert absente.', en: 'Transfer connection missing.' },
  not_claimed: {
    fr: 'Aucune tentative en cours pour cette vérification.',
    en: 'No attempt in progress for this verification.',
  },
  not_p2p: { fr: "Ce partage n'est pas en mode direct.", en: 'This share is not in Live mode.' },
  sender_online: { fr: "La page d'envoi est toujours ouverte.", en: 'The sending page is still open.' },
  reload: { fr: 'Rechargez la page.', en: 'Reload the page.' },
  busy: {
    fr: 'La réception est déjà en cours dans un autre onglet de ce navigateur.',
    en: 'Receiving is already in progress in another tab of this browser.',
  },
  gone: { fr: "Ce partage n'est plus disponible", en: 'This share is no longer available' },
  claims_exhausted: {
    fr: "Ce partage a atteint le nombre maximal de tentatives.",
    en: 'This share has reached its maximum number of attempts.',
  },
  verification_expired: {
    fr: 'La confirmation a expiré : recommencez.',
    en: 'The confirmation has expired: start again.',
  },
  too_large: { fr: 'Secret trop volumineux (25 Mo max)', en: 'Secret too large (25 MB max)' },
  bad_content_type: {
    fr: 'Erreur technique : rechargez la page et réessayez.',
    en: 'Technical error: reload the page and try again.',
  },
  upgrade_required: {
    fr: "Cette version de oneSafe est trop ancienne pour oneSafe Share : mettez l'application à jour.",
    en: 'This version of oneSafe is too old for oneSafe Share: update the app.',
  },
  too_many_attempts: {
    fr: 'Trop de tentatives, réessayez dans quelques minutes',
    en: 'Too many attempts, try again in a few minutes',
  },
  server_busy: {
    fr: 'Trop d’envois en cours sur le service, réessayez dans quelques secondes',
    en: 'Too many uploads in progress on the service, try again in a few seconds',
  },
  storage_full: {
    fr: 'Le service ne peut plus stocker de partage pour le moment, réessayez plus tard ou utilisez le mode direct',
    en: 'The service cannot store more shares right now, try again later or use Live mode',
  },
  server_error: { fr: 'Erreur inattendue du serveur', en: 'Unexpected server error' },
} as const satisfies Record<string, Record<Lang, string>>;
export type ApiErrorCode = keyof typeof API_ERRORS;

/** 429 of @fastify/rate-limit (`rate_limited`), `{n}` = seconds until the window resets. */
export const rateLimitedText = (l: Lang, seconds: number) =>
  l === 'en' ? `Too many requests, try again in ${seconds} s` : `Trop de requêtes, réessayez dans ${seconds} s`;

/** `{error, code}` in the requester's language (Content-Language, Vary: Accept-Language). */
export function sendError(reply: FastifyReply, status: number, code: ApiErrorCode): FastifyReply {
  const l = withLang(reply);
  return reply.code(status).send({ error: API_ERRORS[code][l], code });
}

/** Same with a text computed by the caller (e.g. the localized eligibility reason of `domain_not_eligible`). */
export function sendErrorText(reply: FastifyReply, status: number, code: string, text: string): FastifyReply {
  withLang(reply);
  return reply.code(status).send({ error: text, code });
}

/**
 * Error handler of every /api/* route (root, and the raw-body plugins): `{error, code}` whatever failed.
 * @fastify/rate-limit throws errorResponseBuilder's plain object (its status kept); a body over the route's
 * `bodyLimit` is `too_large`; other framework 4xx keep their status; anything else is a 500 `server_error` (no detail).
 */
export function apiErrorHandler(err: FastifyError, req: FastifyRequest, reply: FastifyReply) {
  if (!(err instanceof Error)) {
    const body = err as { statusCode?: number } | null;
    withLang(reply);
    return reply.code(body?.statusCode ?? 500).send(body);
  }
  const status = err.statusCode ?? 500;
  if (err.code === 'FST_ERR_CTP_BODY_TOO_LARGE' || status === 413) return sendError(reply, 413, 'too_large');
  if (status === 415) return sendError(reply, 415, 'bad_content_type');
  if (status === 404) return sendError(reply, 404, 'not_found');
  if (status >= 400 && status < 500) return sendError(reply, status, 'bad_body');
  req.log.error({ err }, 'unhandled error');
  return sendError(reply, 500, 'server_error');
}
