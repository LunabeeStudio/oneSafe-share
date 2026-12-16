// TURN REST credentials (oneSafe6_common/share-protocol/SPEC.md §4.13), checked by coturn's `use-auth-secret`:
// username = "<expiry>:<random>", credential = base64(HMAC-SHA1(TURN_SECRET, username)).
// Minted per share and role (the username is stored on the share row and reused by any socket of that
// role while it is fresh), only after pairing, never sent through NOTIFY.
import crypto from 'node:crypto';
import { config } from './config.js';
import { randomHex } from './crypto.js';

export type TurnCredential = { username: string; credential: string; /** Unix seconds. */ expiry: number };
export type IceServer = { urls: string[]; username?: string; credential?: string };

/** Empty TURN_URLS = STUN only (kill switch). */
export const turnEnabled = () => config.turn.urls.length > 0;

const TURN_USERNAME_RE = /^(\d{1,12}):[0-9a-f]{32}$/;

/** A fresh credential: no e-mail, no shareId in the username (coturn logs it). */
export function mintTurnCredential(nowMs = Date.now()): TurnCredential {
  const expiry = Math.floor(nowMs / 1000) + config.turn.ttlSeconds;
  return turnCredentialFor(`${expiry}:${randomHex(16)}`)!;
}

/** The credential of a stored username (recomputed: only the username is kept); null for a malformed one. */
export function turnCredentialFor(username: string | null | undefined): TurnCredential | null {
  const m = username ? TURN_USERNAME_RE.exec(username) : null;
  if (!m) return null;
  // The key is the TURN_SECRET string as-is (coturn uses strlen(secret)), not its decoded hex.
  const credential = crypto
    .createHmac('sha1', Buffer.from(config.turn.secret, 'utf8'))
    .update(username!, 'utf8')
    .digest('base64');
  return { username: username!, credential, expiry: Number(m[1]) };
}

/** Reusable while at least the refresh margin (180 s) of validity remains. */
export function turnCredentialFresh(c: TurnCredential | null, nowMs = Date.now()): c is TurnCredential {
  return !!c && c.expiry - nowMs / 1000 >= config.turn.refreshMarginSeconds;
}

/** Seconds of validity left (the `ttl` of `turn-creds`); the nominal TTL when STUN only. */
export function turnTtl(c: TurnCredential | null, nowMs = Date.now()): number {
  return c ? Math.max(0, c.expiry - Math.floor(nowMs / 1000)) : config.turn.ttlSeconds;
}

/** RTCIceServer[]: STUN when configured, TURN only with a credential (relay allowed). */
export function iceServers(relay: TurnCredential | null): IceServer[] {
  const out: IceServer[] = [];
  if (config.turn.stunUrls.length > 0) out.push({ urls: config.turn.stunUrls });
  if (relay && turnEnabled()) out.push({ urls: config.turn.urls, username: relay.username, credential: relay.credential });
  return out;
}
