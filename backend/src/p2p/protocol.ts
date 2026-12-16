// Signaling wire contract (oneSafe6_common/share-protocol/SPEC.md §4.2–§4.4, §4.8, §11.1): envelope limits,
// per-role type allowlist, close codes, and the schemas the relayed bodies are rebuilt
// from (known keys only, validated types: unknown keys never reach the peer).
import { CANDIDATE_MAX_CHARS, SDP_MAX_CHARS, sanitizeCandidate, sanitizeSdp } from './sanitize.js';

export type Role = 'sender' | 'recipient';
export const peerRole = (role: Role): Role => (role === 'sender' ? 'recipient' : 'sender');

/** Envelope version sent by the server. */
export const SIG_VERSION = 1;
/**
 * Versions accepted from clients: when sig 2 ships, [1, 2] for at least 24 h (max P2P TTL) — 12 months whenever
 * the native apps are enabled (AMENDMENT-native §4.5). Published in /api/config.protocols.sig.
 */
export const SIG_ACCEPTED: readonly number[] = [1];
/** Serialized client envelope cap (UTF-8): leaves room for the NOTIFY wrapper under 8000 B. */
export const ENVELOPE_MAX_BYTES = 7000;
export const BUILD_RE = /^[A-Za-z0-9._-]{0,64}$/;

export const CLOSE = {
  normal: 1000,
  restart: 1012,
  tryLater: 1013,
  protocol: 4400,
  unauthenticated: 4401,
  forbidden: 4403,
  deadline: 4408,
  conflict: 4409,
  gone: 4410,
  sigVersion: 4426,
} as const;

export const CLIENT_TYPES: Record<Role, ReadonlySet<string>> = {
  sender: new Set(['hello', 'offer', 'candidate', 'renegotiate', 'abort', 'path', 'report', 'turn-refresh', 'bye']),
  recipient: new Set(['hello', 'answer', 'candidate', 'renegotiate', 'abort', 'path', 'report', 'turn-refresh']),
};
export const RELAY_TYPES: ReadonlySet<string> = new Set(['offer', 'answer', 'candidate', 'renegotiate', 'abort']);

/** OSP ABORT codes (§3.7); any other relayed code becomes `protocol`. */
export const ABORT_CODES: ReadonlySet<string> = new Set([
  'user_cancelled',
  'integrity',
  'size_mismatch',
  'auth_failed',
  'claim_failed',
  'file_unreadable',
  'disk_full',
  'sink_error',
  'protocol',
  'timeout',
  'relay_unavailable',
  'version',
  'unsupported',
  'closed',
]);
/** `report.code`: ABORT codes ∪ EngineError codes (§9.10) ∪ ack outcomes. */
const REPORT_CODES: ReadonlySet<string> = new Set([
  ...ABORT_CODES,
  'sender_offline',
  'picker_cancelled',
  'busy',
  'p2p_disabled', // legacy client code (pages and apps built before the Direct gate was removed)
  'ack_failed',
  'ack_mismatch',
  'ack_missing',
  // Native app DirectFailure codes (AMENDMENT-native §6; normally unsent, the socket being gone).
  'upgrade_required',
  'fallback_failed',
]);

export const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);
const isCount = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;
/** Optional field: absent or JSON null. */
const absent = (v: unknown) => v === undefined || v === null;

export type ErrorCode = 'rate_limited' | 'peer_absent' | 'bad_sdp' | 'bad_candidate' | 'not_paired' | 'bad_message';

export type Rebuilt =
  | { ok: true; b: Record<string, unknown>; pc: number; candidates: number }
  | { ok: false; error: ErrorCode };

const bad = (error: ErrorCode): Rebuilt => ({ ok: false, error });

/** Validates a relay body and rebuilds it from its schema (§4.3); SDP and candidates are sanitized (§4.7). */
export function rebuildRelay(t: string, b: Record<string, unknown>): Rebuilt {
  if (t === 'abort') {
    const code = typeof b.code === 'string' && ABORT_CODES.has(b.code) ? b.code : 'protocol';
    // Never `msg`: it stays between the engines, never stored nor relayed.
    return { ok: true, b: { code }, pc: -1, candidates: 0 };
  }
  const pc = b.pc;
  if (!isCount(pc)) return bad('bad_message');
  switch (t) {
    case 'offer':
    case 'answer': {
      if (typeof b.sdp !== 'string') return bad('bad_message');
      if (b.sdp.length > SDP_MAX_CHARS) return bad('bad_sdp');
      const s = sanitizeSdp(b.sdp);
      return s ? { ok: true, b: { pc, sdp: s.sdp }, pc, candidates: s.candidates } : bad('bad_sdp');
    }
    case 'candidate': {
      if (typeof b.candidate !== 'string') return bad('bad_message');
      const { sdpMid, sdpMLineIndex, usernameFragment } = b;
      if (!absent(sdpMid) && !(typeof sdpMid === 'string' && sdpMid.length <= 16)) return bad('bad_message');
      if (!absent(sdpMLineIndex) && sdpMLineIndex !== 0) return bad('bad_message');
      if (!absent(usernameFragment) && !(typeof usernameFragment === 'string' && usernameFragment.length <= 64)) {
        return bad('bad_message');
      }
      if (b.candidate.length > CANDIDATE_MAX_CHARS) return bad('bad_candidate');
      const candidate = sanitizeCandidate(b.candidate);
      if (candidate === null) return bad('bad_candidate');
      return {
        ok: true,
        b: {
          pc,
          candidate,
          sdpMid: absent(sdpMid) ? null : sdpMid,
          sdpMLineIndex: absent(sdpMLineIndex) ? null : 0,
          usernameFragment: absent(usernameFragment) ? null : usernameFragment,
        },
        pc,
        candidates: candidate === '' ? 0 : 1,
      };
    }
    case 'renegotiate':
      return b.tier === 1 || b.tier === 2 ? { ok: true, b: { pc, tier: b.tier }, pc, candidates: 0 } : bad('bad_message');
    default:
      return bad('bad_message');
  }
}

export type Report = {
  outcome: 'done' | 'failed' | 'aborted';
  code: string | null;
  path: 'direct' | 'relay' | 'unknown' | null;
  bytesDone: number | null;
  durationMs: number | null;
  resumes: number | null;
  iceRestarts: number | null;
  client: string | null;
  /** `vault`: written straight into the safe's encrypted storage (native apps, AMENDMENT-native §6). */
  sink: 'picker' | 'sw' | 'memory' | 'vault' | null;
};

const CLIENT_RE = /^(chromium|firefox|webkit|other|android|ios)\/(desktop|mobile)$/;
const SINKS: ReadonlySet<unknown> = new Set(['picker', 'sw', 'memory', 'vault']);

/** Strict `report` validation (§11.1): null when anything is off (no write). */
export function parseReport(role: Role, b: Record<string, unknown>): Report | null {
  const { outcome, code, path, client, sink } = b;
  if (outcome !== 'done' && outcome !== 'failed' && outcome !== 'aborted') return null;
  if (!absent(code) && !(typeof code === 'string' && REPORT_CODES.has(code))) return null;
  if (!absent(path) && path !== 'direct' && path !== 'relay' && path !== 'unknown') return null;
  if (!absent(client) && !(typeof client === 'string' && CLIENT_RE.test(client))) return null;
  if (!absent(sink) && (role !== 'recipient' || !SINKS.has(sink))) return null;

  const counts = ['bytesDone', 'durationMs', 'resumes', 'iceRestarts'] as const;
  if (counts.some((k) => !absent(b[k]) && !isCount(b[k]))) return null;
  const count = (k: (typeof counts)[number]) => (absent(b[k]) ? null : (b[k] as number));
  return {
    outcome,
    code: absent(code) ? null : (code as string),
    path: absent(path) ? null : (path as Report['path']),
    bytesDone: count('bytesDone'),
    durationMs: count('durationMs'),
    resumes: count('resumes'),
    iceRestarts: count('iceRestarts'),
    client: absent(client) ? null : (client as string),
    sink: absent(sink) ? null : (sink as Report['sink']),
  };
}
