// P2P ("Direct") engine constants, oneSafe6_common/share-protocol/SPEC.md §3.4, §3.5, §4. No DOM access: `node --test` imports this file.

// The only test hook in shipped code (SPEC §9.8): Playwright sets it with addInitScript to shorten two timeouts.
// Never read from the URL, storage or postMessage.
const hook = globalThis.__ONESAFE_TEST__;
const T = hook && typeof hook === 'object' && Object.getPrototypeOf(hook) === Object.prototype ? hook : {};
export const CONNECT_TIMEOUT_MS = Number.isFinite(T.connectTimeoutMs) ? T.connectTimeoutMs : 30_000;
export const PROGRESS_TIMEOUT_MS = Number.isFinite(T.progressTimeoutMs) ? T.progressTimeoutMs : 120_000;

// OSP/1 framing (§3.1)
export const OSP_VERSION = 1;
export const MAX_FRAME_BYTES = 2 + 4 + 65488; // DATA header + u32 index + a full ciphertext record = 65,494
export const MAX_JSON_BODY = 8192;

// Flow control (§3.4)
export const BUFFERED_LOW = 1024 * 1024; // dc.bufferedAmountLowThreshold
export const HIGH_WATER = 4 * 1024 * 1024; // send() waits for 'bufferedamountlow' above this
export const READ_AHEAD = 4; // records read + encrypted ahead by the sender
export const CREDIT_WINDOW = 256; // records the recipient lets the sender send past its next needed one
export const ACK_EVERY = 16; // written records per ACK
export const ACK_TIMER_MS = 250; // fallback ACK while written records are unacknowledged
export const SW_BATCH_BYTES = 1024 * 1024; // bytes per postMessage to the download worker
export const SW_MAX_UNACKED = 8; // chunks posted to the download worker and not yet consumed

// Timeouts (§3.3, §3.5, §9.5)
export const HELLO_TIMEOUT_MS = 10_000;
export const CLAIM_RETRY_MS = 2_000;
export const CLAIM_RETRIES = 15;
export const CONFIRM_TIMEOUT_MS = 45_000;
export const ACCEPT_TIMEOUT_MS = 30 * 60_000;
export const FINALIZE_TIMEOUT_MS = 60_000;
export const TURN_REFRESH_MARGIN_S = 180;
export const TURN_REFRESH_WAIT_MS = 2_000;
export const SW_STARTED_TIMEOUT_MS = 10_000;
export const SW_PING_MS = 10_000;
export const SW_PROBE_TIMEOUT_MS = 3_000;
export const ABORT_CLOSE_DELAY_MS = 250; // ABORT, then pc.close() after this delay (§3.7)
export const ACK_RETRY_DELAYS_MS = [1_000, 2_000, 4_000, 8_000, 16_000]; // recipient ack POST (§3.3 step 8)

// Resume tiers (§3.5)
export const ICE_DISCONNECTED_MS = 3_000; // 'disconnected' this long → tier 1 (ICE restart)
export const TIER1_RECOVERY_MS = 15_000; // no recovery this long after a tier-1 attempt → tier 2
export const MAX_TIER2 = 3; // PeerConnection rebuilds per transfer before giving up
export const PATH_POLL_MS = 2_000; // getStats() path detection

// Signaling (§4)
export const SIG_VERSION = 1;
export const ENVELOPE_MAX_BYTES = 7000;
export const SDP_MAX_CHARS = 6000;
export const RECONNECT_DELAYS_MS = [1_000, 2_000, 4_000, 8_000, 15_000];
export const RECONNECT_JITTER = 0.2;
export const PROBE_EVERY_FAILED_OPENS = 3;

// Sizes
export const SERVER_MAX_BYTES = 26_214_400; // content limit of server mode, hence of the fallback

// ABORT codes (§3.7) and the codes a telemetry `report` may carry (§11.1).
export const ABORT_CODES = Object.freeze([
  'user_cancelled', 'integrity', 'size_mismatch', 'auth_failed', 'claim_failed', 'file_unreadable', 'disk_full',
  'sink_error', 'protocol', 'timeout', 'relay_unavailable', 'version', 'unsupported', 'closed',
]);
export const REPORT_CODES = Object.freeze([
  ...ABORT_CODES, 'sender_offline', 'picker_cancelled', 'busy', 'ack_failed', 'ack_mismatch', 'ack_missing',
]);
// Abort codes after which a recipient keeps its signaling open for the sender's server fallback (§3.5).
export const FALLBACK_CODES = Object.freeze(['timeout', 'relay_unavailable', 'unsupported', 'version']);
