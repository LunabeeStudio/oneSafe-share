// One signaling socket: identity, outbound envelope stamping, the two ordered task
// queues, and the per-socket abuse counters (oneSafe6_common/share-protocol/SPEC.md §4.2, §4.6, §4.7, §4.14).
import type { WebSocket } from 'ws';
import type { ShareApp } from '../app.js';
import { config } from '../config.js';
import type { Lang } from '../i18n.js';
import { randomHex } from '../crypto.js';
import type { TurnCredential } from '../turn.js';
import { errMsg, log } from './log.js';
import { CLOSE, type ErrorCode, type Role, SIG_VERSION } from './protocol.js';

const BUCKET_CAPACITY = 50;
const BUCKET_REFILL_PER_S = 20;
const CANDIDATES_PER_EXCHANGE = 30;
const CANDIDATES_PER_HOUR = 200;
const CANDIDATE_PCS_TRACKED = 16;

const ERROR_MESSAGES: Record<ErrorCode, string> = {
  rate_limited: 'too many messages of this type',
  peer_absent: 'no paired peer',
  bad_sdp: 'sdp refused',
  bad_candidate: 'candidate refused',
  not_paired: 'not paired',
  bad_message: 'invalid message',
};

export class Conn {
  /** connId: names this socket in `p2p_conn` and in room messages. */
  readonly id = randomHex(16);
  readonly openedAt = Date.now();

  /** First frame (hello) received: later frames wait for its outcome. */
  helloSeen = false;
  /** `p2p_conn` row committed and `welcome` sent. */
  registered = false;
  /** A close was initiated (by either side): no more frames handled, no more sends. */
  closing = false;
  /** The socket is gone (ws 'close' event). */
  ended = false;
  /** Ended by a share event (done, closed, mode-changed, kick): no OFFLINE handling. */
  final = false;
  /** After `done`: only `report` frames are still handled until the grace closes the socket (§4.9). */
  draining = false;
  /** The row was released on socket end (or by preClose). */
  rowReleased = false;

  /** clientKey of the upgrade (IPv4 or IPv6 /64) for the per-client caps; null = exempt (dev loopback). */
  client: string | null = null;
  /** Counted as a socket of `client` that has not completed its hello yet (§4.1). */
  preAuth = false;
  /** Client build for telemetry: the envelope `build`, or `<platform>-<build>` for an app socket. */
  build = '';
  /** Valid X-Share-App of the upgrade (native app socket), null for a browser (AMENDMENT-native §6). */
  app: ShareApp | null = null;
  /** Language of the upgrade's Accept-Language: the sender's `verification.reason` (AMENDMENT-native §8.2). */
  lang: Lang = 'fr';

  /** connId of the paired peer, from the last `ctl paired` naming this socket (§4.6). */
  peerConn: string | null = null;
  /** `peer-ready.session` of the current pairing. */
  session: string | null = null;
  /** Recipient: the verification's `session_gen` when this socket joined (U11); a resume makes it stale. */
  sessionGen: number | null = null;
  /** Sender: last `verification` status sent per nonce, so a repeated status (e.g. the `received` NOTIFY) is not re-sent. */
  readonly verificationSent = new Map<string, string>();
  /** Room subscription (listenRoom), released on socket end. */
  release: (() => Promise<void>) | null = null;

  turn: TurnCredential | null = null;
  /** Received `relay: true` credentials at least once: may report path 'relay'. */
  relayGiven = false;
  /** Path stored in this socket's row (null = none) and when; a newer report waits in `pendingPath` (§4.3). */
  lastPath: 'direct' | 'relay' | null = null;
  lastPathAt = 0;
  pendingPath: 'direct' | 'relay' | null | undefined = undefined;
  pathTimer: NodeJS.Timeout | null = null;
  lastTurnRefreshAt = 0;
  messages = 0;
  relays = 0;
  reports = 0;
  aborts = 0;
  readonly reportKeys = new Set<string>();
  missedPongs = 0;
  helloTimer: NodeJS.Timeout | null = null;
  deadlineTimer: NodeJS.Timeout | null = null;
  drainTimer: NodeJS.Timeout | null = null;

  private inSeq = 0;
  private outSeq = 0;
  private tokens = BUCKET_CAPACITY;
  private refilledAt = Date.now();
  private readonly candidatesPerPc = new Map<number, number>();
  private candidateTimes: number[] = [];
  /** Client frames, in arrival order (hello first). */
  private inbound: Promise<void> = Promise.resolve();
  /** Room notifications, reconciliation and TURN issuance, in order; opens after `welcome`. */
  private outbound: Promise<void>;
  private openGate!: () => void;

  constructor(
    readonly socket: WebSocket,
    readonly role: Role,
    readonly shareId: string,
    /** Recipient: verification nonce. */
    readonly nonce: string | null,
  ) {
    this.outbound = new Promise<void>((resolve) => (this.openGate = resolve));
  }

  /** Room events queued before `welcome` are delivered after it. */
  open(): void {
    this.openGate();
  }

  /** Sends a server envelope, re-stamped with this connection's outbound `seq`. */
  send(t: string, b: Record<string, unknown> = {}): void {
    if (this.closing || this.socket.readyState !== this.socket.OPEN) return;
    const frame = JSON.stringify({ sig: SIG_VERSION, build: config.gitSha, seq: this.outSeq++, t, b });
    this.socket.send(frame, (err) => {
      if (err) log.warn({ conn: this.id, err: errMsg(err) }, 'signaling send failed');
    });
  }

  error(code: ErrorCode): void {
    this.send('error', { code, msg: ERROR_MESSAGES[code] });
  }

  close(code: number, reason: string): void {
    if (this.closing) return;
    this.closing = true;
    this.openGate(); // queued tasks run and see `closing`
    try {
      this.socket.close(code, reason.slice(0, 64));
    } catch (err) {
      log.warn({ conn: this.id, err: errMsg(err) }, 'signaling close failed');
      this.socket.terminate();
    }
  }

  /** Close caused by a share event: the socket's end is not an OFFLINE event. */
  end(code: number, reason: string): void {
    this.final = true;
    this.close(code, reason);
  }

  /**
   * Like end(CLOSE.normal, reason), after `ms`: the client's last `report` (sent once it saw the outcome) is still
   * recorded; it normally closes the socket itself first.
   */
  drain(ms: number, reason: string): void {
    if (this.closing || this.draining) return;
    this.final = true;
    this.draining = true;
    this.drainTimer = setTimeout(() => {
      this.drainTimer = null;
      this.close(CLOSE.normal, reason);
    }, ms);
  }

  /** Forgets the reported path (the caller clears the row). */
  clearPathState(): void {
    if (this.pathTimer) clearTimeout(this.pathTimer);
    this.pathTimer = null;
    this.pendingPath = undefined;
    this.lastPath = null;
    this.lastPathAt = 0;
  }

  /** Socket gone: no timer may fire on it any more. */
  clearTimers(): void {
    for (const t of [this.helloTimer, this.deadlineTimer, this.drainTimer, this.pathTimer]) if (t) clearTimeout(t);
    this.helloTimer = this.deadlineTimer = this.drainTimer = this.pathTimer = null;
  }

  /** Queues a client-frame handler (hello, relays, DB writes) behind the previous ones. */
  queueInbound(task: () => unknown): void {
    this.inbound = this.inbound.then(() => this.run(task, 'frame'));
  }

  /** Queues a room event / reconciliation / TURN task (§4.6: one ordered outbound queue). */
  serial(task: () => unknown): void {
    this.outbound = this.outbound.then(() => this.run(task, 'room'));
  }

  private async run(task: () => unknown, label: string): Promise<void> {
    if (this.closing) return;
    try {
      await task();
    } catch (err) {
      log.error({ conn: this.id, role: this.role, err: errMsg(err) }, `signaling ${label} handler failed`);
    }
  }

  /** Inbound sequence check: 0, 1, 2… per connection. */
  checkSeq(seq: unknown): boolean {
    if (seq !== this.inSeq) return false;
    this.inSeq++;
    return true;
  }

  /** Token bucket: capacity 50, refill 20 msg/s. */
  takeToken(now = Date.now()): boolean {
    this.tokens = Math.min(BUCKET_CAPACITY, this.tokens + ((now - this.refilledAt) / 1000) * BUCKET_REFILL_PER_S);
    this.refilledAt = now;
    if (this.tokens < 1) return false;
    this.tokens -= 1;
    return true;
  }

  /** A new offer for `pc` starts a new exchange: its per-side candidate counter restarts. */
  resetCandidates(pc: number): void {
    this.candidatesPerPc.delete(pc);
  }

  /** ≤ 30 candidates per side per offer/answer exchange, ≤ 200 per socket per rolling hour. */
  allowCandidates(pc: number, n: number, now = Date.now()): boolean {
    if (n === 0) return true;
    this.candidateTimes = this.candidateTimes.filter((t) => t > now - 3600_000);
    const current = this.candidatesPerPc.get(pc) ?? 0;
    if (current + n > CANDIDATES_PER_EXCHANGE || this.candidateTimes.length + n > CANDIDATES_PER_HOUR) return false;
    this.candidatesPerPc.delete(pc); // re-insert: Map order = recency
    this.candidatesPerPc.set(pc, current + n);
    if (this.candidatesPerPc.size > CANDIDATE_PCS_TRACKED) {
      this.candidatesPerPc.delete(this.candidatesPerPc.keys().next().value!);
    }
    for (let i = 0; i < n; i++) this.candidateTimes.push(now);
    return true;
  }
}
