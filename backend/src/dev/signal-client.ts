// Dev only: a scriptable signaling client for the acceptance tests (oneSafe6_common/share-protocol/SPEC.md §4),
// built on the backend's `ws` dependency. Unlike a browser it sets any Cookie, Origin,
// X-Forwarded-For, Authorization or X-Share-App header (or none: a native app sends no Origin),
// sees HTTP refusals of the upgrade (status line included), and can break the protocol on
// purpose (bad seq, binary or oversized frames, server-only types).
import type { IncomingHttpHeaders } from 'node:http';
import WebSocket from 'ws';

// Bodies are checked field by field in the tests.
export type Envelope = { sig: number; build: string; seq: number; t: string; b: Record<string, any> };
export type CloseInfo = { code: number; reason: string };

/** The upgrade was answered with a plain HTTP response (preValidation, rate limit). */
export class UpgradeRefused extends Error {
  constructor(
    readonly status: number,
    readonly body: unknown,
    readonly headers: IncomingHttpHeaders,
    /** Reason phrase of the status line (e.g. "Upgrade Required"). */
    readonly statusMessage = '',
  ) {
    super(`upgrade refused: HTTP ${status} ${JSON.stringify(body)}`);
  }
}

const live = new Set<SignalClient>();

/** Drops every socket a test left open (their rows would count against the relay-room cap). */
export function closeAllSignals(): void {
  for (const c of live) c.terminate();
  live.clear();
}

export class SignalClient {
  /** Every server envelope, in arrival order. */
  readonly received: Envelope[] = [];
  closeInfo: CloseInfo | null = null;
  private readonly taken = new Set<Envelope>();
  private wakers: (() => void)[] = [];
  private outSeq = 0;

  private constructor(readonly ws: WebSocket) {
    live.add(this);
    ws.on('message', (data) => {
      let env: Envelope;
      try {
        env = JSON.parse(data.toString());
      } catch {
        env = { sig: 0, build: '', seq: -1, t: '<unparsable>', b: {} };
      }
      this.received.push(env);
      this.wake();
    });
    ws.on('close', (code, reason) => {
      this.closeInfo = { code, reason: reason.toString() };
      live.delete(this);
      this.wake();
    });
    ws.on('error', () => {}); // a 'close' always follows
  }

  /** Resolves once open; rejects with UpgradeRefused on an HTTP answer, or the socket error. */
  static connect(url: string, headers: Record<string, string> = {}): Promise<SignalClient> {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(url, { headers, perMessageDeflate: false, handshakeTimeout: 5000 });
      const client = new SignalClient(ws);
      ws.once('open', () => resolve(client));
      ws.once('error', reject);
      ws.once('unexpected-response', (req, res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let body: unknown = text;
          try {
            body = JSON.parse(text);
          } catch {}
          live.delete(client);
          reject(new UpgradeRefused(res.statusCode ?? 0, body, res.headers, res.statusMessage ?? ''));

          req.destroy();
        });
      });
    });
  }

  /** Sends a client envelope `{sig: 1, build, seq, t, b}`; `patch` overrides envelope fields. */
  send(t: string, b: unknown = {}, patch: Record<string, unknown> = {}): void {
    this.sendRaw(JSON.stringify({ sig: 1, build: 'e2e', seq: this.outSeq++, t, b, ...patch }));
  }

  sendRaw(data: string | Buffer, binary = false): void {
    if (this.ws.readyState === WebSocket.OPEN) this.ws.send(data, { binary });
  }

  /** Bytes of the envelope `send(t, b)` would produce next. */
  envelopeBytes(t: string, b: unknown): number {
    return Buffer.byteLength(JSON.stringify({ sig: 1, build: 'e2e', seq: this.outSeq, t, b }));
  }

  /** The first not-yet-taken message of type `t` (waits for it). */
  async next(t: string, timeoutMs = 4000): Promise<Envelope> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const m = this.received.find((e) => e.t === t && !this.taken.has(e));
      if (m) {
        this.taken.add(m);
        return m;
      }
      if (this.closeInfo) {
        throw new Error(`socket closed (${this.closeInfo.code} ${this.closeInfo.reason}) before "${t}"; got [${this.types()}]`);
      }
      const left = deadline - Date.now();
      if (left <= 0) throw new Error(`no "${t}" within ${timeoutMs} ms; got [${this.types()}]`);
      await this.wait(left);
    }
  }

  /** Next `error` notice; checks its code. `label` names the case in the failure. */
  async error(code: string, label = '', timeoutMs = 4000): Promise<void> {
    const prefix = label ? `${label}: ` : '';
    let e: Envelope;
    try {
      e = await this.next('error', timeoutMs);
    } catch (err) {
      throw new Error(`${prefix}${(err as Error).message}`);
    }
    if (e.b.code !== code) throw new Error(`${prefix}expected error{${code}}, got ${JSON.stringify(e.b)}`);
  }

  /** Waits `ms`, then fails if a message of type `t` arrived and was not taken. */
  async none(t: string, ms: number): Promise<void> {
    await new Promise((r) => setTimeout(r, ms));
    const m = this.received.find((e) => e.t === t && !this.taken.has(e));
    if (m) throw new Error(`unexpected "${t}" ${JSON.stringify(m.b)}`);
  }

  async closed(timeoutMs = 4000): Promise<CloseInfo> {
    const deadline = Date.now() + timeoutMs;
    while (!this.closeInfo) {
      const left = deadline - Date.now();
      if (left <= 0) throw new Error(`socket still open after ${timeoutMs} ms; got [${this.types()}]`);
      await this.wait(left);
    }
    return this.closeInfo;
  }

  /** Waits for the close and checks its code (and reason). */
  async closedWith(code: number, reason?: string, timeoutMs = 4000): Promise<void> {
    const c = await this.closed(timeoutMs);
    if (c.code !== code || (reason !== undefined && c.reason !== reason)) {
      throw new Error(`expected close ${code} ${reason ?? ''}, got ${c.code} ${c.reason}; got [${this.types()}]`);
    }
  }

  types(): string {
    return this.received.map((e) => e.t).join(', ');
  }

  indexOf(m: Envelope): number {
    return this.received.indexOf(m);
  }

  close(): void {
    this.ws.close(1000);
  }

  /** Drops the TCP connection without a closing handshake (the server sees 1006: OFFLINE). */
  terminate(): void {
    this.ws.terminate();
  }

  private wait(ms: number): Promise<void> {
    return new Promise((resolve) => {
      const done = () => {
        clearTimeout(timer);
        resolve();
      };
      const timer = setTimeout(done, ms);
      this.wakers.push(done);
    });
  }

  private wake(): void {
    const wakers = this.wakers;
    this.wakers = [];
    for (const w of wakers) w();
  }
}
