// The local docker compose stack, seen from the host: compose commands (cwd = repo root), the dev DKIM proof,
// public REST reads and a STUN probe of the dev coturn.
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import net from 'node:net';
import { BASE_URL, REPO_ROOT, setting } from './env';

export const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** `docker compose <args>` from the repo root; rejects with stderr on a non-zero exit. */
export function compose(args: string[], timeoutMs = 120_000): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile('docker', ['compose', ...args], { cwd: REPO_ROOT, timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (err) {
        reject(new Error(`docker compose ${args.join(' ')} failed: ${String(stderr || err.message).trim()}`));
        return;
      }
      resolve(String(stdout));
    });
  });
}

// The simulate-reply CLI has no signing-domain option: a proof signed by another d= (Google Workspace default
// signature, `<label>-test.<date>.gappssmtp.com` in the dev zone) calls the dev module it wraps (backend/src/dev/reply.ts).
const SEND_REPLY_SCRIPT = [
  "const { pathToFileURL } = await import('node:url');",
  "const { sendReply } = await import(pathToFileURL(process.cwd() + '/dist/dev/reply.js').href);",
  'const out = await sendReply(JSON.parse(process.argv[process.argv.length - 1]));',
  "console.log(out.join('\\n'));",
].join(' ');

/**
 * The recipient's proof: a DKIM-signed reply from `from`, delivered to the backend's inbound SMTP from inside the
 * container (backend/src/dev/simulate-reply.ts). `from` must be the share's recipient. `signingDomain` = the d= of
 * the signature when it is not the From domain.
 */
export async function simulateReply(nonce: string, from: string, { signingDomain }: { signingDomain?: string } = {}): Promise<string> {
  if (!/^[0-9a-f]{32}$/.test(nonce)) throw new Error(`not a verification nonce: ${nonce}`);
  if (!signingDomain) {
    return compose(['exec', '-T', 'backend', 'node', 'dist/dev/simulate-reply.js', '--nonce', nonce, '--from', from], 60_000);
  }
  if (!/^[a-z0-9.-]+$/.test(signingDomain)) throw new Error(`not a domain: ${signingDomain}`);
  const options = JSON.stringify({ nonce, from, signingDomain });
  return compose(['exec', '-T', 'backend', 'node', '--input-type=module', '-e', SEND_REPLY_SCRIPT, options], 60_000);
}

export type ShareMeta = {
  status: 'active' | 'exhausted' | 'expired' | 'closed';
  mode: 'server' | 'p2p';
  presence: 'online' | 'offline' | 'closed' | null;
  size: number | null;
  claimsLeft: number;
  readsLeft: number;
  expiresAt: string;
  /** As the sender declared themselves; null when they gave neither (the web page sends neither). */
  sender: { name: string | null; email: string | null } | null;
  /** Domain of the verification addresses (`verify+<nonce>@…`). */
  verifyAddressDomain: string;
};

export async function getJson<T>(pathname: string): Promise<{ status: number; body: T }> {
  const res = await fetch(`${BASE_URL}${pathname}`, { headers: { accept: 'application/json' } });
  const text = await res.text();
  let body: unknown = null;
  try {
    body = JSON.parse(text);
  } catch {
    body = text;
  }
  return { status: res.status, body: body as T };
}

/** `GET /api/shares/:id/meta` (SPEC §5.5), public. */
export async function getMeta(shareId: string): Promise<ShareMeta> {
  const { status, body } = await getJson<ShareMeta>(`/api/shares/${encodeURIComponent(shareId)}/meta`);
  if (status !== 200) throw new Error(`GET /meta ${shareId} → ${status} ${JSON.stringify(body)}`);
  return body;
}

export type StackConfig = {
  build: string;
  /** Deprecated, always 'on' (kept for the app's config parser). */
  p2p: 'on';
  swSink: boolean;
  maxClaims: number;
  /** SOURCE_REPOS, linked from the "Pourquoi c'est sûr" page (SPEC §18.9). */
  sourceRepos?: string[];
};

export async function getConfig(): Promise<StackConfig> {
  const { status, body } = await getJson<StackConfig>('/api/config');
  if (status !== 200) throw new Error(`GET /api/config → ${status}`);
  return body;
}

/** `GET /api/health` (read whatever the status: a 503 still carries the running SHA). */
export async function getHealth(): Promise<{ ok: boolean; sha: string }> {
  const { body } = await getJson<{ ok: boolean; sha: string }>('/api/health');
  return body;
}

/** Waits until `/api/health` answers 200 through the web nginx (backend up and its LISTEN client connected). */
export async function waitForHealth(timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let last = '';
  while (Date.now() < deadline) {
    try {
      const { status, body } = await getJson('/api/health');
      if (status === 200) return;
      last = `${status} ${JSON.stringify(body)}`;
    } catch (err) {
      last = (err as Error).message;
    }
    await sleep(1000);
  }
  throw new Error(`${BASE_URL}/api/health did not answer 200 within ${timeoutMs / 1000} s (last: ${last}). Is the stack up (oss up)?`);
}

/** Share id of a link `…/s/<id>#<K1>`. */
export function shareIdOf(link: string): string {
  const id = new URL(link).pathname.split('/').filter(Boolean)[1] ?? '';
  if (!/^[A-Za-z0-9_-]{22}$/.test(id)) throw new Error(`no share id in ${link}`);
  return id;
}

// ---------------------------------------------------------------- dev coturn

type IceUrl = { scheme: string; host: string; port: number; transport: string };

function parseIceUrl(url: string): IceUrl | null {
  const m = /^(turns?|stuns?):(\[[^\]]+\]|[^:?]+)(?::(\d+))?(?:\?transport=(udp|tcp))?$/i.exec(url.trim());
  if (!m) return null;
  return {
    scheme: m[1].toLowerCase(),
    host: m[2].replace(/^\[|\]$/g, ''),
    port: m[3] ? Number(m[3]) : 3478,
    transport: (m[4] ?? 'udp').toLowerCase(),
  };
}

/** One RFC 5389 Binding request over UDP; resolves true on any Binding success response. */
function stunBinding(host: string, port: number, timeoutMs: number): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = dgram.createSocket(net.isIPv6(host) ? 'udp6' : 'udp4');
    const id = crypto.randomBytes(12);
    const request = Buffer.concat([Buffer.from([0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42]), id]);
    const finish = (ok: boolean) => {
      clearTimeout(timer);
      socket.close();
      resolve(ok);
    };
    const timer = setTimeout(() => finish(false), timeoutMs);
    socket.on('error', () => finish(false));
    socket.on('message', (msg) => {
      if (msg.length >= 20 && msg.readUInt16BE(0) === 0x0101 && msg.subarray(8, 20).equals(id)) finish(true);
    });
    socket.send(request, port, host, (err) => {
      if (err) finish(false);
    });
  });
}

export type TurnStatus = { reachable: boolean; reason: string; url?: string };

/**
 * Whether the browsers can reach the dev coturn named by TURN_URLS (the address the backend hands out in
 * `turn-creds`). A forced-relay test skips with `reason` when it cannot.
 */
export async function turnStatus(): Promise<TurnStatus> {
  const urls = setting('TURN_URLS')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (!urls.length) return { reachable: false, reason: 'TURN_URLS is empty (relay disabled): run `oss setup` to fill it' };
  const udp = urls.map(parseIceUrl).find((u): u is IceUrl => Boolean(u && u.transport === 'udp' && u.scheme === 'turn'));
  if (!udp) return { reachable: false, reason: `no turn:…?transport=udp URL in TURN_URLS (${urls.join(', ')})` };
  for (let attempt = 0; attempt < 3; attempt++) {
    if (await stunBinding(udp.host, udp.port, 1500)) {
      return { reachable: true, reason: '', url: `turn:${udp.host}:${udp.port}` };
    }
  }
  return {
    reachable: false,
    reason: `dev coturn not reachable at ${udp.host}:${udp.port}/udp (is the turn service up? does TURN_URLS match this machine's LAN IPv4?)`,
  };
}
