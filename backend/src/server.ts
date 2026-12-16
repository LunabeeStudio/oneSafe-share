import cookie from '@fastify/cookie';
import rateLimit from '@fastify/rate-limit';
import websocket from '@fastify/websocket';
import Fastify, { type FastifyReply, type FastifyRequest } from 'fastify';
import { appHook } from './app.js';
import { clientKey, config, isLimitExempt } from './config.js';
import { isListenerUp, migrate, pool, startNotifications } from './db.js';
import { apiErrorHandler, lang, rateLimitedText, sendError } from './i18n.js';
import { startInboundSmtp } from './inbound/smtp.js';
import { preClose as signalingPreClose, socketError as signalingSocketError, startPresence } from './p2p/hub.js';
import { SIG_ACCEPTED, SIG_VERSION } from './p2p/protocol.js';
import { startPurge } from './purge.js';
import { redactUrl } from './redact.js';
import { inboundRoutes } from './routes/inbound.js';
import { shareRoutes } from './routes/shares.js';
import { signalRoutes } from './routes/signal.js';
import { verificationRoutes } from './routes/verifications.js';

// Trust exactly one hop: the direct peer (nginx, which overwrites X-Forwarded-For with
// the real client address). `true` would trust the client-controlled left-most entry.
const app = Fastify({
  logger: {
    level: 'info',
    // The default serializer logs the raw URL: share ids, nonces and `?email=` (redact.ts).
    serializers: {
      req: (req: FastifyRequest) => ({
        method: req.method,
        url: redactUrl(req.url),
        host: req.host,
        remoteAddress: req.ip,
        remotePort: req.socket?.remotePort,
      }),
    },
  },
  trustProxy: (_addr, hop) => hop === 0,
  bodyLimit: 512 * 1024,
});

await app.register(cookie);
// Native apps (AMENDMENT-native §4): X-Share-App parsed on every /api/* request, WebSocket upgrades included,
// before any route hook (rate limit, preValidation); 400 bad_app / 426 upgrade_required answered here.
app.decorateRequest('shareApp', null);
app.addHook('onRequest', appHook);
// Every /api/* error is {error, code} (AMENDMENT-native §8.1). The raw-body plugins use the same handler.
app.setErrorHandler(apiErrorHandler);
app.setNotFoundHandler((_req, reply) => sendError(reply, 404, 'not_found'));
// Per-IP limits, declared per route (config.rateLimit), counted per IPv4 address or IPv6 /64
// (clientKey). Loopback is exempt in dev so that `oss test` can run repeatedly from inside the container.
await app.register(rateLimit, {
  global: false,
  keyGenerator: (req) => clientKey(req.ip),
  allowList: (req) => isLimitExempt(req.ip),
  errorResponseBuilder: (req, ctx) => ({
    statusCode: ctx.statusCode,
    error: rateLimitedText(lang(req), Math.ceil(ctx.ttl / 1000)),
    code: 'rate_limited',
  }),
});
// P2P signaling (oneSafe6_common/share-protocol/SPEC.md §4), registered before every route: upgrades go through
// the normal hooks (cookie, rate limit, preValidation). Frames over 8 KiB are closed by ws
// (1009); shutdown sends 1012 to every socket and never closes a share. A client that does not
// answer our close frame is dropped after 2 s (ws default 30 s): its slot frees at once (§4.1).
await app.register(websocket, {
  // closeTimeout: a server option of ws 8.22 that @types/ws does not declare yet.
  options: { maxPayload: 8192, perMessageDeflate: false, ...({ closeTimeout: 2000 } as object) },
  preClose: signalingPreClose,
  errorHandler: (err, socket) => signalingSocketError(err, socket),
});
await startNotifications();
app.addHook('onSend', async (_req, reply) => {
  reply.header('Cache-Control', 'no-store');
  reply.header('Referrer-Policy', 'no-referrer');
});

// What the pages need before offering a mode (read once at page load).
app.get('/api/config', { config: { rateLimit: { max: 120, timeWindow: '1 minute' } } }, async () => ({
  build: config.gitSha,
  sig: SIG_VERSION,
  // Deprecated: always 'on' (Direct mode has no off/internal gate any more). No current client reads it; kept so
  // that a client built before its removal still parses the config.
  p2p: 'on',
  serverMaxBytes: config.maxPlaintextBytes,
  serverTtlHours: config.serverTtlHours,
  serverDefaultTtlHours: config.serverDefaultTtlHours,
  p2pTtlHours: config.p2p.ttlHours,
  p2pDefaultTtlHours: config.p2p.defaultTtlHours,
  maxClaims: config.maxClaims,
  swSink: config.p2p.swSink,
  abuseContact: config.abuseContact || null,
  // Public repositories linked from the "Pourquoi c'est sûr" page (SOURCE_REPOS, U8).
  sourceRepos: config.sourceRepos,
  // Native apps (AMENDMENT-native §4.3, additive).
  minClient: { android: config.apps.android.minClient, ios: config.apps.ios.minClient },
  softClient: { android: config.apps.android.softClient, ios: config.apps.ios.softClient },
  linkBase: config.publicUrl,
  appP2pTtlHours: config.p2p.appTtlHours,
  protocols: { share: [2], item: [1], client: [2], sig: SIG_ACCEPTED, osp: [1] },
}));

// App links (AMENDMENT-native §10): served from configuration, on the PUBLIC_URL host only, never redirected.
// Not under /api/: no rate limit, no X-Share-App gate.
const publicHost = new URL(config.publicUrl).hostname.toLowerCase();
/** Request Host, lower-cased, port stripped ([v6] kept with its brackets). */
function requestHost(req: FastifyRequest): string {
  const host = String(req.headers.host ?? '').trim().toLowerCase();
  if (host.startsWith('[')) return host.slice(0, host.indexOf(']') + 1);
  return host.split(':')[0];
}
// `appclips`: the App Clips a share link may invoke (the recipient opens it without installing the app).
const aasa = config.appLinks.iosAppIds.length || config.appLinks.iosAppClipIds.length
  ? JSON.stringify({
      ...(config.appLinks.iosAppIds.length && {
        applinks: {
          details: [
            { appIDs: config.appLinks.iosAppIds, components: [{ '/': '/s/*', comment: 'oneSafe Share links' }] },
          ],
        },
      }),
      ...(config.appLinks.iosAppClipIds.length && { appclips: { apps: config.appLinks.iosAppClipIds } }),
    })
  : null;
const assetLinks = config.appLinks.android.length
  ? JSON.stringify(
      config.appLinks.android.map((a) => ({
        relation: ['delegate_permission/common.handle_all_urls'],
        target: { namespace: 'android_app', package_name: a.package, sha256_cert_fingerprints: a.fingerprints },
      })),
    )
  : null;
const wellKnown = (body: string | null) => async (req: FastifyRequest, reply: FastifyReply) => {
  if (!body || requestHost(req) !== publicHost) return sendError(reply, 404, 'not_found');
  // A Buffer: Fastify keeps the exact type (a string would get "; charset=utf-8").
  return reply.code(200).header('Content-Type', 'application/json').send(Buffer.from(body, 'utf8'));
};
app.get('/.well-known/apple-app-site-association', wellKnown(aasa));
app.get('/.well-known/assetlinks.json', wellKnown(assetLinks));

// Fails while the LISTEN connection is down: SSE and signaling depend on it.
app.get('/api/health', async (_req, reply) => {
  await pool.query('SELECT 1');
  const listener = isListenerUp();
  return reply.code(listener ? 200 : 503).send({ ok: listener, sha: config.gitSha, listener });
});
await app.register(shareRoutes);
await app.register(verificationRoutes);
await app.register(inboundRoutes);
await app.register(signalRoutes);

await migrate();
startPresence(); // p2p_conn heartbeat, pings and reconciliation: after migrate()
if (config.devDnsZone) {
  app.log.warn('DEV_DNS_ZONE=true: fake DNS zone active for *.test domains — never enable in production');
}
startPurge();
const smtp = startInboundSmtp();
await app.listen({ host: '0.0.0.0', port: config.port });

for (const sig of ['SIGINT', 'SIGTERM'] as const) {
  process.on(sig, async () => {
    smtp.close();
    await app.close();
    await pool.end();
    process.exit(0);
  });
}
