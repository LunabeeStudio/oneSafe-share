// Logger shared by the signaling modules: Fastify's (pino) once the routes are
// registered, the console before that (tests, operator tooling).
import type { FastifyBaseLogger } from 'fastify';

export interface P2PLog {
  info(obj: object, msg: string): void;
  warn(obj: object, msg: string): void;
  error(obj: object, msg: string): void;
}

export let log: P2PLog = {
  info: (obj, msg) => console.log(`[p2p] ${msg}`, JSON.stringify(obj)),
  warn: (obj, msg) => console.warn(`[p2p] ${msg}`, JSON.stringify(obj)),
  error: (obj, msg) => console.error(`[p2p] ${msg}`, JSON.stringify(obj)),
};

export function setLog(logger: FastifyBaseLogger): void {
  const l = logger.child({ module: 'p2p' });
  log = {
    info: (obj, msg) => l.info(obj, msg),
    warn: (obj, msg) => l.warn(obj, msg),
    error: (obj, msg) => l.error(obj, msg),
  };
}

/** Error message only: never a stack with request data, never a frame body. */
export const errMsg = (err: unknown) => (err instanceof Error ? err.message : String(err));
