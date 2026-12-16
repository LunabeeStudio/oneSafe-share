// EngineError: the one error type the P2P engine hands to the UI (oneSafe6_common/share-protocol/SPEC.md §9.6, §9.10).
// `message` is in the page language (i18n.js: French or English) and safe to render; `code` is the stable English
// identifier the UI keys its copy on. No DOM access.

import { t } from '../i18n.js';

const CODES = [
  'sender_offline', 'claim_failed', 'auth_failed', 'integrity', 'size_mismatch', 'disk_full', 'sink_error',
  'file_unreadable', 'timeout', 'version', 'unsupported', 'relay_unavailable', 'user_cancelled', 'picker_cancelled',
  'closed', 'protocol', 'busy', 'network', 'state',
];

export const ENGINE_MESSAGES = Object.freeze(Object.fromEntries(CODES.map((code) => [code, t(`engine.${code}`)])));

export class EngineError extends Error {
  /**
   * @param {string} code
   * @param {{message?: string, fatal?: boolean, canFallback?: boolean, status?: number}} [opts]
   *   `status` = HTTP status for REST failures (0 = network error).
   */
  constructor(code, { message, fatal = true, canFallback, status } = {}) {
    super(message || ENGINE_MESSAGES[code] || ENGINE_MESSAGES.protocol);
    this.name = 'EngineError';
    this.code = code;
    this.fatal = fatal;
    if (canFallback !== undefined) this.canFallback = canFallback;
    if (status !== undefined) this.status = status;
  }
}

/** Maps any thrown value to an EngineError, keeping EngineErrors as they are. */
export function toEngineError(err, fallbackCode = 'protocol') {
  if (err instanceof EngineError) return err;
  return new EngineError(fallbackCode);
}
