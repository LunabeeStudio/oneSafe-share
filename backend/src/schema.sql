-- Idempotent schema, applied at backend startup.

CREATE TABLE IF NOT EXISTS share (
  id              text PRIMARY KEY,
  recipient_email text        NOT NULL,
  sender_email    text,
  sender_name     text,
  ciphertext      bytea,
  iv              bytea,
  k2_wrapped      bytea,        -- K2 encrypted with the KEK (KMS stand-in)
  max_reads       int         NOT NULL,
  reads           int         NOT NULL DEFAULT 0,
  expires_at      timestamptz NOT NULL,
  status          text        NOT NULL DEFAULT 'active', -- active | exhausted | expired | closed
  created_at      timestamptz NOT NULL DEFAULT now(),
  closed_at       timestamptz
);

CREATE TABLE IF NOT EXISTS verification (
  nonce              text PRIMARY KEY,                 -- 128 bits, hex
  share_id           text NOT NULL REFERENCES share(id) ON DELETE CASCADE,
  session_token_hash bytea NOT NULL,
  status             text NOT NULL DEFAULT 'pending',  -- pending | verified | claimed | consumed | rejected | expired
  reject_reason      text,
  created_at         timestamptz NOT NULL DEFAULT now(),
  verified_at        timestamptz,
  client_ip          text,
  user_agent         text
);
CREATE INDEX IF NOT EXISTS verification_share_idx ON verification(share_id);

CREATE TABLE IF NOT EXISTS inbound_log (
  id          bigserial PRIMARY KEY,
  message_id  text UNIQUE NOT NULL,  -- rule 9: replay protection
  from_addr   text,
  dkim_domain text,
  nonce       text,
  result      text NOT NULL,         -- processing | accepted | rejected
  reason      text,
  received_at timestamptz NOT NULL DEFAULT now()
);

-- Per-domain proof outcomes, learned from inbound mail (domain level only, no address).
-- Drives the sender-side warning: a domain that already produced a valid proof is
-- known to DKIM-sign; one whose mail arrived unsigned is likely unable to.
CREATE TABLE IF NOT EXISTS domain_stats (
  domain           text PRIMARY KEY,
  proofs_ok        int NOT NULL DEFAULT 0,
  proofs_unsigned  int NOT NULL DEFAULT 0,
  last_ok_at       timestamptz,
  last_unsigned_at timestamptz
);

-- === share-v2 / P2P (release 1a, oneSafe6_common/share-protocol/SPEC.md §7) ===========================

-- One-time purge of pre-v2 shares: v1 ciphertexts cannot be read by the v2 client.
-- Runs only on a database whose share table does not have the `mode` column yet.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                  WHERE table_schema = current_schema() AND table_name = 'share' AND column_name = 'mode') THEN
    UPDATE verification SET status = 'expired' WHERE status IN ('pending', 'verified');
    UPDATE share SET status = 'expired', ciphertext = NULL, iv = NULL, k2_wrapped = NULL, closed_at = now()
     WHERE status = 'active';
  END IF;
END $$;

ALTER TABLE share ADD COLUMN IF NOT EXISTS mode               text   NOT NULL DEFAULT 'server'; -- server | p2p
ALTER TABLE share ADD COLUMN IF NOT EXISTS declared_size      bigint;       -- content bytes declared by the sender
ALTER TABLE share ADD COLUMN IF NOT EXISTS ack_commit         bytea;        -- sha256(ackToken), 32 B
ALTER TABLE share ADD COLUMN IF NOT EXISTS sender_secret_hash bytea;        -- p2p: sha256(senderSecret)
ALTER TABLE share ADD COLUMN IF NOT EXISTS cancel_token_hash  bytea;        -- p2p: sha256(cancelToken)
ALTER TABLE share ADD COLUMN IF NOT EXISTS sender_left_at     timestamptz;  -- p2p: start of the offline grace
ALTER TABLE share ADD COLUMN IF NOT EXISTS claims             int    NOT NULL DEFAULT 0;
ALTER TABLE share ADD COLUMN IF NOT EXISTS last_claim_at      timestamptz;
ALTER TABLE share ADD COLUMN IF NOT EXISTS close_reason       text;
ALTER TABLE share ADD COLUMN IF NOT EXISTS turn_mints_sender    int NOT NULL DEFAULT 0;  -- p2p: TURN usernames minted (cap TURN_MAX_MINTS_PER_ROLE)
ALTER TABLE share ADD COLUMN IF NOT EXISTS turn_mints_recipient int NOT NULL DEFAULT 0;
ALTER TABLE share ADD COLUMN IF NOT EXISTS turn_user_sender     text;  -- p2p: last TURN username minted for the role (reused while fresh)
ALTER TABLE share ADD COLUMN IF NOT EXISTS turn_user_recipient  text;
ALTER TABLE share ALTER COLUMN max_reads SET DEFAULT 1;

ALTER TABLE verification ADD COLUMN IF NOT EXISTS joined_at    timestamptz;
ALTER TABLE verification ADD COLUMN IF NOT EXISTS claimed_at   timestamptz;
ALTER TABLE verification ADD COLUMN IF NOT EXISTS claimed_mode text;        -- server | p2p
ALTER TABLE verification ADD COLUMN IF NOT EXISTS acked_at     timestamptz;

-- Live signaling sockets (presence). UNLOGGED: truncated by a Postgres crash recovery; rebuilt by instance
-- reconciliation (heartbeat) within 20 s, sockets stay open.
CREATE UNLOGGED TABLE IF NOT EXISTS p2p_conn (
  id              text PRIMARY KEY,                                -- connId, 16 random bytes hex
  share_id        text NOT NULL REFERENCES share(id) ON DELETE CASCADE,
  role            text NOT NULL,                                   -- sender | recipient
  nonce           text,                                            -- recipient: verification nonce
  instance_id     text NOT NULL,
  path            text,                                            -- direct | relay (reported)
  relay_issued_at timestamptz,                                     -- last turn-creds with relay:true
  connected_at    timestamptz NOT NULL DEFAULT now(),
  last_seen_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS p2p_conn_sender_uq    ON p2p_conn(share_id) WHERE role = 'sender';
CREATE UNIQUE INDEX IF NOT EXISTS p2p_conn_recipient_uq ON p2p_conn(share_id) WHERE role = 'recipient';
CREATE INDEX        IF NOT EXISTS p2p_conn_instance_idx ON p2p_conn(instance_id);

-- Transfer outcomes (no IP, e-mail, file name or raw shareId). Purged after 30 days.
CREATE TABLE IF NOT EXISTS p2p_transfer (
  id               bigserial PRIMARY KEY,
  share_hash       text        NOT NULL,           -- first 16 hex of sha256(shareId)
  attempt          int         NOT NULL,           -- 0 = the share itself (inserted at P2P create); n >= 1 = claim n
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  outcome          text,                           -- done | failed | aborted | fallback | closed | expired
  abort_code       text,                           -- abort/error code, or the close_reason for server closes
  close_reason     text,                           -- attempt-0 row only: how the share ended
  path             text,                           -- direct | relay | unknown
  declared_bytes   bigint,
  bytes_done       bigint,
  duration_ms      bigint,
  resumes          int         NOT NULL DEFAULT 0, -- tier-2 rebuilds
  ice_restarts     int         NOT NULL DEFAULT 0,
  sender_client    text,                           -- e.g. chromium/desktop
  recipient_client text,
  sender_build     text,
  recipient_build  text,
  sink             text                            -- picker | sw | memory | vault (native apps)
);
CREATE UNIQUE INDEX IF NOT EXISTS p2p_transfer_attempt_uq ON p2p_transfer(share_hash, attempt);
CREATE INDEX        IF NOT EXISTS p2p_transfer_created_idx ON p2p_transfer(created_at);

-- === UX addendum (revision 1a-r3, oneSafe6_common/share-protocol/SPEC.md §18) ======================
ALTER TABLE verification ADD COLUMN IF NOT EXISTS received_at timestamptz;          -- U4: a proof mail arrived (pending, before the verdict)
ALTER TABLE verification ADD COLUMN IF NOT EXISTS deadline_at timestamptz;          -- U10: set at proof; claim / join / resume before it
ALTER TABLE verification ADD COLUMN IF NOT EXISTS session_gen int NOT NULL DEFAULT 0; -- U11: bumped by /resume; input of peer-ready.session
ALTER TABLE verification ADD COLUMN IF NOT EXISTS claimed_gen int;                  -- U11: session_gen of the last counted claim
ALTER TABLE p2p_conn     ADD COLUMN IF NOT EXISTS session_gen int;                  -- U11: recipient rows: verification.session_gen at join; sender rows NULL
-- Rows proven before r3 keep their old deadline (created_at + 15 min). Idempotent.
UPDATE verification SET deadline_at = created_at + interval '15 minutes'
 WHERE deadline_at IS NULL AND status IN ('verified', 'claimed');

-- === Native clients (revision 1a-r4, oneSafe6_common/share-protocol/AMENDMENT-native.md §7.2) ======================
ALTER TABLE share ADD COLUMN IF NOT EXISTS sender_app       text; -- android | ios: P2P share created by an app; NULL = web
ALTER TABLE share ADD COLUMN IF NOT EXISTS sender_grace_min int;  -- offline grace of this share (app: ttlHours x 60); NULL = P2P_SENDER_GRACE_MIN


-- === Transfer statistics (both modes) ======================================================
-- Daily counters per mode, kept forever (share rows go 7 days after closing, p2p_transfer after 30): no IP,
-- e-mail, file name or share id. `created` = shares created that day, `delivered` = shares whose read was counted
-- that day (ack, or a Direct sender's 'delivered' close). Bytes = the content size the sender declared; a server
-- share without one counts its ciphertext. Maintained by the trigger below, so every code path is counted.
DO $$
BEGIN
  IF to_regclass('share_stats_daily') IS NULL THEN
    CREATE TABLE share_stats_daily (
      day             date   NOT NULL,                -- UTC
      mode            text   NOT NULL,                -- server | p2p (delivered: the mode that delivered it)
      created         int    NOT NULL DEFAULT 0,
      created_bytes   bigint NOT NULL DEFAULT 0,
      delivered       int    NOT NULL DEFAULT 0,
      delivered_bytes bigint NOT NULL DEFAULT 0,
      PRIMARY KEY (day, mode)
    );
    -- One-time backfill from the shares still on record (delivered server shares without a declared size: 0 B).
    INSERT INTO share_stats_daily (day, mode, created, created_bytes)
    SELECT (created_at AT TIME ZONE 'UTC')::date, mode, count(*), sum(coalesce(declared_size, octet_length(ciphertext), 0))
      FROM share GROUP BY 1, 2;
    INSERT INTO share_stats_daily AS d (day, mode, delivered, delivered_bytes)
    SELECT (closed_at AT TIME ZONE 'UTC')::date, mode, count(*), sum(coalesce(declared_size, 0))
      FROM share WHERE reads > 0 AND closed_at IS NOT NULL GROUP BY 1, 2
    ON CONFLICT (day, mode) DO UPDATE SET delivered = EXCLUDED.delivered, delivered_bytes = EXCLUDED.delivered_bytes;
  END IF;
END $$;

CREATE OR REPLACE FUNCTION share_stats_track() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    INSERT INTO share_stats_daily AS d (day, mode, created, created_bytes)
    VALUES ((now() AT TIME ZONE 'UTC')::date, NEW.mode, 1, coalesce(NEW.declared_size, octet_length(NEW.ciphertext), 0))
    ON CONFLICT (day, mode) DO UPDATE SET created = d.created + 1, created_bytes = d.created_bytes + EXCLUDED.created_bytes;
  ELSIF OLD.reads = 0 AND NEW.reads > 0 THEN
    -- OLD: the counting UPDATE also drops the ciphertext.
    INSERT INTO share_stats_daily AS d (day, mode, delivered, delivered_bytes)
    VALUES ((now() AT TIME ZONE 'UTC')::date, NEW.mode, 1, coalesce(OLD.declared_size, octet_length(OLD.ciphertext), 0))
    ON CONFLICT (day, mode) DO UPDATE SET delivered = d.delivered + 1,
                                          delivered_bytes = d.delivered_bytes + EXCLUDED.delivered_bytes;
  END IF;
  RETURN NULL;
END $$;
CREATE OR REPLACE TRIGGER share_stats_track AFTER INSERT OR UPDATE OF reads ON share
  FOR EACH ROW EXECUTE FUNCTION share_stats_track();
