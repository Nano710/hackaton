-- Le journal des copies partage la transaction des événements et du maillon.
ALTER TABLE custody ADD COLUMN archive_sha256 text NOT NULL;
ALTER TABLE custody ADD COLUMN signature_b64 text NOT NULL;
ALTER TABLE custody ALTER COLUMN pow_nonce TYPE numeric;
CREATE INDEX custody_payload ON custody(payload_hash);
CREATE INDEX custody_root ON custody(merkle_root);
CREATE INDEX custody_archive ON custody(archive_sha256);
CREATE INDEX events_leaf ON events(leaf_hash);
CREATE INDEX events_dst ON events(dst_ip_pseudo);
CREATE TABLE outbox (
    batch_id uuid PRIMARY KEY REFERENCES custody(batch_id),
    body bytea NOT NULL, manifest bytea NOT NULL,
    pending text[] NOT NULL DEFAULT ARRAY['n1','n2','n3'],
    queued_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX outbox_order ON outbox(queued_at);
CREATE UNIQUE INDEX one_open_incident ON integrity_incidents(batch_id,node) WHERE status='open';
CREATE UNIQUE INDEX audit_parent ON audit_log(previous_hash);
CREATE INDEX audit_rate ON audit_log(case_id,at DESC);
ALTER TABLE custody ADD COLUMN original_id text NOT NULL;
