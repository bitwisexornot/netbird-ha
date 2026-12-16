-- schema.sql|management/server/authority/schema.sql|rev 1.0.0
-- Apply once, under the Management migration owner's advisory lock.
-- One explicitly approved tenant and issuer per Management database.
CREATE TABLE authority_site (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    version integer NOT NULL CHECK (version = 2),
    operation_id uuid NOT NULL UNIQUE,
    tenant text NOT NULL,
    issuer text NOT NULL,
    plan_sha256 text NOT NULL,
    approval_sha256 text NOT NULL,
    before_counts jsonb NOT NULL,
    after_counts jsonb NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    jwks_epoch bigint NOT NULL DEFAULT 0 CHECK (jwks_epoch >= 0),
    jwks_sha256 text NOT NULL DEFAULT ''
);

CREATE TABLE authority_bindings (
    subject uuid PRIMARY KEY,
    account_id text NOT NULL REFERENCES accounts(id),
    user_id text NOT NULL UNIQUE REFERENCES users(id),
    previous_issuer text NOT NULL,
    approved_role text NOT NULL,
    disabled boolean NOT NULL DEFAULT false,
    fenced_at bigint NOT NULL DEFAULT 0,
    asserted_at bigint NOT NULL DEFAULT 0,
    snapshot_sha256 text NOT NULL DEFAULT '',
    mapped_sha256 text NOT NULL DEFAULT '',
    conflicted boolean NOT NULL DEFAULT false,
    reconciled boolean NOT NULL DEFAULT false,
    reviewed_allow_groups text,
    UNIQUE (account_id, user_id, subject)
);

CREATE TABLE authority_groups (
    account_id text NOT NULL REFERENCES accounts(id),
    label text NOT NULL,
    group_id text NOT NULL UNIQUE REFERENCES groups(id),
    PRIMARY KEY (account_id, label)
);

-- Row persists after logout or deletion. No late or previously issued
-- assertion can revive an explicitly withdrawn lease or reassign its key.
CREATE TABLE authority_leases (
    peer_key text PRIMARY KEY,
    peer_id text UNIQUE,
    account_id text NOT NULL,
    user_id text NOT NULL,
    subject uuid NOT NULL,
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    issued_at bigint NOT NULL DEFAULT 0,
    deadline timestamptz,
    withdrawn_at bigint NOT NULL DEFAULT 0,
    advertised boolean NOT NULL DEFAULT false,
    dirty boolean NOT NULL DEFAULT false,
    FOREIGN KEY (account_id, user_id, subject)
        REFERENCES authority_bindings(account_id, user_id, subject)
);
CREATE INDEX authority_leases_owner ON authority_leases(user_id);

CREATE TABLE authority_receipts (
    operation_id uuid PRIMARY KEY,
    token_sha256 text NOT NULL UNIQUE,
    intent_sha256 text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('register', 'extend')),
    peer_key text NOT NULL REFERENCES authority_leases(peer_key),
    subject uuid NOT NULL REFERENCES authority_bindings(subject),
    expected_revision bigint NOT NULL CHECK (expected_revision >= 0),
    deadline timestamptz NOT NULL,
    outcome text NOT NULL DEFAULT 'pending' CHECK (outcome IN ('pending','committed','withdrawn')),
    peer_id text,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    resolved_at timestamptz,
    CHECK ((outcome='committed') = (peer_id IS NOT NULL)),
    CHECK ((outcome='pending') = (resolved_at IS NULL))
);
CREATE UNIQUE INDEX authority_receipts_pending ON authority_receipts(peer_key)
    WHERE outcome='pending';

-- One visibility predicate for reconnect, map construction and expiry.
CREATE VIEW authority_live_peers WITH (security_barrier=true) AS
SELECT live.peer_id,live.peer_key,live.account_id,live.deadline
FROM (
    SELECT l.peer_id,l.peer_key,l.account_id,
       CASE WHEN a.settings_peer_login_expiration_enabled AND p.login_expiration_enabled THEN
         CASE WHEN p.last_login IS NOT NULL AND a.settings_peer_login_expiration>0
           THEN least(l.deadline,p.last_login + (a.settings_peer_login_expiration/1000) * interval '1 microsecond') END
         ELSE l.deadline END AS deadline
    FROM authority_leases l JOIN peers p ON p.id=l.peer_id AND p.key=l.peer_key
    JOIN users u ON u.id=l.user_id AND u.account_id=l.account_id
    JOIN accounts a ON a.id=l.account_id
    JOIN authority_bindings b ON b.subject=l.subject
    WHERE p.user_id=u.id AND p.account_id=l.account_id AND NOT u.blocked AND NOT u.pending_approval
      AND NOT u.is_service_user AND NOT b.disabled AND NOT b.conflicted
      AND NOT p.peer_status_login_expired AND NOT p.peer_status_requires_approval
      AND (
        (NOT a.settings_jwt_groups_enabled AND b.asserted_at=0)
        OR (a.settings_jwt_groups_enabled AND b.reconciled AND a.settings_jwt_groups_claim_name='groups'
            AND b.reviewed_allow_groups IS NOT DISTINCT FROM a.settings_jwt_allow_groups
            AND NOT EXISTS (
              SELECT FROM authority_groups m JOIN groups g ON g.id=m.group_id
              WHERE m.account_id=l.account_id AND (
                g.account_id<>m.account_id OR g.issued<>'jwt' OR g.name<>m.label
                OR EXISTS (SELECT FROM groups duplicate WHERE duplicate.account_id=m.account_id
                           AND duplicate.name=m.label AND duplicate.id<>m.group_id)
              )
            )
        )
      )
      AND l.deadline IS NOT NULL AND l.issued_at>l.withdrawn_at
) live WHERE live.deadline>statement_timestamp();

CREATE TABLE authority_notifications (
    account_id text PRIMARY KEY REFERENCES accounts(id),
    revision bigint NOT NULL
);
