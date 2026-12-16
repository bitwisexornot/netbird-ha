-- host.sql|management/server/authority/host.sql|rev 4.1.0
-- Only the separate signed Dashboard event grants host-admin.
CREATE VIEW authority_host_grants WITH (security_barrier=true) AS
 SELECT g.stream_id,g.correlation,g.subject,q.account_id,q.user_id,ag.group_id,
        to_timestamp(g.horizon_ms/1000.0) AS deadline,
        least(s.deadline,to_timestamp(g.horizon_ms/1000.0)) AS policy_deadline
 FROM issuer_live_scope s JOIN issuer_live_subject q USING(stream_id)
 JOIN issuer_generation g ON g.stream_id=q.stream_id AND g.subject=q.subject
   AND g.revision=q.revision AND g.entitlement=q.digest
 JOIN issuer_events e ON e.stream_id=g.stream_id AND e.target=g.correlation
   AND e.subject=g.subject AND e.revision=g.revision AND e.cursor<=s.cursor
   AND e.scope='generation' AND e.reason='host_granted'
 JOIN users u ON u.id=q.user_id AND u.account_id=q.account_id
 JOIN authority_groups ag ON ag.account_id=q.account_id AND ag.label='host-admin'
 JOIN groups gr ON gr.id=ag.group_id AND gr.account_id=ag.account_id AND gr.name=ag.label AND gr.issued='jwt'
 JOIN authority_bindings b ON b.subject=g.subject AND b.user_id=u.id
 WHERE s.audience='netbranch-dashboard' AND g.complete AND NOT g.retired
 AND NOT b.conflicted AND NOT b.disabled AND NOT u.blocked AND NOT u.pending_approval AND NOT u.is_service_user
 AND q.user_id=g.subject::text AND g.horizon_ms>extract(epoch FROM clock_timestamp())*1000;

-- A temporary rule, generic allow or legacy switch cannot authorize a target.
CREATE VIEW authority_host_policies WITH (security_barrier=true) AS
 SELECT t.account_id,t.id AS target_id,t.key AS target_key,ag.group_id,r.protocol,
        r.authorized_groups::jsonb->ag.group_id AS machine_users
 FROM peers t
 JOIN authority_groups ag ON ag.account_id=t.account_id AND ag.label='host-admin'
 JOIN policies p ON p.account_id=t.account_id AND p.enabled
 JOIN policy_rules r ON r.policy_id=p.id AND r.enabled AND r.action='accept'
 WHERE NOT t.ephemeral AND NOT t.ssh_enabled AND t.meta_go_os='linux'
 AND NOT coalesce((t.meta_flags::jsonb->>'BlockInbound')::boolean,false)
 AND ((r.protocol='netbranch-ssh' AND (t.meta_flags::jsonb->>'ServerSSHAllowed')::boolean)
   OR (r.protocol='netbranch-vnc' AND (t.meta_flags::jsonb->>'ServerVNCAllowed')::boolean))
 AND coalesce(r.authorized_user,'')='' AND r.sources::jsonb ? ag.group_id
 AND jsonb_typeof(r.authorized_groups::jsonb->ag.group_id) IN ('array','null')
 AND (r.destination_resource::jsonb @> jsonb_build_object('ID',t.id,'Type','peer')
  OR EXISTS (SELECT FROM group_peers gp WHERE gp.account_id=t.account_id AND gp.peer_id=t.id
      AND r.destinations::jsonb ? gp.group_id));

-- Never put temporary identities into authority_leases or its receipts.
CREATE TABLE authority_browser_peers (
 peer_id text PRIMARY KEY REFERENCES peers(id) ON DELETE CASCADE,
 peer_key text UNIQUE NOT NULL, account_id text NOT NULL, subject uuid NOT NULL,
 stream_id uuid NOT NULL, correlation text NOT NULL, target_id text NOT NULL,
 ssh boolean NOT NULL, vnc_key text, activated boolean NOT NULL DEFAULT false,
 FOREIGN KEY(stream_id,correlation) REFERENCES issuer_generation,
 CHECK(ssh OR vnc_key IS NOT NULL), CHECK(target_id<>peer_id),
 UNIQUE(vnc_key)
);
CREATE INDEX authority_browser_owner ON authority_browser_peers(stream_id,correlation);
CREATE VIEW authority_current_browser WITH (security_barrier=true) AS
 SELECT b.*,h.deadline,h.policy_deadline FROM authority_browser_peers b
 JOIN authority_host_grants h USING(stream_id,correlation,account_id,subject)
 JOIN peers p ON p.id=b.peer_id AND p.key=b.peer_key AND p.user_id=h.user_id AND p.account_id=b.account_id
 WHERE p.ephemeral AND p.meta_go_os='js' AND NOT p.peer_status_login_expired AND NOT p.peer_status_requires_approval
 AND NOT EXISTS (SELECT FROM authority_leases l WHERE l.peer_key=b.peer_key)
 AND NOT EXISTS (
  SELECT FROM unnest(ARRAY['netbranch-ssh','netbranch-vnc']) kind
  WHERE (CASE kind WHEN 'netbranch-ssh' THEN b.ssh ELSE b.vnc_key IS NOT NULL END)
  AND NOT EXISTS (
    SELECT FROM authority_host_policies hp
    JOIN policies pol ON pol.account_id=hp.account_id AND pol.enabled
    JOIN policy_rules r ON r.policy_id=pol.id AND r.enabled AND r.action='accept'
      AND r.protocol=hp.protocol AND r.authorized_user=h.user_id
    WHERE hp.account_id=b.account_id AND hp.target_id=b.target_id AND hp.protocol=kind
    AND r.source_resource::jsonb @> jsonb_build_object('ID',b.peer_id,'Type','peer')
    AND r.destination_resource::jsonb @> jsonb_build_object('ID',b.target_id,'Type','peer')
    AND (kind='netbranch-ssh' OR r.session_pub_key=b.vnc_key)
  )
 );

ALTER VIEW authority_live_peers RENAME TO authority_live_cli;
CREATE VIEW authority_live_peers AS SELECT * FROM authority_live_cli
 UNION ALL SELECT peer_id,peer_key,account_id,deadline,policy_deadline
 FROM authority_current_browser WHERE activated;

-- Project host-admin dynamically, never using static membership or JWT groups.
CREATE VIEW authority_policy_members AS
 SELECT gp.account_id,gp.group_id,gp.peer_id FROM group_peers gp
 WHERE NOT EXISTS (SELECT FROM authority_groups ag WHERE ag.group_id=gp.group_id AND ag.label='host-admin')
 AND NOT EXISTS (SELECT FROM authority_browser_peers b WHERE b.peer_id=gp.peer_id)
 UNION SELECT h.account_id,h.group_id,l.peer_id FROM authority_host_grants h
 JOIN authority_leases l ON l.account_id=h.account_id AND l.subject=h.subject
 JOIN authority_live_cli c ON c.peer_id=l.peer_id;

CREATE TABLE authority_host_publication (
 account_id text PRIMARY KEY REFERENCES accounts(id),
 state_sha256 text NOT NULL
);
REVOKE ALL ON authority_browser_peers,authority_host_publication FROM PUBLIC;
