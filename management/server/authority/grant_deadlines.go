// grant_deadlines.go|management/server/authority/grant_deadlines.go|rev 4.1.0
package authority

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"time"

	"github.com/bitwisexornot/netbranch/shared/management/endpoint"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	"gorm.io/gorm"
)

// EndpointPolicy is a separately enrolled capability. Compatibility sites
// retain their original generation without installing the optional table.
func (s *Store) EndpointPolicy() uint32 { return s.profile.EndpointPolicy }

// WaitEndpoint serializes bursts on one live Sync stream. Do not hold writer
// locks while waiting for a client to install the preceding map. OfferEndpoint
// rechecks the exact acknowledged challenge when it rotates the projection.
func (s *Store) WaitEndpoint(ctx context.Context, key string, previous *rpc.EndpointFrame) error {
	if s.Version() != 2 || s.EndpointPolicy() != endpoint.Version || !s.profile.Placed() || key == "" || previous.GetRecipient() != key || !endpoint.ValidDigest(previous.Challenge) {
		return ErrDenied
	}
	wait, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tick := time.NewTicker(75 * time.Millisecond)
	defer tick.Stop()
	for {
		var applied bool
		if e := s.db.Statement.ConnPool.QueryRowContext(wait, `SELECT applied_at IS NOT NULL
   FROM authority_endpoint_current WHERE peer_key=$1 AND deployment_digest=$2
   AND challenge=$3 AND NOT pg_is_in_recovery()`, key, s.profile.Digest, previous.Challenge).Scan(&applied); e != nil {
			if errors.Is(e, sql.ErrNoRows) {
				return ErrDenied
			}
			return ErrUnavailable
		}
		if applied {
			return nil
		}
		if previous.Deadline <= time.Now().Unix() {
			return ErrUnavailable
		}
		select {
		case <-wait.Done():
			return ErrUnavailable
		case <-tick.C:
		}
	}
}

// OfferEndpoint binds the short packet authorization to the actual snapshot.
// A missing remote lease denies that remote only. The writer serial and
// acknowledged prefix must be current for the receiving peer.
func (s *Store) OfferEndpoint(ctx context.Context, key string, hello *rpc.EndpointHello, previous *rpc.EndpointFrame,
	serial uint64, mapDigest []byte, hosts []endpoint.Host, until int64) (*rpc.EndpointFrame, error) {
	return s.offerEndpoint(ctx, key, hello, previous, serial, mapDigest, hosts, until, false)
}

// ReplaceUnsentEndpoint rotates a challenge that never reached the transport.
// Preserve the reserved sequence. A delivered or possibly delivered frame
// must instead complete the normal authenticated receipt path.
func (s *Store) ReplaceUnsentEndpoint(ctx context.Context, key string, hello *rpc.EndpointHello, unsent *rpc.EndpointFrame,
	serial uint64, mapDigest []byte, hosts []endpoint.Host, until int64) (*rpc.EndpointFrame, error) {
	if unsent == nil || unsent.Sequence < 2 || serial <= unsent.Serial || !endpoint.ValidDigest(unsent.Challenge) {
		return nil, ErrDenied
	}
	return s.offerEndpoint(ctx, key, hello, unsent, serial, mapDigest, hosts, until, true)
}

func (s *Store) offerEndpoint(ctx context.Context, key string, hello *rpc.EndpointHello, previous *rpc.EndpointFrame,
	serial uint64, mapDigest []byte, hosts []endpoint.Host, until int64, replace bool) (*rpc.EndpointFrame, error) {
	if s.Version() != 2 || s.EndpointPolicy() != endpoint.Version || !s.profile.Placed() || !endpoint.Hello(hello) || !endpoint.ValidDigest(mapDigest) ||
		len(hosts) > 4096 || int64(serial) < 0 || until > time.Now().Unix()+15 {
		return nil, ErrDenied
	}
	if until <= time.Now().Unix() {
		return nil, ErrUnavailable
	}
	f := &rpc.EndpointFrame{Hello: hello, Challenge: make([]byte, 32), Serial: serial, MapDigest: mapDigest, Deadline: until, Recipient: key, Sequence: 1}
	if _, e := rand.Read(f.Challenge); e != nil {
		return nil, ErrUnavailable
	}
	var prior []byte
	if previous != nil {
		if previous.Serial > serial || previous.Recipient != key || int64(previous.Sequence+1) <= 0 {
			return nil, ErrDenied
		}
		f.Sequence = previous.Sequence + 1
		prior = previous.Challenge
		if replace {
			f.Sequence = previous.Sequence
		}
	}
	e := s.transaction(ctx, func(db gorm.ConnPool) error {
		var account string
		var latest int64
		if e := db.QueryRowContext(ctx, `SELECT p.account_id,i.acknowledged,i.epoch,a.network_serial FROM authority_live_cli p
    JOIN accounts a ON a.id=p.account_id JOIN authority_deployment d ON d.active
    JOIN issuer_scope i ON i.stream_id=d.cli_stream
    WHERE p.peer_key=$1 AND d.config_digest=$2
      AND p.policy_deadline>=to_timestamp($3) AND to_timestamp($3)>clock_timestamp()
      AND NOT pg_is_in_recovery() FOR SHARE OF a,d,i`, key, s.profile.Digest, until).Scan(&account, &f.Cursor, &f.Epoch, &latest); e != nil {
			if !errors.Is(e, sql.ErrNoRows) {
				return ErrUnavailable
			}
			observed, err := s.observePeer(ctx, db, key, "", "")
			if err != nil {
				return err
			}
			// The old bound cannot authorize this frame. An otherwise current
			// peer may have a changed serial or a shorter/newer checkpoint.
			if observed.serial != int64(serial) {
				return ErrStaleMap
			}
			return ErrUnavailable
		}
		if latest != int64(serial) {
			return ErrStaleMap
		}
		if previous != nil && (f.Cursor < previous.Cursor || f.Epoch < previous.Epoch) {
			return ErrDenied
		}
		if len(hosts) != 0 {
			keys := make([]string, len(hosts))
			for i, p := range hosts {
				if p.Key == "" || p.Key == key || i > 0 && keys[i-1] >= p.Key {
					return ErrDenied
				}
				keys[i] = p.Key
			}
			// The recipient is a native endpoint; temporary browser peers can
			// appear among its remote hosts. Avoid planning the expensive
			// browser-policy projection for a native-only map. A concurrent
			// browser enrollment omitted by this precheck receives no grant.
			var browsers bool
			if e := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM authority_browser_peers
       WHERE account_id=$1 AND peer_key=ANY($2::text[]) AND activated)`, account, keys).Scan(&browsers); e != nil {
				return ErrUnavailable
			}
			remoteSQL := `SELECT peer_key,policy_deadline FROM authority_live_cli
       WHERE account_id=$1 AND peer_key=ANY($2::text[]) AND policy_deadline>clock_timestamp()`
			if browsers {
				if e := setExactPlan(ctx, db); e != nil {
					return e
				}
				remoteSQL = `SELECT peer_key,policy_deadline FROM authority_live_peers
       WHERE account_id=$1 AND peer_key=ANY($2::text[]) AND policy_deadline>clock_timestamp()`
			}
			rows, e := db.QueryContext(ctx, remoteSQL, account, keys)
			if e != nil {
				return e
			}
			defer rows.Close()
			ends := map[string]int64{}
			for rows.Next() {
				var remote string
				var d time.Time
				if e := rows.Scan(&remote, &d); e != nil {
					return e
				}
				ends[remote] = min(d.Unix(), until)
			}
			if e := rows.Err(); e != nil {
				return e
			}
			for _, k := range keys {
				f.Grants = append(f.Grants, &rpc.EndpointGrant{PeerKey: k, Expires: ends[k]})
			}
		}
		if replace {
			// An exact compare-and-swap cannot create a missing offer, revive an
			// expired one, consume a receipt, or take another stream's sequence.
			result, err := db.ExecContext(ctx, `UPDATE authority_endpoint_current SET
              challenge=$5,serial=$7,cursor_floor=$8,epoch=$9,map_digest=$10,frame_digest=$11,
              deadline=to_timestamp($12),issued_at=clock_timestamp()
              WHERE peer_key=$1 AND deployment_digest=$2 AND connection_id=$3 AND boot_digest=$4
              AND sequence=$6 AND challenge=$13 AND frame_digest=$14 AND applied_at IS NULL
              AND deadline>clock_timestamp() AND serial<$7 AND cursor_floor<=$8 AND epoch<=$9`,
				key, s.profile.Digest, hello.Connection, hello.Boot, f.Challenge, f.Sequence, serial, f.Cursor,
				f.Epoch, mapDigest, endpoint.Digest(f), until, prior, endpoint.Digest(previous))
			if err != nil {
				return ErrUnavailable
			}
			if !changedOne(result, nil) {
				// A serial update can outlive a definitely unsent offer. Only
				// classify that exact expired reservation as retryable. This
				// transaction never revives it or hands out a replacement.
				var elapsed bool
				err := db.QueryRowContext(ctx, `SELECT EXISTS (
                  SELECT FROM authority_endpoint_current
                  WHERE peer_key=$1 AND deployment_digest=$2 AND connection_id=$3 AND boot_digest=$4
                    AND sequence=$5 AND challenge=$6 AND frame_digest=$7 AND map_digest=$8
                    AND serial=$9 AND cursor_floor=$10 AND epoch=$11 AND applied_at IS NULL
                    AND deadline=to_timestamp($12) AND deadline<=clock_timestamp()
                    AND NOT pg_is_in_recovery())`, key, s.profile.Digest, hello.Connection, hello.Boot,
					previous.Sequence, prior, endpoint.Digest(previous), previous.MapDigest,
					previous.Serial, previous.Cursor, previous.Epoch, previous.Deadline).Scan(&elapsed)
				if err != nil || elapsed {
					return ErrUnavailable
				}
				return ErrDenied
			}
			return nil
		}
		result, e := db.ExecContext(ctx, `INSERT INTO authority_endpoint_current AS old
     (peer_key,deployment_digest,connection_id,boot_digest,challenge,sequence,serial,cursor_floor,epoch,map_digest,frame_digest,deadline)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,to_timestamp($12))
    ON CONFLICT(peer_key) DO UPDATE SET deployment_digest=excluded.deployment_digest,
    connection_id=excluded.connection_id,boot_digest=excluded.boot_digest,challenge=excluded.challenge,
    sequence=excluded.sequence,serial=excluded.serial,cursor_floor=excluded.cursor_floor,epoch=excluded.epoch,
    map_digest=excluded.map_digest,frame_digest=excluded.frame_digest,deadline=excluded.deadline,
    issued_at=clock_timestamp(),applied_at=NULL
    WHERE (old.deployment_digest<>excluded.deployment_digest OR
       (excluded.serial>=old.serial AND excluded.cursor_floor>=old.cursor_floor AND excluded.epoch>=old.epoch
       AND (excluded.serial<>old.serial OR excluded.map_digest=old.map_digest)))
    AND ((excluded.sequence=1 AND old.connection_id<>excluded.connection_id)
       OR (old.sequence+1=excluded.sequence AND old.connection_id=excluded.connection_id
       AND old.boot_digest=excluded.boot_digest AND old.applied_at IS NOT NULL AND old.challenge=$13))`,
			key, s.profile.Digest, hello.Connection, hello.Boot, f.Challenge, f.Sequence, serial, f.Cursor, f.Epoch, mapDigest, endpoint.Digest(f), until, prior)
		if e != nil {
			return ErrUnavailable
		}
		if !changedOne(result, nil) {
			return ErrDenied
		}
		return nil
	})
	if e != nil {
		return nil, e
	}
	return f, nil
}

// AcknowledgeEndpoint accepts one encrypted receipt against the writer's
// current offer. It cannot issue an offer or advance a deadline.
func (s *Store) AcknowledgeEndpoint(ctx context.Context, key string, r *rpc.EndpointReceipt) error {
	if s.Version() != 2 || s.EndpointPolicy() != endpoint.Version || !s.profile.Placed() || !endpoint.ValidDigest(r.GetChallenge()) ||
		!endpoint.ValidDigest(r.FrameDigest) || !endpoint.ValidDigest(r.InstalledMap) || len(r.ProtoReflect().GetUnknown()) != 0 {
		return ErrDenied
	}
	result, e := s.db.Statement.ConnPool.ExecContext(ctx, `UPDATE authority_endpoint_current e
   SET applied_at=clock_timestamp(),last_applied_at=clock_timestamp(),last_receipt=$6
   FROM authority_live_cli p JOIN accounts a ON a.id=p.account_id
   JOIN authority_deployment d ON d.active JOIN issuer_live_scope i ON i.stream_id=d.cli_stream
   WHERE e.peer_key=$1 AND p.peer_key=e.peer_key AND d.config_digest=$2 AND e.deployment_digest=d.config_digest
   AND e.challenge=$3 AND e.frame_digest=$4 AND e.map_digest=$5 AND e.applied_at IS NULL
   AND e.serial=a.network_serial AND i.epoch>=e.epoch AND i.acknowledged>=e.cursor_floor
   AND p.policy_deadline>=e.deadline AND e.deadline>clock_timestamp()`, key, s.profile.Digest, r.Challenge, r.FrameDigest, r.InstalledMap, endpoint.Digest(r))
	if e != nil {
		return ErrUnavailable
	}
	if !changedOne(result, nil) {
		// Check the exact unapplied frame separately from the live projection.
		// A failed ACK never consumes the challenge or changes any deadline.
		// An unknown/substituted frame remains denied, not retryable.
		var serial int64
		var deadline time.Time
		err := s.db.Statement.ConnPool.QueryRowContext(ctx, `SELECT e.serial,e.deadline
 FROM authority_endpoint_current e
 WHERE e.peer_key=$1 AND e.deployment_digest=$2 AND e.challenge=$3 AND e.frame_digest=$4
   AND e.map_digest=$5 AND e.applied_at IS NULL`,
			key, s.profile.Digest, r.Challenge, r.FrameDigest, r.InstalledMap).Scan(&serial, &deadline)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrDenied
		}
		if err != nil {
			return ErrUnavailable
		}
		observed, err := s.observePeer(ctx, s.db.Statement.ConnPool, key, "", "")
		if err != nil {
			return err
		}
		if deadline.After(time.Now()) && !observed.policy.Before(deadline) && observed.serial != serial {
			return ErrStaleMap
		}
		return ErrUnavailable
	}
	return nil
}
