// protocol.go|management/server/issuerstate/protocol.go|rev 4.0.0

// Package issuerstate consumes a signed private stream on the Management writer.
package issuerstate

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	nbjwt "github.com/bitwisexornot/netbranch/shared/auth/jwt"
	"github.com/google/uuid"
)

const Zero = "0000000000000000000000000000000000000000000000000000000000000000"
const domain = "wave-exchange/v1"

var (
	ErrInvalid     = errors.New("private state rejected")
	ErrDenied      = errors.New("current authorization required")
	ErrUnavailable = errors.New("private state unavailable")
	ErrGap         = errors.New("private state history disagreement")
)

func validUUID(s string) bool {
	u, e := uuid.Parse(s)
	return e == nil && u != uuid.Nil && u.String() == s
}
func dec(i int64) string { return strconv.FormatInt(i, 10) }
func unbox(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

type Scope struct {
	Protocol     int    `json:"protocol"`
	StreamID     string `json:"stream_id"`
	DeploymentID string `json:"deployment_id"`
	OrgID        string `json:"org_id"`
	Issuer       string `json:"issuer"`
	Audience     string `json:"audience"`
	Epoch        int64  `json:"epoch"`
}

func validAudience(audience string) bool {
	return audience == nbjwt.CLIAudience || audience == nbjwt.DashboardAudience || nbjwt.ValidResourceAudience(audience)
}

func (s Scope) valid() bool {
	return s.Protocol == 1 && validUUID(s.StreamID) && validUUID(s.DeploymentID) && validUUID(s.OrgID) &&
		s.Epoch > 0 && validAudience(s.Audience) && nbjwt.ValidPairedIssuer(s.Issuer)
}

type Checkpoint struct {
	Cursor  int64  `json:"cursor"`
	Digest  string `json:"digest"`
	Issued  int64  `json:"issued_ms"`
	Expires int64  `json:"expires_ms"`
}

func (p Checkpoint) valid(now, margin int64) bool {
	return p.Cursor >= 0 && transport.Digest(p.Digest) && (p.Cursor == 0) == (p.Digest == Zero) &&
		p.Issued > 0 && p.Issued <= now && p.Expires > now+margin && p.Expires-p.Issued <= 15000
}
func (p Checkpoint) follows(old Checkpoint) bool {
	return p.Cursor >= old.Cursor && p.Issued >= old.Issued &&
		(old.Digest == "" || p.Cursor != old.Cursor || p.Digest == old.Digest) &&
		(p.Issued != old.Issued || p.Expires <= old.Expires)
}

type Event struct {
	Cursor      int64   `json:"cursor"`
	Previous    string  `json:"previous"`
	ID          string  `json:"event_id"`
	OperationID string  `json:"operation_id"`
	Reason      string  `json:"reason"`
	Scope       string  `json:"scope"`
	Target      string  `json:"target"`
	Subject     *string `json:"subject"`
	Revision    int64   `json:"revision"`
	Effective   int64   `json:"effective_ms"`
	Horizon     int64   `json:"horizon_ms"`
	Group       *string `json:"group_digest"`
	Complete    bool    `json:"complete"`
	Digest      string  `json:"digest"`
}

func (e Event) hash(s Scope) string {
	return transport.Hash(domain, "event", s.StreamID, dec(s.Epoch), dec(e.Cursor), e.Previous, e.ID, e.OperationID, e.Reason, e.Scope, e.Target, unbox(e.Subject), dec(e.Revision), dec(e.Effective), dec(e.Horizon), unbox(e.Group), strconv.FormatBool(e.Complete))
}
func (e Event) valid(s Scope, cp Checkpoint) bool {
	if e.Cursor <= 0 || !transport.Digest(e.Previous) || !validUUID(e.ID) || !validUUID(e.OperationID) ||
		e.Revision <= 0 || e.Effective <= 0 || e.Effective > cp.Issued || e.Horizon < 0 ||
		(e.Subject != nil && !validUUID(*e.Subject)) || (e.Group != nil && !transport.Digest(*e.Group)) || e.Digest != e.hash(s) {
		return false
	}
	audience := transport.SHA256([]byte(s.Audience))
	switch e.Scope {
	case "generation":
		if e.Subject == nil || !transport.Digest(e.Target) {
			return false
		}
		switch e.Reason {
		case "host_granted":
			return s.Audience == nbjwt.DashboardAudience && e.Group != nil && e.Horizon > e.Effective && e.Complete
		case "issued":
			return e.Group != nil && e.Horizon > 0
		case "rotated", "bearer_retired", "expired", "signer_retired", "grant_retired":
			return !e.Complete
		}
	case "entitlement":
		return e.Subject != nil && e.Target == *e.Subject && e.Group != nil && ((e.Reason == "membership_changed" && e.Complete) || (e.Reason == "source_withdrawn" && !e.Complete))
	case "subject":
		if e.Subject == nil || e.Target != *e.Subject {
			return false
		}
		switch e.Reason {
		case "disabled", "credentials_changed", "role_changed", "subject_suspended":
			return true
		}
	case "peer":
		if e.Subject == nil || !transport.Digest(e.Target) || e.Target == Zero || e.Reason != "peer_withdrawn" || e.Complete {
			return false
		}
		// Administrative commands are durable. Logout names a single generation.
		return e.Group == nil && e.Horizon == 0 || s.Audience == nbjwt.CLIAudience && e.Group != nil && *e.Group != Zero && e.Horizon > 0
	case "resource":
		return e.Subject == nil && e.Target == audience && e.Reason == "resource_withdrawn"
	case "application":
		if e.Subject != nil {
			return false
		}
		switch e.Reason {
		case "commissioned":
			return e.Target == s.StreamID && e.Cursor == 1 && e.Revision == s.Epoch
		case "scope_suspended", "grant_withdrawn", "registry_withdrawn":
			return e.Target == audience
		case "organization_disabled":
			return e.Target == s.OrgID
		case "signer_withdrawn":
			return transport.Digest(e.Target)
		}
	}
	return false
}

type Member struct {
	Connector string `json:"connector_id"`
	Resource  string `json:"resource_id"`
	Label     string `json:"label_sha256"`
}
type Entitlement struct {
	Subject  string   `json:"subject"`
	Revision int64    `json:"revision"`
	Digest   string   `json:"digest"`
	Version  int64    `json:"mapping_version"`
	Complete bool     `json:"complete"`
	Count    int64    `json:"member_count"`
	Members  []Member `json:"members"`
}

func (e Entitlement) valid(s Scope, subject string, rev int64, digest string) bool {
	if e.Subject != subject || e.Revision != rev || e.Digest != digest || e.Version < 0 || e.Count < 0 ||
		len(e.Members) > 64 || e.Complete && int64(len(e.Members)) != e.Count ||
		(!e.Complete || e.Version == 0) && len(e.Members) > 0 {
		return false
	}
	var b strings.Builder
	seen := map[string]bool{}
	last := ""
	for _, m := range e.Members {
		if !validUUID(m.Connector) || !validUUID(m.Resource) || !transport.Digest(m.Label) || seen[m.Label] || m.Resource <= last {
			return false
		}
		last = m.Resource
		seen[m.Label] = true
		b.WriteString(m.Connector)
		b.WriteString(m.Resource)
		b.WriteString(m.Label)
	}
	return e.Digest == transport.Hash(domain, "entitlement", s.OrgID, e.Subject, dec(e.Version), dec(e.Count), strconv.FormatBool(e.Complete), b.String())
}

type cursor struct {
	Cursor int64  `json:"cursor"`
	Digest string `json:"digest"`
}
type acknowledgment struct {
	cursor
	OperationID string `json:"operation_id"`
}
type receipt struct {
	acknowledgment
	Recorded int64 `json:"recorded_ms"`
}
type snapshot struct {
	cursor
	ID    string  `json:"snapshot_id"`
	Page  int64   `json:"page"`
	Pages int64   `json:"pages"`
	Chunk string  `json:"chunk_digest"`
	Final string  `json:"final_digest"`
	Items []Event `json:"items"`
}

type reply struct {
	Scope
	Checkpoint   Checkpoint      `json:"checkpoint"`
	Events       json.RawMessage `json:"events,omitempty"`
	Snapshot     json.RawMessage `json:"snapshot,omitempty"`
	Receipt      json.RawMessage `json:"receipt,omitempty"`
	Entitlements json.RawMessage `json:"entitlements,omitempty"`
}
type poster interface {
	PostEvidence(context.Context, string, []byte) ([]byte, transport.Evidence, error)
}
type reader struct {
	scope    Scope
	client   poster
	margin   int64
	start    time.Time
	previous Checkpoint
	until    time.Time
}
type proof struct {
	evidence transport.Evidence
	raw      []byte
	request  string
	cp       Checkpoint
}

// Equal checkpoint replays must not purchase a later deadline when the
// wall clock is corrected. Times from time.Now retain the monotonic reading.
func (r *reader) pin(cp Checkpoint, now time.Time) error {
	drift := now.UnixMilli() - r.start.UnixMilli() - now.Sub(r.start).Milliseconds()
	if drift > r.margin || drift < -r.margin || !cp.valid(now.UnixMilli(), r.margin) {
		return ErrUnavailable
	}
	if !cp.follows(r.previous) {
		return ErrGap
	}
	end := now.Add(time.Duration(cp.Expires-now.UnixMilli()-r.margin) * time.Millisecond)
	if cp.Issued == r.previous.Issued && !r.until.IsZero() && r.until.Before(end) {
		end = r.until
	}
	if !now.Before(end) {
		return ErrUnavailable
	}
	r.previous, r.until = cp, end
	return nil
}

func (r *reader) call(ctx context.Context, action string, params any, dst any) (proof, error) {
	req, e := json.Marshal(struct {
		Scope
		Params any `json:"params"`
	}{r.scope, params})
	if e != nil {
		return proof{}, ErrInvalid
	}
	req = append(req, '\n')
	raw, evidence, e := r.client.PostEvidence(ctx, "/private/"+action, req)
	if e != nil {
		return proof{}, e
	}
	var env reply
	if transport.Decode(raw, &env) != nil || env.Scope != r.scope {
		return proof{}, ErrInvalid
	}
	var selected json.RawMessage
	for k, v := range map[string]json.RawMessage{"poll": env.Events, "ack": env.Receipt, "snapshot": env.Snapshot, "entitlements": env.Entitlements} {
		if k == action {
			selected = v
		} else if v != nil {
			return proof{}, ErrInvalid
		}
	}
	if transport.Decode(selected, dst) != nil {
		return proof{}, ErrInvalid
	}
	if e = r.pin(env.Checkpoint, time.Now()); e != nil {
		return proof{}, e
	}
	return proof{evidence, raw, transport.SHA256(req), env.Checkpoint}, nil
}

func advance(s Scope, cp Checkpoint, c cursor, rows []Event) (cursor, error) {
	for _, ev := range rows {
		if ev.Cursor != c.Cursor+1 || ev.Previous != c.Digest || !ev.valid(s, cp) {
			return c, ErrGap
		}
		c = cursor{ev.Cursor, ev.Digest}
	}
	if c.Cursor > cp.Cursor || c.Cursor == cp.Cursor && c.Digest != cp.Digest {
		return c, ErrGap
	}
	return c, nil
}
func (r *reader) poll(ctx context.Context, c cursor) (proof, []Event, error) {
	var rows []Event
	p, e := r.call(ctx, "poll", struct {
		cursor
		Limit int `json:"limit"`
	}{c, 64}, &rows)
	if e != nil {
		return proof{}, nil, e
	}
	want := min(int64(64), p.cp.Cursor-c.Cursor)
	if int64(len(rows)) < want {
		if _, err := advance(r.scope, p.cp, c, rows); err != nil {
			return proof{}, nil, err
		}
		return p, nil, errShortPage
	}
	if int64(len(rows)) != want {
		return proof{}, nil, ErrGap
	}
	_, e = advance(r.scope, p.cp, c, rows)
	return p, rows, e
}
