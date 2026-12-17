// session.go | client/internal/portal/session.go | rev 4.2.0
package portal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/bitwisexornot/netbranch/shared/auth/jwt"
	"github.com/google/uuid"
)

type Failure string

func (e Failure) Error() string { return string(e) }

const (
	ErrRejected       Failure = "invalid credentials"
	ErrFactorRequired Failure = "a current second factor is required"
	ErrFactorInvalid  Failure = "second factor rejected, sign in again with a fresh current code"
	ErrLocked         Failure = "account locked"
	ErrDenied         Failure = "access denied"
	ErrInvalid        Failure = "invalid enrollment request"
	ErrMedia          Failure = "unsupported media type"
	ErrRate           Failure = "sign-in rate limited"
	ErrOffline        Failure = "sign-in temporarily unavailable"
	ErrIdentity       Failure = "invalid identity or unexpected account"
	ErrUnknown        Failure = "session outcome unknown, reconcile before signing in again"
	ErrStale          Failure = "sign-in attempt expired or superseded"
	ErrBusy           Failure = "a sign-in is already in progress"
)

type Credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
	TOTP     string `json:"totp"`
}

func (c Credentials) encode(peer string) ([]byte, error) {
	return c.encodeFor(peer, false)
}

func (c Credentials) encodeFor(peer string, dashboard bool) ([]byte, error) {
	if dashboard && peer != "" || !dashboard && !jwt.ValidPeerSHA256(peer) {
		return nil, ErrInvalid
	}
	if c.TOTP == "" {
		return nil, ErrFactorRequired
	}
	if len(c.Username) == 0 || len(c.Username) > 256 || len(c.Password) == 0 || len(c.Password) > 1024 || len(c.TOTP) < 6 || len(c.TOTP) > 10 || !utf8.ValidString(c.Username) || !utf8.ValidString(c.Password) {
		return nil, ErrInvalid
	}
	for _, d := range c.TOTP {
		if d < '0' || d > '9' {
			return nil, ErrInvalid
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(struct {
		Credentials
		PeerSHA256 string `json:"peer_sha256,omitempty"`
	}{c, peer}); err != nil || buf.Len() > 4096 {
		return nil, ErrInvalid
	}
	return buf.Bytes(), nil
}

type grant struct {
	tokenID          string
	compact          []byte
	deadline, signed time.Time
}

// Session belongs exclusively to the foreground process. It never persists tokens.
// A write consumes the only generation before it leaves the process.
type Session struct {
	site      *Site
	dashboard bool
	// The foreground terminal chooses this reference before its request.
	// It identifies one Dashboard issuance; it is never an access credential.
	operation string
	peer      string
	client    *http.Client
	mu        sync.Mutex
	current   grant
	serial    uint64
	inflight  bool
	cancel    context.CancelFunc
}

func (s *Site) NewSession(peer string) (*Session, error) {
	if !jwt.ValidPeerSHA256(peer) {
		return nil, ErrInvalid
	}
	client, err := jwt.NewPortalTLSClient(s.Origin(), s.config.Identity.CAFile)
	if err != nil {
		return nil, ErrSite
	}
	return &Session{site: s, client: client, peer: peer}, nil
}

func (s *Session) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.serial++
	clear(s.current.compact)
	s.current = grant{}
	if s.cancel != nil {
		s.cancel()
	}
	s.client.CloseIdleConnections()
}

func (s *Session) Login(ctx context.Context, c Credentials) error {
	payload, err := c.encodeFor(s.peer, s.dashboard)
	if err != nil {
		return err
	}
	defer clear(payload)
	return s.write(ctx, "/session", payload)
}

func validDashboardOperation(raw string) bool {
	id, err := uuid.Parse(raw)
	return err == nil && id.String() == raw && id.Version() == 4 && id.Variant() == uuid.RFC4122
}

func (s *Session) Logout(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err := s.write(ctx, "/session/logout", nil)
	s.Close()
	return err
}

func (s *Session) Capability() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !time.Now().Before(s.current.deadline) || !time.Now().Before(s.current.signed) {
		return "", ErrStale
	}
	return string(s.current.compact), nil
}

func (s *Session) write(ctx context.Context, path string, body []byte) error {
	s.mu.Lock()
	if s.inflight {
		s.mu.Unlock()
		return ErrBusy
	}
	old := s.current
	started := time.Now()
	if path == "/session" && s.serial != 0 {
		s.mu.Unlock()
		return ErrStale
	}
	if path != "/session" && (!started.Before(old.deadline) || !started.Before(old.signed) || len(old.compact) == 0) {
		clear(s.current.compact)
		s.current = grant{}
		s.mu.Unlock()
		return ErrStale
	}
	limit := 15 * time.Second
	if path == "/session" && body != nil {
		limit = jwt.PasswordTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	s.serial++
	n := s.serial
	s.cancel = cancel
	s.inflight = true
	s.current = grant{}
	s.mu.Unlock()

	next, err := s.exchange(ctx, path, body, old, started)
	clear(old.compact)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cancel = nil
	s.inflight = false
	if n != s.serial || ctx.Err() != nil {
		clear(next.compact)
		return ErrUnknown
	}
	if err == nil {
		s.current = next
	}
	return err
}

const maxResponse = 24*1024 + 512

func (s *Session) exchange(ctx context.Context, path string, body []byte, old grant, started time.Time) (grant, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	origin := s.site.Origin()
	if s.dashboard {
		origin = s.site.config.Identity.DashboardOrigin
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, reader)
	if err != nil {
		return grant{}, ErrSite
	}
	req.GetBody = nil
	req.Close = true
	req.Header.Set("Origin", origin)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		if s.dashboard && path == "/session" {
			if !validDashboardOperation(s.operation) {
				return grant{}, ErrInvalid
			}
			req.Header.Set("X-NetBranch-Operation-ID", s.operation)
		}
	} else {
		req.Header.Set("Authorization", "Bearer "+string(old.compact))
	}
	resp, err := jwt.DoPortalRequest(s.client, req)
	if err != nil {
		return grant{}, ErrUnknown
	}
	defer resp.Body.Close()
	media, params, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8") || len(resp.Header.Values("Set-Cookie")) != 0 || resp.Header.Get("Location") != "" || resp.ContentLength > maxResponse {
		return grant{}, ErrUnknown
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	defer clear(b)
	if err != nil || len(b) > maxResponse {
		return grant{}, ErrUnknown
	}
	fields, err := decodeObject(b)
	defer clear(fields["access_token"])
	if err != nil {
		return grant{}, ErrUnknown
	}
	if resp.StatusCode != http.StatusOK {
		return grant{}, refusal(resp.StatusCode, fields)
	}
	if path == "/session/logout" {
		if len(fields) != 1 || string(fields["revoked"]) != "true" {
			return grant{}, ErrUnknown
		}
		return grant{}, nil
	}
	var raw, kind string
	var seconds int
	if len(fields) != 3 || json.Unmarshal(fields["access_token"], &raw) != nil || len(raw) == 0 || len(raw) > 7168 || json.Unmarshal(fields["token_type"], &kind) != nil || kind != "Bearer" || json.Unmarshal(fields["expires_in"], &seconds) != nil || seconds < 1 || seconds > 3600 {
		return grant{}, ErrUnknown
	}
	check := s.site.Verify
	if s.dashboard {
		check = s.site.VerifyDashboard
	}
	claims, err := check(ctx, raw)
	if err != nil || claims.PeerSHA256 != s.peer {
		// A 200 response can represent a committed issuance even when this
		// client cannot trust its contents. Do not equate local refusal with
		// proof that no generation was created. No bearer is retained.
		return grant{}, errors.Join(ErrIdentity, ErrUnknown)
	}
	// The signed lifetime starts at issuance, after password and factor
	// verification. A full-hour token signed several seconds into the
	// request must still be usable. Keep the local deadline anchored to
	// the start of the request, so that latency can only shorten it.
	remaining := min(time.Duration(seconds)*time.Second, claims.ExpiresAt.Sub(started))
	if remaining <= 0 || !time.Now().Before(started.Add(remaining)) || !time.Now().Before(claims.ExpiresAt) || claims.ExpiresAt.After(claims.IssuedAt.Add(time.Hour)) {
		return grant{}, errors.Join(ErrStale, ErrUnknown)
	}
	return grant{compact: []byte(raw), deadline: started.Add(remaining), signed: claims.ExpiresAt, tokenID: claims.TokenID}, nil
}

// Decode exactly one flat JSON object and reject duplicate keys before typing.
func decodeObject(b []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') || !utf8.Valid(b) {
		return nil, ErrInvalid
	}
	m := make(map[string]json.RawMessage)
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok || len(m) >= 3 || m[key] != nil {
			return nil, ErrInvalid
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, ErrInvalid
		}
		m[key] = value
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || !errors.Is(dec.Decode(new(any)), io.EOF) {
		return nil, ErrInvalid
	}
	return m, nil
}
func refusal(status int, m map[string]json.RawMessage) error {
	var code string
	if len(m) != 1 || json.Unmarshal(m["error"], &code) != nil {
		return ErrUnknown
	}
	switch status {
	case 400:
		return ErrInvalid
	case 401:
		switch code {
		case "mfa_required":
			return ErrFactorRequired
		case "mfa_invalid":
			return ErrFactorInvalid
		case "account_locked":
			return ErrLocked
		}
		return ErrRejected
	case 403:
		return ErrDenied
	case 406, 415:
		return ErrMedia
	case 423:
		return ErrLocked
	case 429:
		return ErrRate
	case 503:
		if code == "temporarily_unavailable" {
			return ErrOffline
		}
	}
	return ErrUnknown
}

// Enroll redeems a single peer-bound generation. On success, discard local
// credential state without retiring the generation that backs the active lease.
// On failure or uncertainty, request retirement and reconcile the journal.
func (s *Site) Enroll(ctx context.Context, credentials Credentials, peer string, submit func(context.Context, string) error) error {
	session, err := s.NewSession(peer)
	if err != nil {
		return err
	}
	defer session.Close()
	if err = session.Login(ctx, credentials); err != nil {
		return err
	}
	raw, err := session.Capability()
	if err == nil {
		bounded, cancel := context.WithDeadline(ctx, session.current.deadline)
		err = submit(s.OperationContext(bounded, session.current.signed), raw)
		cancel()
	}
	if err == nil {
		return nil
	}
	logout, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if session.Logout(logout) != nil {
		return errors.Join(err, errors.New("portal logout also unconfirmed, reconcile before signing in again"))
	}
	return err
}
