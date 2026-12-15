// session.go | client/internal/portal/session.go | rev 1.0.0
package portal

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/netbirdio/netbird/shared/auth/jwt"
)

type Failure string

func (e Failure) Error() string { return string(e) }

const (
	ErrRejected       Failure = "invalid credentials"
	ErrFactorRequired Failure = "a current second factor is required"
	ErrFactorInvalid  Failure = "second factor rejected"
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

func (c Credentials) encode() ([]byte, error) {
	if len(c.Username) == 0 || len(c.Username) > 256 || len(c.Password) == 0 || len(c.Password) > 1024 || len(c.TOTP) > 10 || !utf8.ValidString(c.Username) || !utf8.ValidString(c.Password) {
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
	if err := enc.Encode(c); err != nil || buf.Len() > 4096 {
		return nil, ErrInvalid
	}
	return buf.Bytes(), nil
}

type grant struct {
	compact, id                   string
	deadline, wall, renew, signed time.Time
}

// Session belongs exclusively to the foreground process. It never persists tokens.
// A write consumes the only generation before it leaves the process.
type Session struct {
	site     *Site
	client   *http.Client
	mu       sync.Mutex
	current  grant
	serial   uint64
	inflight bool
	cancel   context.CancelFunc
}

func (s *Site) NewSession() (*Session, error) {
	client, err := jwt.NewTLSClient(s.Origin(), s.config.Identity.CAFile)
	if err != nil {
		return nil, ErrSite
	}
	return &Session{site: s, client: client}, nil
}

func (s *Session) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.serial++
	s.current = grant{}
	if s.cancel != nil {
		s.cancel()
	}
	s.client.CloseIdleConnections()
}

func (s *Session) Login(ctx context.Context, c Credentials) error {
	payload, err := c.encode()
	if err != nil {
		return err
	}
	defer clear(payload)
	return s.write(ctx, "/session", payload)
}

func (s *Session) Rotate(ctx context.Context) error { return s.write(ctx, "/session/token", nil) }
func (s *Session) Logout(ctx context.Context) error {
	err := s.write(ctx, "/session/logout", nil)
	s.Close()
	return err
}

// RenewalTime lets a long-running foreground owner schedule a single rotation.
// One-shot enrollment clients instead revoke the portal session immediately.
func (s *Session) RenewalTime() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current.renew
}
func (s *Session) Capability() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !time.Now().Before(s.current.deadline) {
		return "", ErrStale
	}
	return s.current.compact, nil
}

func (s *Session) write(ctx context.Context, path string, body []byte) error {
	s.mu.Lock()
	if s.inflight {
		s.mu.Unlock()
		return ErrBusy
	}
	old := s.current
	started := time.Now()
	if path == "/session" && started.Before(old.deadline) {
		s.mu.Unlock()
		return ErrBusy
	}
	if path != "/session" && (!started.Before(old.deadline) || old.compact == "") {
		s.current = grant{}
		s.mu.Unlock()
		return ErrStale
	}
	if path == "/session" {
		old = grant{wall: started.Add(time.Hour)}
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	s.serial++
	n := s.serial
	s.cancel = cancel
	s.inflight = true
	s.current = grant{}
	s.mu.Unlock()

	next, err := s.exchange(ctx, path, body, old, started)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cancel = nil
	s.inflight = false
	if n != s.serial || ctx.Err() != nil {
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
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.site.Origin()+path, reader)
	if err != nil {
		return grant{}, ErrSite
	}
	req.GetBody = nil
	req.Close = true
	req.Header.Set("Origin", s.site.Origin())
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	} else {
		req.Header.Set("Authorization", "Bearer "+old.compact)
	}
	resp, err := s.client.Do(req)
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
	if len(fields) != 3 || json.Unmarshal(fields["access_token"], &raw) != nil || len(raw) == 0 || len(raw) > 24*1024 || json.Unmarshal(fields["token_type"], &kind) != nil || kind != "Bearer" || json.Unmarshal(fields["expires_in"], &seconds) != nil || seconds < 1 || seconds > 3600 {
		return grant{}, ErrUnknown
	}
	claims, err := s.site.Verify(ctx, raw)
	if err != nil || claims.TokenID == old.id {
		return grant{}, ErrIdentity
	}
	deadline := started.Add(time.Duration(seconds) * time.Second)
	// Anchor the signed deadline to a local monotonic time as well.
	for _, bound := range []time.Time{started.Add(claims.ExpiresAt.Sub(started)), old.wall} {
		if bound.Before(deadline) {
			deadline = bound
		}
	}
	if !time.Now().Before(deadline) || claims.ExpiresAt.After(old.wall.Add(time.Second)) {
		return grant{}, ErrStale
	}
	next := grant{compact: raw, id: claims.TokenID, deadline: deadline, wall: old.wall, signed: claims.ExpiresAt}
	if d := time.Until(deadline); d >= 15*time.Second && old.wall.Sub(deadline) > 5*time.Second {
		if n, err := rand.Int(rand.Reader, big.NewInt(11)); err == nil {
			next.renew = deadline.Add(-d * time.Duration(15+n.Int64()) / 100)
		}
	}
	return next, nil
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

// Enroll submits one verified capability and immediately requests portal logout.
// Remote logout never substitutes for withdrawing the independent peer lease.
func (s *Site) Enroll(ctx context.Context, credentials Credentials, submit func(context.Context, string) error) error {
	session, err := s.NewSession()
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
	logout, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if session.Logout(logout) != nil {
		return errors.Join(err, errors.New("portal logout unconfirmed, reconcile before signing in again"))
	}
	return err
}
