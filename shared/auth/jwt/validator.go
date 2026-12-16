// validator.go|shared/auth/jwt/validator.go|rev 4.1.0

package jwt

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/bitwisexornot/netbranch/shared/auth"
)

const (
	maxCompactBytes = 7168
	failureCooldown = 5 * time.Second
	missCooldown    = 30 * time.Second
)

var (
	ErrToken = errors.New("invalid user access token")
	ErrClock = errors.New("identity verification clock is untrusted")
)

// Verifier is bound to one enrolled trust profile. Only the writer slot can
// update snapshots. Signature checks run concurrently against immutable keys.
type Verifier struct {
	profile    Profile
	client     *http.Client
	epochs     EpochStore
	now        func() time.Time
	generation atomic.Uint64
	slot       chan struct{}

	// Guarded by slot. No token-supplied string is cached.
	current     *snapshot
	anchor      time.Time
	lastAttempt time.Time
	lastMiss    time.Time
	lastErr     error
}

func NewVerifier(profile Profile, epochs EpochStore) (*Verifier, error) {
	if epochs == nil || profile.Validate() != nil {
		return nil, ErrProfile
	}
	client, err := NewTLSClient(strings.TrimSuffix(profile.JWKSURL, jwksPath), profile.CAFile)
	if err != nil {
		return nil, err
	}
	return &Verifier{
		profile: profile, client: client, epochs: epochs, now: time.Now,
		anchor: time.Now(), slot: make(chan struct{}, 1),
	}, nil
}

// Refresh is the explicit startup/readiness check. It never reports success
// on a failed fetch even while an older snapshot is within its freshness limit.
func (v *Verifier) Refresh(ctx context.Context) error {
	_, err := v.lookup(ctx, "")
	return err
}

// Verify accepts only a compact access token. HTTP and RPC callers must first
// enforce the route's credential framing and supply its fixed audience.
func (v *Verifier) Verify(ctx context.Context, compact, audience string) (auth.UserAuth, *jwt.Token, error) {
	if audience != DashboardAudience && audience != CLIAudience {
		return auth.UserAuth{}, nil, ErrToken
	}
	return v.verify(ctx, compact, audience)
}

// VerifyResource is only for a fixed audience selected by an enrolled API gateway.
// Keep this entry point independent from peer enrollment and Dashboard acceptance.
func (v *Verifier) VerifyResource(ctx context.Context, compact, audience string) (auth.UserAuth, error) {
	if !ValidResourceAudience(audience) || !ValidPairedIssuer(v.profile.Issuer) {
		return auth.UserAuth{}, ErrToken
	}
	user, _, err := v.verify(ctx, compact, audience)
	if err != nil {
		return auth.UserAuth{}, err
	}
	if user.ExpiresAt.Sub(user.IssuedAt) > 120*time.Second {
		return auth.UserAuth{}, ErrToken
	}
	return user, nil
}

func (v *Verifier) verify(ctx context.Context, compact, audience string) (auth.UserAuth, *jwt.Token, error) {
	kid, ok := inspectCompact(compact)
	if !ok {
		return auth.UserAuth{}, nil, ErrToken
	}
	s, err := v.lookup(ctx, kid)
	if err != nil {
		return auth.UserAuth{}, nil, err
	}
	return v.verifySnapshot(ctx, compact, audience, kid, s)
}

// VerifySSH authenticates only ordinary Dashboard access tokens. It never
// contacts the issuer on a password attempt, even for a key miss. The server
// must explicitly refresh the snapshot before binding and on its own timer.
func (v *Verifier) VerifySSH(ctx context.Context, compact string) (auth.UserAuth, error) {
	kid, ok := inspectCompact(compact)
	if !ok || !v.lock(ctx) {
		return auth.UserAuth{}, ErrToken
	}
	now := v.now()
	if !v.trustedClock(now) || !v.fresh(now) || v.lastErr != nil || v.current.keys[kid] == nil {
		v.unlock()
		return auth.UserAuth{}, ErrUnavailable
	}
	s := v.current
	v.unlock()
	claims, _, err := v.verifySnapshot(ctx, compact, DashboardAudience, kid, s)
	if err != nil || claims.MCPStopSHA256 != "" || claims.PeerSHA256 != "" || v.now().Sub(claims.IssuedAt) > 10*time.Minute {
		return auth.UserAuth{}, ErrToken
	}
	return claims, nil
}

func (v *Verifier) verifySnapshot(ctx context.Context, compact, audience, kid string, s *snapshot) (auth.UserAuth, *jwt.Token, error) {
	token, err := jwt.Parse(compact, func(t *jwt.Token) (any, error) {
		if t.Method != jwt.SigningMethodES256 || t.Header["kid"] != kid {
			return nil, ErrToken
		}
		return s.keys[kid], nil
	}, jwt.WithValidMethods([]string{"ES256"}), jwt.WithStrictDecoding(), jwt.WithJSONNumber(),
		jwt.WithIssuedAt(), jwt.WithExpirationRequired(), jwt.WithTimeFunc(v.now),
		jwt.WithIssuer(v.profile.Issuer), jwt.WithAudience(audience))
	if err != nil {
		return auth.UserAuth{}, nil, ErrToken
	}
	user, err := extract(token, v.profile.Issuer, audience, v.now())
	if err != nil {
		return auth.UserAuth{}, nil, err
	}
	// A different node may have advanced the shared epoch since our last
	// refresh. Fail closed on a partition, including on local cache hits.
	if err := v.epochs.AcceptEpoch(ctx, v.profile.Issuer, s.epoch, s.digest); err != nil {
		return auth.UserAuth{}, nil, ErrEpoch
	}
	if err := v.confirm(ctx, s, user); err != nil {
		return auth.UserAuth{}, nil, err
	}
	user.SigningKeyID = kid
	return user, token, nil
}

func inspectCompact(compact string) (string, bool) {
	if len(compact) > maxCompactBytes || strings.Count(compact, ".") != 2 {
		return "", false
	}
	h, rest, _ := strings.Cut(compact, ".")
	p, s, _ := strings.Cut(rest, ".")
	signature, ok := decodeSegment(s)
	if !ok || len(signature) != 64 {
		return "", false
	}
	raw, ok := decodeSegment(h)
	if !ok {
		return "", false
	}
	header, ok := strictObject(raw)
	kid, _ := header["kid"].(string)
	if !ok || len(header) != 3 || header["typ"] != "JWT" || header["alg"] != "ES256" || !label(kid, 128) {
		return "", false
	}
	payload, ok := decodeSegment(p)
	if !ok {
		return "", false
	}
	_, ok = strictObject(payload)
	return kid, ok
}

func (v *Verifier) lock(ctx context.Context) bool {
	select {
	case v.slot <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (v *Verifier) unlock() { <-v.slot }

// At startup TLS validation also depends on a synchronized system clock.
// Latch a step or backwards jump until an operator restores time and restarts.
func (v *Verifier) trustedClock(now time.Time) bool {
	elapsed := now.Sub(v.anchor)
	drift := now.Round(0).Sub(v.anchor.Round(0)) - elapsed
	if v.lastErr == ErrClock || now.Unix() <= 0 || elapsed < 0 ||
		drift > 2*time.Second || drift < -2*time.Second {
		v.current = nil
		v.lastErr = ErrClock
		return false
	}
	return true
}

func (v *Verifier) fresh(now time.Time) bool {
	return v.current != nil && now.Sub(v.current.fetched) >= 0 &&
		now.Sub(v.current.fetched) < time.Duration(v.profile.MaxStaleSeconds)*time.Second
}

// Empty kid means explicit refresh. One in-flight fetch covers all waiters.
// Unknown keys can trigger one extra fetch per cooldown, never a retry loop.
func (v *Verifier) lookup(ctx context.Context, kid string) (*snapshot, error) {
	generation := v.generation.Load()
	if !v.lock(ctx) {
		return nil, ErrUnavailable
	}
	defer v.unlock()
	now := v.now()
	if !v.trustedClock(now) {
		return nil, ErrClock
	}
	if ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	explicit := kid == ""
	due := v.current == nil || now.Sub(v.current.fetched) >= time.Duration(v.profile.RefreshSeconds)*time.Second
	miss := !explicit && v.current != nil && v.current.keys[kid] == nil
	force := miss && now.Sub(v.lastMiss) >= missCooldown
	cooling := v.lastErr != nil && now.Sub(v.lastAttempt) < failureCooldown

	if !cooling && generation == v.generation.Load() && (explicit || due || force) {
		next, err := v.fetch(ctx)
		if miss || !explicit && next != nil && next.keys[kid] == nil {
			v.lastMiss = now
		}
		if !v.trustedClock(v.now()) {
			return nil, ErrClock
		}
		if err == nil && v.now().Sub(next.fetched) >= time.Duration(v.profile.MaxStaleSeconds)*time.Second {
			err = ErrUnavailable
		}
		if err == nil && v.epochs.AcceptEpoch(ctx, v.profile.Issuer, next.epoch, next.digest) != nil {
			err = ErrEpoch
		}
		now = v.now()
		v.generation.Add(1)
		v.lastAttempt = now
		if !v.trustedClock(now) {
			return nil, ErrClock
		}
		v.lastErr = err
		switch err {
		case nil:
			v.current = next
		case ErrUnavailable:
			// Keep the original hard deadline, including on repeated failures.
		default:
			v.current = nil
			slog.ErrorContext(ctx, "User token admission suspended", "reason", err)
		}
	}
	if v.lastErr != nil && (explicit || v.lastErr != ErrUnavailable || !v.fresh(now)) {
		return nil, v.lastErr
	}
	if !v.fresh(now) {
		return nil, ErrUnavailable
	}
	if !explicit && v.current.keys[kid] == nil {
		return nil, ErrToken
	}
	return v.current, nil
}

func (v *Verifier) confirm(ctx context.Context, s *snapshot, user auth.UserAuth) error {
	if !v.lock(ctx) {
		return ErrUnavailable
	}
	defer v.unlock()
	now := v.now()
	if !v.trustedClock(now) {
		return ErrClock
	}
	if ctx.Err() != nil || !v.fresh(now) || v.current.epoch != s.epoch || v.current.digest != s.digest {
		return ErrUnavailable
	}
	if user.IssuedAt.After(now) || !user.ExpiresAt.After(now) {
		return ErrToken
	}
	return nil
}
