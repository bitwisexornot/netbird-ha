// manager.go|management/server/auth/manager.go|rev 4.0.0

package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"hash/crc32"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/netbirdio/netbird/shared/auth"

	"github.com/netbirdio/netbird/base62"
	"github.com/netbirdio/netbird/management/server/authority"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	nbjwt "github.com/netbirdio/netbird/shared/auth/jwt"
)

var _ Manager = (*manager)(nil)

type Manager interface {
	ValidateAndParseToken(ctx context.Context, value string) (auth.UserAuth, *jwt.Token, error)
	EnsureUserAccessByJWTGroups(ctx context.Context, userAuth auth.UserAuth, token *jwt.Token) (auth.UserAuth, error)
	MarkPATUsed(ctx context.Context, tokenID string) error
	GetPATInfo(ctx context.Context, token string) (user *types.User, pat *types.PersonalAccessToken, domain string, category string, err error)
}

// PeerManager separates peer admission from Dashboard API authorization.
type PeerManager interface {
	Manager
	Authority() *authority.Store
	ValidatePeerToken(context.Context, string, string) (auth.UserAuth, *jwt.Token, error)
}
type manager struct {
	store     store.Store
	validator *nbjwt.Verifier
	authority *authority.Store
}

func NewManager(ctx context.Context, st store.Store, profile nbjwt.Profile, deploymentFile ...string) (Manager, error) {
	if err := profile.Validate(); err != nil {
		return nil, err
	}
	sql, ok := st.(*store.SqlStore)
	if !ok || sql.GetDB().Dialector.Name() != "postgres" {
		return nil, fmt.Errorf("identity requires PostgreSQL")
	}
	bindings, err := authority.New(sql.GetDB(), profile.Tenant, profile.Issuer, time.Second*time.Duration(profile.PeerLeaseSeconds))
	if err != nil {
		return nil, err
	}
	if len(deploymentFile) > 0 && deploymentFile[0] != "" {
		if err = bindings.Enroll(deploymentFile[0], profile); err != nil {
			return nil, err
		}
	}
	// A new database may have no publication epoch. The reader needs a
	// verified minimum before it can make either stream current.
	if bindings.Version() == 1 {
		if err = bindings.Ready(ctx); err != nil {
			return nil, err
		}
	}
	verifier, err := nbjwt.NewVerifier(profile, bindings)
	if err != nil {
		return nil, err
	}
	if err = verifier.Refresh(ctx); err != nil {
		return nil, err
	}
	if bindings.Version() == 2 {
		if err = bindings.AwaitReady(ctx); err != nil {
			return nil, err
		}
	}
	return &manager{store: st, validator: verifier, authority: bindings}, nil
}
func (m *manager) Authority() *authority.Store { return m.authority }
func (m *manager) validate(ctx context.Context, value, route, peer string) (auth.UserAuth, *jwt.Token, error) {
	u, t, err := m.validator.Verify(ctx, value, route)
	if err != nil {
		return auth.UserAuth{}, nil, err
	}
	if route == nbjwt.CLIAudience {
		digest, e := nbjwt.PeerSHA256(peer)
		if e != nil || digest != u.PeerSHA256 {
			return auth.UserAuth{}, nil, authority.ErrDenied
		}
	}
	waited, err := m.authority.AwaitPublication(ctx, u)
	if err != nil {
		return auth.UserAuth{}, nil, err
	}
	if waited {
		u, t, err = m.validator.Verify(ctx, value, route)
		if err != nil {
			return auth.UserAuth{}, nil, err
		}
	}
	u, err = m.authority.Resolve(ctx, u)
	return u, t, err
}
func (m *manager) ValidatePeerToken(ctx context.Context, value, peer string) (auth.UserAuth, *jwt.Token, error) {
	return m.validate(ctx, value, nbjwt.CLIAudience, peer)
}
func (m *manager) ValidateAndParseToken(ctx context.Context, value string) (auth.UserAuth, *jwt.Token, error) {
	return m.validate(ctx, value, nbjwt.DashboardAudience, "")
}
func (m *manager) EnsureUserAccessByJWTGroups(ctx context.Context, u auth.UserAuth, token *jwt.Token) (auth.UserAuth, error) {
	// Resolve enforces the local group policy before any handler receives the principal.
	if token == nil || !token.Valid || u.Subject == "" || u.UserId == "" || u.AccountId == "" || u.IsPAT || !time.Now().Before(u.ExpiresAt) {
		return auth.UserAuth{}, fmt.Errorf("unresolved principal")
	}
	return u, nil
}

// MarkPATUsed marks a personal access token as used
func (am *manager) MarkPATUsed(ctx context.Context, tokenID string) error {
	return am.store.MarkPATUsed(ctx, tokenID)
}

// GetPATInfo retrieves user, personal access token, domain, and category details from a personal access token.
func (am *manager) GetPATInfo(ctx context.Context, token string) (user *types.User, pat *types.PersonalAccessToken, domain string, category string, err error) {
	user, pat, err = am.extractPATFromToken(ctx, token)
	if err != nil {
		return nil, nil, "", "", err
	}

	domain, category, err = am.store.GetAccountDomainAndCategory(ctx, store.LockingStrengthNone, user.AccountID)
	if err != nil {
		return nil, nil, "", "", err
	}

	return user, pat, domain, category, nil
}

// extractPATFromToken validates the token structure and retrieves associated User and PAT.
func (am *manager) extractPATFromToken(ctx context.Context, token string) (*types.User, *types.PersonalAccessToken, error) {
	if len(token) != types.PATLength {
		return nil, nil, fmt.Errorf("PAT has incorrect length")
	}

	prefix := token[:len(types.PATPrefix)]
	if prefix != types.PATPrefix {
		return nil, nil, fmt.Errorf("PAT has wrong prefix")
	}
	secret := token[len(types.PATPrefix) : len(types.PATPrefix)+types.PATSecretLength]
	encodedChecksum := token[len(types.PATPrefix)+types.PATSecretLength : len(types.PATPrefix)+types.PATSecretLength+types.PATChecksumLength]

	verificationChecksum, err := base62.Decode(encodedChecksum)
	if err != nil {
		return nil, nil, fmt.Errorf("PAT checksum decoding failed: %w", err)
	}

	secretChecksum := crc32.ChecksumIEEE([]byte(secret))
	if secretChecksum != verificationChecksum {
		return nil, nil, fmt.Errorf("PAT checksum does not match")
	}

	hashedToken := sha256.Sum256([]byte(token))
	encodedHashedToken := base64.StdEncoding.EncodeToString(hashedToken[:])

	var user *types.User
	var pat *types.PersonalAccessToken

	err = am.store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		pat, err = transaction.GetPATByHashedToken(ctx, store.LockingStrengthNone, encodedHashedToken)
		if err != nil {
			return err
		}

		user, err = transaction.GetUserByPATID(ctx, store.LockingStrengthNone, pat.ID)
		return err
	})
	if err != nil {
		return nil, nil, err
	}

	return user, pat, nil
}
