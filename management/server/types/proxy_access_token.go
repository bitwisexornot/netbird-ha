package types

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"hash/crc32"
	"strings"
	"time"

	b "github.com/hashicorp/go-secure-stdlib/base62"
	"github.com/rs/xid"

	"github.com/bitwisexornot/netbranch/base62"
	"github.com/bitwisexornot/netbranch/management/server/util"
)

const (
	// ProxyTokenPrefix is the globally used prefix for proxy access tokens
	ProxyTokenPrefix = "nbx_"
	// ProxyTokenSecretLength is the number of characters used for the secret
	ProxyTokenSecretLength = 30
	// ProxyTokenChecksumLength is the number of characters used for the encoded checksum
	ProxyTokenChecksumLength = 6
	// ProxyTokenLength is the total number of characters used for the token
	ProxyTokenLength = 40

	// legacyProxyTokenFormatKey is the public checksum constant from the old
	// fork. It identifies the encoding and grants no authorization.
	legacyProxyTokenFormatKey = "netbranch-proxy-token-checksum-secret-v1"
)

// HashedProxyToken is a SHA-256 hash of a plain proxy token, base64-encoded.
type HashedProxyToken string

// PlainProxyToken is the raw token string displayed once at creation time.
type PlainProxyToken string

// ProxyAccessToken holds information about a proxy access token including a hashed version for verification
type ProxyAccessToken struct {
	ID          string `gorm:"primaryKey"`
	Name        string
	HashedToken HashedProxyToken `gorm:"type:varchar(255);uniqueIndex"`
	// AccountID is nil for management-wide tokens, set for account-scoped tokens
	AccountID *string `gorm:"index"`
	ExpiresAt *time.Time
	CreatedBy string
	CreatedAt time.Time
	LastUsed  *time.Time
	Revoked   bool
}

// IsExpired returns true if the token has expired
func (t *ProxyAccessToken) IsExpired() bool {
	if t.ExpiresAt == nil {
		return false
	}
	return !time.Now().Before(*t.ExpiresAt)
}

// IsValid returns true if the token is not revoked and not expired
func (t *ProxyAccessToken) IsValid() bool {
	return t != nil && !t.Revoked && !t.IsExpired()
}

// ProxyAccessTokenGenerated holds the new token and the plain text version
type ProxyAccessTokenGenerated struct {
	PlainToken PlainProxyToken
	ProxyAccessToken
}

// CreateNewProxyAccessToken generates a new proxy access token.
// Returns the token with hashed value stored and plain token for one-time display.
func CreateNewProxyAccessToken(name string, expiresIn time.Duration, accountID *string, createdBy string) (*ProxyAccessTokenGenerated, error) {
	if expiresIn < 0 {
		return nil, fmt.Errorf("token expiration must be non-negative")
	}
	hashedToken, plainToken, err := GenerateProxyToken()
	if err != nil {
		return nil, err
	}

	currentTime := time.Now().UTC()
	var expiresAt *time.Time
	if expiresIn > 0 {
		expiresAt = util.ToPtr(currentTime.Add(expiresIn))
	}

	return &ProxyAccessTokenGenerated{
		ProxyAccessToken: ProxyAccessToken{
			ID:          xid.New().String(),
			Name:        name,
			HashedToken: hashedToken,
			AccountID:   accountID,
			ExpiresAt:   expiresAt,
			CreatedBy:   createdBy,
			CreatedAt:   currentTime,
			Revoked:     false,
		},
		PlainToken: plainToken,
	}, nil
}

// GenerateProxyToken generates a new random proxy token, returning its SHA-256
// hash (for storage) and the one-time plaintext. Exported so external modules
// can mint tokens in the canonical proxy-token format.
func GenerateProxyToken() (HashedProxyToken, PlainProxyToken, error) {
	secret, err := b.Random(ProxyTokenSecretLength)
	if err != nil {
		return "", "", err
	}

	plainToken := PlainProxyToken(ProxyTokenPrefix + secret + proxyTokenChecksum(crc32.ChecksumIEEE([]byte(secret))))
	return plainToken.Hash(), plainToken, nil
}

// Hash returns the SHA-256 hash of the plain token, base64-encoded.
func (t PlainProxyToken) Hash() HashedProxyToken {
	h := sha256.Sum256([]byte(t))
	return HashedProxyToken(base64.StdEncoding.EncodeToString(h[:]))
}

// Validate accepts the canonical format and the previous fork's checksum.
// Authentication still requires an exact Hash match for the unmodified token.
func (t PlainProxyToken) Validate() error {
	if !strings.HasPrefix(string(t), ProxyTokenPrefix) {
		return fmt.Errorf("invalid token prefix")
	}

	if len(t) != ProxyTokenLength {
		return fmt.Errorf("invalid token length")
	}

	secret := t[len(ProxyTokenPrefix) : len(t)-ProxyTokenChecksumLength]
	checksumStr := t[len(t)-ProxyTokenChecksumLength:]
	for i := range len(secret) {
		c := secret[i]
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
			return fmt.Errorf("invalid token alphabet")
		}
	}

	if string(checksumStr) != proxyTokenChecksum(crc32.ChecksumIEEE([]byte(secret))) &&
		string(checksumStr) != legacyProxyTokenChecksum(string(secret)) {
		return fmt.Errorf("invalid token checksum")
	}

	return nil
}

func proxyTokenChecksum(checksum uint32) string {
	return fmt.Sprintf("%0*s", ProxyTokenChecksumLength, base62.Encode(checksum))
}

func legacyProxyTokenChecksum(secret string) string {
	mac := hmac.New(sha256.New, []byte(legacyProxyTokenFormatKey))
	_, _ = mac.Write([]byte(secret))
	sum := mac.Sum(nil)
	var checksum uint32
	for _, part := range sum[:ProxyTokenChecksumLength] {
		checksum = checksum*31 + uint32(part)
	}
	return proxyTokenChecksum(checksum)
}
