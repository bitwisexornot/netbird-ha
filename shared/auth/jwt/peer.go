// peer.go | shared/auth/jwt/peer.go | rev 4.0.0
package jwt

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

// PeerSHA256 binds a CLI generation to the canonically encoded WireGuard
// peer key proven in the encrypted Management request. The digest is also
// used in the independently authenticated withdrawal stream.
func PeerSHA256(public string) (string, error) {
	if len(public) != 44 {
		return "", ErrToken
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(public)
	if err != nil || len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != public || [32]byte(raw) == [32]byte{} {
		return "", ErrToken
	}
	sum := sha256.Sum256(append([]byte("netbird-ha/v1/resource-peer\x00"), raw...))
	return hex.EncodeToString(sum[:]), nil
}

// ValidPeerSHA256 accepts only a nonzero, lowercase SHA-256 digest.
func ValidPeerSHA256(value string) bool {
	if len(value) != 64 || value == strings.Repeat("0", 64) || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
