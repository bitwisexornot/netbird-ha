// auth.go | client/link/auth.go | rev 1.0.0
package link

import (
	"context"
	"errors"
)

// credentials carries exactly one proof of identity to the embedded client.
type credentials struct {
	setupKey string
	jwtToken string
}

// Link has no approved interactive audience. Refuse implicit enrollment.
func resolveCredentials(ctx context.Context, cfg *Config) (credentials, error) {
	if err := ctx.Err(); err != nil {
		return credentials{}, err
	}
	return credentials{}, errors.New("link enrollment is unavailable in this user-only build")
}
