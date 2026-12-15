// input_other.go | client/internal/portal/input_other.go | rev 1.0.0
//go:build !linux && !windows

package portal

import (
	"context"
	"errors"
)

func Desktop(context.Context, string, string) (Credentials, error) {
	return Credentials{}, errors.New("native desktop enrollment is unavailable on this platform")
}
