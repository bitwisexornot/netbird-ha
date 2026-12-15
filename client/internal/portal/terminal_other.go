// terminal_other.go|client/internal/portal/terminal_other.go|rev 2.0.0
//go:build !linux || android

package portal

import (
	"context"
	"os"

	"golang.org/x/term"
)

func ReadHidden(ctx context.Context, input *os.File) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	type answer struct {
		b   []byte
		err error
	}
	fd := int(input.Fd())
	done := make(chan answer)
	go func() {
		b, err := term.ReadPassword(fd)
		select {
		case done <- answer{b, err}:
		case <-ctx.Done():
			clear(b)
		}
	}()
	select {
	case result := <-done:
		return result.b, result.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
