// exit_test.go|client/ssh/proxy/exit_test.go|rev 4.1.0
package proxy

import (
	"context"
	"io"
	"testing"

	"github.com/gliderlabs/ssh"
	cryptossh "golang.org/x/crypto/ssh"
)

type exitRecorder struct {
	ssh.Session
	code int
}

func (s *exitRecorder) Exit(code int) error {
	s.code = code
	return nil
}

func TestProxyMissingExitStatus(t *testing.T) {
	for _, err := range []error{io.ErrUnexpectedEOF, &cryptossh.ExitMissingError{}, context.Canceled} {
		s := &exitRecorder{}
		(&SSHProxy{}).handleProxyExitCode(s, err)
		if s.code != 255 {
			t.Fatalf("lost transport reported status %d for %T", s.code, err)
		}
	}
}
