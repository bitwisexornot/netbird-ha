// detection_test.go|client/ssh/detection/detection_test.go|rev 4.1.0
package detection

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type advertised string

func (a advertised) DialContext(context.Context, string, string) (net.Conn, error) {
	r, w := net.Pipe()
	go func() {
		defer w.Close()
		_, _ = io.WriteString(w, string(a)+"\r\n")
	}()
	return r, nil
}

func TestDashboardRequired(t *testing.T) {
	prefix := "SSH-2.0-" + ServerIdentifier + "-4.1.0"
	for _, tc := range []struct {
		banner string
		want   ServerType
	}{
		{prefix + " " + JWTRequiredMarker, ServerTypeNetBranchJWT},
		{"SSH-2.0-OpenSSH_10.0", ServerTypeRegular},
		{prefix, ""},
		{prefix + " " + JWTRequiredMarker + "-optional", ""},
		{prefix + strings.Repeat("-", 256), ""},
		{"invalid", ""},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		got, err := DetectSSHServerType(ctx, advertised(tc.banner), "server.example", 22)
		cancel()
		if tc.want == "" {
			if err == nil {
				t.Error("unexpected detection fallback")
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("got %q, %v; expected %q", got, err, tc.want)
		}
	}
}
