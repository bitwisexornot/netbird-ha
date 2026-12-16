// readiness_test.go|relay/healthcheck/readiness_test.go|rev 0.85.1

package healthcheck

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bitwisexornot/netbranch/relay/protocol"
	"github.com/bitwisexornot/netbranch/relay/server/listener/quic"
	"github.com/bitwisexornot/netbranch/relay/server/listener/ws"
)

type readinessListeners []protocol.Protocol

func (n readinessListeners) ListenerProtocols() []protocol.Protocol { return n }
func (readinessListeners) InstanceURL() url.URL {
	panic("readiness must not route through the public address")
}

func TestWebSocketReadiness(t *testing.T) {
	for _, tc := range []struct {
		name string
		list readinessListeners
		code int
	}{
		{"starting", nil, http.StatusServiceUnavailable},
		{"QUIC only", readinessListeners{quic.Proto}, http.StatusServiceUnavailable},
		{"websocket bound", readinessListeners{ws.Proto}, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := NewServer(Config{ServiceChecker: tc.list})
			require.NoError(t, err)
			reply := httptest.NewRecorder()
			s.httpServer.Handler.ServeHTTP(reply, httptest.NewRequest(http.MethodGet, "/ready", nil))
			require.Equal(t, tc.code, reply.Code)
		})
	}
}
