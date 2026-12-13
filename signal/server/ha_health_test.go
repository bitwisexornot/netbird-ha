// ha_health_test.go | signal/server/ha_health_test.go | rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStage06SignalReadiness(t *testing.T) {
	srv := &Server{}
	fallback := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})
	for _, tc := range []struct {
		method, path string
		ha           bool
		want         int
	}{
		{http.MethodGet, "/health/signal", false, http.StatusNoContent},
		{http.MethodHead, "/health/signal", true, http.StatusNoContent},
		{http.MethodPost, "/health/signal", false, http.StatusMethodNotAllowed},
		{http.MethodGet, "/health/signal-ha", false, http.StatusNotFound},
		{http.MethodGet, "/health/signal-ha", true, http.StatusServiceUnavailable},
		{http.MethodGet, "/unrelated", false, http.StatusTeapot},
	} {
		w := httptest.NewRecorder()
		srv.WithHAReadiness(fallback, tc.ha).ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		require.Equal(t, tc.want, w.Code, "%s %s", tc.method, tc.path)
	}
}
