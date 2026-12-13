// ha_health.go | signal/server/ha_health.go | rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package server

import "net/http"

// WithHAReadiness adds the cross-instance status to the primary Signal HTTP
// handler. The normal Signal RPC and proxy paths continue to work independently.
func (s *Server) WithHAReadiness(next http.Handler, enabled bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health/signal-ha" {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if !enabled {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if !s.HAReady() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}
