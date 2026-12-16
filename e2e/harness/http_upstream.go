//go:build e2e && linux

package harness

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// httpUpstreamNginxConf returns request details from a plain HTTP upstream and
// writes every request URI to an unbuffered file. Tests use unique path markers
// to distinguish requests that reached the upstream from proxy-generated
// responses with the same status.
const httpUpstreamNginxConf = `pid /tmp/nginx.pid;
worker_processes 1;
events {}
http {
  log_format e2e escape=json '{"uri":"$request_uri"}';
  access_log /tmp/e2e-access.log e2e;

  server {
    listen 8080;
    location / {
      default_type application/json;
      return 200 '{"source":"netbranch-e2e-http-upstream","path":"$uri","request_uri":"$request_uri","configured_auth":"$http_x_e2e_proxy_key","authorization":"$http_authorization","cookie":"$http_cookie","netbranch_user":"$http_x_netbranch_user","netbranch_groups":"$http_x_netbranch_groups"}';
    }
  }
}
`

// HTTPUpstream is a plain HTTP server on the combined server's network. It
// reflects selected request properties and records request URIs for tests that
// need to distinguish proxy responses from upstream responses.
type HTTPUpstream struct {
	*nginxFixture
	directAddress string
	syncSequence  atomic.Uint64
	URL           string
}

func StartHTTPUpstream(ctx context.Context, c *Combined) (*HTTPUpstream, error) {
	workDir, err := os.MkdirTemp("", "nb-e2e-http-upstream-*")
	if err != nil {
		return nil, err
	}
	fixture, err := startNginx(ctx, c, workDir, httpUpstreamNginxConf, "8080")
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(fixture.ns.ip, "8080")
	return &HTTPUpstream{nginxFixture: fixture, directAddress: addr, URL: "http://" + addr}, nil
}

// Synchronize waits until the upstream has finalized all requests received
// before a direct barrier request. The fixture runs one nginx worker and writes
// access logs without buffering, so observing the barrier in the file proves
// any earlier proxied request has also been recorded.
func (u *HTTPUpstream) Synchronize(ctx context.Context) error {
	marker := fmt.Sprintf("__e2e_upstream_barrier_%d__", u.syncSequence.Add(1))
	requestURL := (&url.URL{
		Scheme: "http",
		Host:   u.directAddress,
		Path:   "/" + marker,
	}).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return fmt.Errorf("create HTTP upstream barrier request: %w", err)
	}
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("send HTTP upstream barrier request: %w", err)
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return fmt.Errorf("read HTTP upstream barrier response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP upstream barrier returned status %d", resp.StatusCode)
	}

	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		count, err := u.RequestCount(waitCtx, marker)
		if err != nil {
			return err
		}
		switch {
		case count == 1:
			return nil
		case count > 1:
			return fmt.Errorf("HTTP upstream recorded barrier %q %d times", marker, count)
		}

		select {
		case <-waitCtx.Done():
			return fmt.Errorf("wait for HTTP upstream barrier: %w", waitCtx.Err())
		case <-ticker.C:
		}
	}
}

// RequestCount returns the number of recorded request URIs containing marker.
func (u *HTTPUpstream) RequestCount(ctx context.Context, marker string) (int, error) {
	if marker == "" {
		return 0, fmt.Errorf("request marker is empty")
	}

	if err := ctx.Err(); err != nil {
		return 0, err
	}
	reader, err := os.Open(filepath.Join(u.dir, "access.log"))
	if err != nil {
		return 0, fmt.Errorf("read HTTP upstream access log: %w", err)
	}
	defer reader.Close()

	count := 0
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		var entry struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			return 0, fmt.Errorf("decode HTTP upstream access log: %w", err)
		}
		if strings.Contains(entry.URI, marker) {
			count++
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, fmt.Errorf("scan HTTP upstream access log: %w", err)
	}
	return count, nil
}
