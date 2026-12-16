//go:build e2e && linux

package harness

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// AgentNetworkCluster is the proxy cluster the e2e provider bootstraps and
	// the proxy serves. It must equal the management's exposed domain
	// (combinedAlias) — the working manual setup uses one NETBRANCH_DOMAIN for
	// both. The agent-network endpoint is <subdomain>.<cluster>.
	AgentNetworkCluster = combinedAlias
)

// Proxy is a running agent-network gateway (netbranch proxy) container.
type Proxy struct {
	process      *nativeProcess
	namespace    *namespace
	binary       string
	env          map[string]string
	workDir      string
	httpsAddress string
	tlsRootCAs   *x509.CertPool
}

// StartProxy runs the staged proxy in a private guest namespace.
func StartProxy(ctx context.Context, c *Combined, proxyToken string, envOverrides ...map[string]string) (*Proxy, error) {
	staged, err := stage(ctx)
	if err != nil {
		return nil, err
	}
	binary, err := executable("proxy", staged.Proxy)
	if err != nil {
		return nil, err
	}
	workDir, err := os.MkdirTemp("", "nb-e2e-proxy-*")
	if err != nil {
		return nil, err
	}
	p := &Proxy{workDir: workDir, binary: binary, tlsRootCAs: x509.NewCertPool()}
	ok := false
	defer func() {
		if !ok {
			_ = p.Terminate(context.Background())
		}
	}()
	p.namespace, err = c.network.newPeer(ctx)
	if err != nil {
		return nil, err
	}
	if err := writeSelfSignedCert(workDir, []string{"*." + AgentNetworkCluster, AgentNetworkCluster}); err != nil {
		return nil, err
	}
	certPEM, err := os.ReadFile(p.CACertPath())
	if err != nil {
		return nil, err
	}
	if !p.tlsRootCAs.AppendCertsFromPEM(certPEM) {
		return nil, fmt.Errorf("parse proxy certificate")
	}
	p.httpsAddress = net.JoinHostPort(p.namespace.ip, "443")
	p.env = map[string]string{
		"NB_PROXY_TOKEN":                 proxyToken,
		"NB_PROXY_MANAGEMENT_ADDRESS":    c.exposedURL,
		"NB_PROXY_DOMAIN":                AgentNetworkCluster,
		"NB_PROXY_ADDRESS":               ":443",
		"NB_PROXY_CERTIFICATE_DIRECTORY": workDir,
		"NB_PROXY_GEO_DATA_DIR":          filepath.Join(workDir, "geolocation"),
		"NB_PROXY_DISABLE_GEOLOCATION":   "true",
		"NB_PROXY_HEALTH_ADDRESS":        ":8081",
		"NB_PROXY_PRIVATE":               "true",
		"NB_PROXY_ALLOW_INSECURE":        "true",
		"NB_RELAY_TRANSPORT":             "ws",
	}
	for _, override := range envOverrides {
		for key, val := range override {
			p.env[key] = val
		}
	}
	p.process, err = launch(workDir, p.namespace.command(binary), p.env)
	if err != nil {
		return nil, err
	}
	ready, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if err := p.process.ready(ready, "proxy mapping", func(context.Context) bool {
		return strings.Contains(p.process.logs(), "Initial mapping sync complete")
	}); err != nil {
		return nil, err
	}
	ok = true
	return p, nil
}

// HTTPSGet reaches a public service through the proxy's host-mapped HTTPS
// listener while retaining domain as the request Host and TLS server name.
// Connections are not reused so callers can observe mapping removal without
// an existing connection outliving the route.
func (p *Proxy) HTTPSGet(ctx context.Context, domain, path string, headers http.Header) (int, string, error) {
	requestURL := &url.URL{Scheme: "https", Host: domain, Path: path}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return 0, "", fmt.Errorf("create proxy request: %w", err)
	}
	req.Header = headers.Clone()

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", p.httpsAddress)
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    p.tlsRootCAs,
			ServerName: domain,
		},
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", fmt.Errorf("request public proxy service: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, "", fmt.Errorf("read public proxy response: %w", err)
	}
	return resp.StatusCode, string(body), nil
}

// ProxyDebugClient is one per-account embedded client the proxy runs, as the
// proxy's debug endpoint reports it.
type ProxyDebugClient struct {
	AccountID    string   `json:"account_id"`
	ServiceCount int      `json:"service_count"`
	ServiceKeys  []string `json:"service_keys"`
}

// DebugClients lists the per-account clients the proxy is running, through
// the proxy's own debug CLI inside the container. The proxy must be started
// with NB_PROXY_DEBUG_ENDPOINT=true.
func (p *Proxy) DebugClients(ctx context.Context) ([]ProxyDebugClient, error) {
	code, raw, err := execOutput(ctx, p.namespace.command(p.binary, "debug", "clients", "--json"), p.env)
	if err != nil {
		return nil, fmt.Errorf("exec debug clients: %w", err)
	}
	if code != 0 {
		return nil, fmt.Errorf("debug clients exited %d", code)
	}
	out := []byte(raw)
	start := bytes.IndexByte(out, '{')
	if start < 0 {
		return nil, fmt.Errorf("no JSON in debug clients output")
	}
	var resp struct {
		Clients []ProxyDebugClient `json:"clients"`
	}
	if err := json.NewDecoder(bytes.NewReader(out[start:])).Decode(&resp); err != nil {
		return nil, fmt.Errorf("decode debug clients output: %w", err)
	}
	return resp.Clients, nil
}

// CACertPath returns the host path of the self-signed certificate the proxy
// serves for the agent-network endpoint. A client that verifies TLS properly —
// nblink does, where the curl helpers pass -k — needs it in its trust store.
func (p *Proxy) CACertPath() string {
	return filepath.Join(p.workDir, "tls.crt")
}

func (p *Proxy) Logs(_ context.Context) string { return p.process.logs() }

func (p *Proxy) Terminate(ctx context.Context) error {
	return errors.Join(p.process.close(ctx), p.namespace.close(ctx), os.RemoveAll(p.workDir))
}
