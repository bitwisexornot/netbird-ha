// transport.go|shared/auth/jwt/transport.go|rev 4.0.0

package jwt

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http"
	"net/url"
	"time"
)

// NewTLSClient pins one enrolled origin and its trust bundle. In particular
// the system roots, proxy environment and automatic redirect handling cannot
// change the destination or disclose credentials to another server.
func NewTLSClient(origin, caFile string) (*http.Client, error) {
	return newTLSClient(origin, caFile, 5*time.Second)
}

// NewPortalTLSClient permits the portal to finish its bounded password
// verification within the existing ten-second end-to-end exchange limit.
// The separate key publication client retains its shorter header budget.
func NewPortalTLSClient(origin, caFile string) (*http.Client, error) {
	return newTLSClient(origin, caFile, 10*time.Second)
}

func newTLSClient(origin, caFile string, headerLimit time.Duration) (*http.Client, error) {
	if !validOrigin(origin) {
		return nil, ErrProfile
	}
	u, _ := url.Parse(origin)
	roots, err := readRoots(caFile)
	if err != nil {
		return nil, ErrProfile
	}
	tr := &http.Transport{
		DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		TLSClientConfig: &tls.Config{
			RootCAs:    roots,
			ServerName: u.Hostname(),
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
		},
		TLSHandshakeTimeout:    3 * time.Second,
		ResponseHeaderTimeout:  headerLimit,
		MaxResponseHeaderBytes: 16 << 10,
		DisableCompression:     true,
		DisableKeepAlives:      true,
	}
	return &http.Client{
		Transport:     &originTransport{host: u.Host, transport: tr},
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

type originTransport struct {
	host      string
	transport *http.Transport
}

func (t *originTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != t.host || r.URL.User != nil ||
		r.URL.Opaque != "" || (r.Host != "" && r.Host != t.host) {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, ErrProfile
	}
	return t.transport.RoundTrip(r)
}

func readRoots(path string) (*x509.CertPool, error) {
	b, err := readProtected(path, 1<<20, 0022)
	if err != nil || len(bytes.TrimSpace(b)) == 0 {
		return nil, ErrProfile
	}
	roots := x509.NewCertPool()
	for len(b) > 0 {
		b = bytes.TrimSpace(b)
		if !bytes.HasPrefix(b, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, ErrProfile
		}
		block, rest := pem.Decode(b)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, ErrProfile
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA || !cert.BasicConstraintsValid {
			return nil, ErrProfile
		}
		roots.AddCert(cert)
		b = bytes.TrimSpace(rest)
	}
	return roots, nil
}
