// listener.go|management/internals/modules/mcpapi/listener.go|rev 3.0.0
package mcpapi

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net/http"
	"net/netip"
	"time"

	"github.com/netbirdio/netbird/management/server/issuerstate/transport"
)

type Config struct {
	Version          int    `json:"version"`
	ListenAddress    string `json:"listenAddress"`
	CertFile         string `json:"certFile"`
	KeyFile          string `json:"keyFile"`
	ClientCAFile     string `json:"clientCAFile"`
	TrustFile        string `json:"trustFile"`
	ObservationsFile string `json:"observationsFile,omitempty"`
}

func Load(path string) (Config, error) {
	var c Config
	raw, e := transport.ReadFile(path, true)
	if e != nil || len(raw) > 16384 || transport.Decode(raw, &c) != nil || c.Version != 1 || c.TrustFile == "" {
		return Config{}, errors.New("invalid protected MCP listener profile")
	}
	addr, e := netip.ParseAddrPort(c.ListenAddress)
	if e != nil || addr.Port() == 0 || addr.String() != c.ListenAddress || addr.Addr().Zone() != "" || addr.Addr().Is4In6() || (!addr.Addr().IsLoopback() && !addr.Addr().IsPrivate()) {
		return Config{}, errors.New("MCP requires a specific private or loopback address and port")
	}
	return c, nil
}

// HTTPServer runs on a dedicated socket. Never route through a TLS terminator.
func (c Config) HTTPServer(handler http.Handler) (*http.Server, error) {
	ca, e := transport.ReadFile(c.ClientCAFile, true)
	pool := x509.NewCertPool()
	if e != nil || !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid MCP trust anchor")
	}
	leaf, err1 := transport.ReadFile(c.CertFile, true)
	key, err2 := transport.ReadFile(c.KeyFile, true)
	defer clear(key)
	pair, e := tls.X509KeyPair(leaf, key)
	if err1 != nil || err2 != nil || e != nil || pair.Leaf == nil || time.Now().Before(pair.Leaf.NotBefore) || !time.Now().Before(pair.Leaf.NotAfter) || pair.Leaf.IsCA {
		return nil, errors.New("invalid MCP server identity")
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, SessionTicketsDisabled: true}
	srv := &http.Server{
		Addr: c.ListenAddress, TLSConfig: tc, Handler: handler,
		ReadTimeout: 5 * time.Second, ReadHeaderTimeout: 3 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	// One request per authenticated TLS connection. Never pool connections
	// across callers or allow the client certificate to outlive validation.
	srv.SetKeepAlivesEnabled(false)
	srv.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	return srv, nil
}
