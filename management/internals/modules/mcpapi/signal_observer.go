// signal_observer.go|management/internals/modules/mcpapi/signal_observer.go|rev 4.1.0
package mcpapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
)

type signalArm struct {
	Address string `json:"address"`
	Leaf    string `json:"leafSHA256"`
}

type signalPair struct {
	Name string    `json:"serverName"`
	CA   string    `json:"caFile"`
	A    signalArm `json:"a"`
	B    signalArm `json:"b"`
}

// Only the enrolled DNS identity goes into SNI. No resolver, HTTP proxy,
// redirect, generic health path or operator-supplied query is involved.
func (a signalArm) valid() bool {
	ap, err := netip.ParseAddrPort(a.Address)
	return err == nil && ap.String() == a.Address && ap.Addr().Zone() == "" && !ap.Addr().Is4In6() && ap.Addr().IsPrivate() && ap.Port() != 0 && deployment.ValidHash(a.Leaf)
}

var signalDNS = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

func (p signalPair) probe(ctx context.Context, trust *x509.CertPool, a signalArm) int {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: trust, ServerName: p.Name,
		VerifyConnection: func(st tls.ConnectionState) error {
			if len(st.VerifiedChains) == 0 || len(st.PeerCertificates) == 0 || deployment.SHA(st.PeerCertificates[0].Raw) != a.Leaf {
				return errDenied
			}
			return nil
		}}
	tr := &http.Transport{TLSClientConfig: tlsConfig, DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 4096}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+a.Address+"/health/signal-ha", nil)
	if err != nil {
		return -1
	}
	req.Host = p.Name
	res, err := tr.RoundTrip(req)
	if err != nil {
		return -1
	}
	defer res.Body.Close()
	if res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Content-Encoding") != "" || len(res.TransferEncoding) != 0 || len(res.Trailer) != 0 {
		return -1
	}
	if b, e := io.ReadAll(io.LimitReader(res.Body, 1)); e != nil || len(b) > 0 {
		return -1
	}
	switch res.StatusCode {
	case http.StatusNoContent:
		return 1
	case http.StatusServiceUnavailable:
		return 0
	default:
		return -1
	}
}

// Both replicas must answer. A verified 503 means measured non-readiness.
// A connection failure or missing identity gives no measurement at all.
func signalReadiness(data []byte, now int64) sample {
	var p signalPair
	if len(data) > 4096 || transport.Decode(data, &p) != nil || len(p.Name) > 253 || !signalDNS.MatchString(p.Name) ||
		!p.A.valid() || !p.B.valid() || p.A.Leaf == p.B.Leaf || p.A.Address == p.B.Address {
		return sample{}
	}
	first, _ := netip.ParseAddrPort(p.A.Address)
	second, _ := netip.ParseAddrPort(p.B.Address)
	if first.Addr() == second.Addr() {
		return sample{}
	}
	raw, err := deployment.Read(p.CA)
	if err != nil || len(raw) > 16384 {
		return sample{}
	}
	block, tail := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(tail) != 0 || len(block.Headers) != 0 {
		return sample{}
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !ca.IsCA {
		return sample{}
	}
	trust := x509.NewCertPool()
	trust.AddCert(ca)
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	results := make(chan int, 2)
	for _, arm := range []signalArm{p.A, p.B} {
		go func() { results <- p.probe(ctx, trust, arm) }()
	}
	ready := 0
	for range 2 {
		select {
		case <-ctx.Done():
			return sample{}
		case r := <-results:
			if r < 0 {
				return sample{}
			}
			ready += r
		}
	}
	if ctx.Err() != nil {
		return sample{}
	}
	return sample{now, now + 3, map[string]json.RawMessage{"arms": json.RawMessage(strconv.Itoa(ready)), "ready": json.RawMessage(strconv.FormatBool(ready == 2))}}
}
