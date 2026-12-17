// signal_observer.go|management/internals/modules/mcpapi/signal_observer.go|rev 4.2.0
package mcpapi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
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

// Use a single deadline-bound connection per fresh challenge. A Transport
// may keep dialing beyond a canceled request and can normalize invalid
// no-content responses. Neither behavior is appropriate for this witness.
func (p signalPair) probe(ctx context.Context, trust *x509.CertPool, a signalArm, label string, start time.Time) (result int) {
	deadline, _ := ctx.Deadline()
	trace := beginTrace(label, start, deadline)
	defer func() { trace.finish(result >= 0) }()
	trace.phase("dial")
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", a.Address)
	if err != nil {
		return -1
	}
	defer raw.Close()
	if raw.SetDeadline(deadline) != nil {
		return -1
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	trace.phase("tls")
	conn := tls.Client(raw, &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		RootCAs: trust, ServerName: p.Name, NextProtos: []string{"http/1.1"},
		VerifyConnection: func(st tls.ConnectionState) error {
			if len(st.VerifiedChains) == 0 || len(st.PeerCertificates) == 0 || st.PeerCertificates[0].IsCA || deployment.SHA(st.PeerCertificates[0].Raw) != a.Leaf {
				return errDenied
			}
			return nil
		},
	})
	if conn.HandshakeContext(ctx) != nil {
		return -1
	}
	trace.phase("write")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+a.Address+"/health/signal-ha", nil)
	if err != nil {
		return -1
	}
	req.Host = p.Name
	req.Close = true
	if req.Write(conn) != nil {
		return -1
	}
	return signalResponse(conn, trace)
}

// Require one complete, empty HTTP/1.1 response. Refuse ambiguous lengths,
// extra bytes after a 204, trailers, compression and informational responses.
func signalResponse(conn io.Reader, trace *observerTrace) int {
	trace.phase("header")
	const capBytes = 4096
	src := bufio.NewReader(io.LimitReader(conn, capBytes+1))
	var header bytes.Buffer
	seenLength := false
	for {
		line, err := src.ReadSlice('\n')
		if err != nil || !bytes.HasSuffix(line, []byte("\r\n")) || len(line)+header.Len() > capBytes || line[0] == ' ' || line[0] == '\t' {
			return -1
		}
		name, value, found := bytes.Cut(line, []byte(":"))
		if found && (bytes.EqualFold(name, []byte("Transfer-Encoding")) || bytes.EqualFold(name, []byte("Trailer"))) {
			return -1
		}
		if found && bytes.EqualFold(name, []byte("Content-Length")) {
			if seenLength || !bytes.Equal(bytes.TrimSpace(value), []byte("0")) {
				return -1
			}
			seenLength = true
		}
		header.Write(line)
		if len(line) == 2 {
			break
		}
	}
	res, err := http.ReadResponse(bufio.NewReader(&header), nil)
	if err != nil {
		return -1
	}
	defer res.Body.Close()
	if res.Proto != "HTTP/1.1" || len(res.Header.Values("Cache-Control")) != 1 || res.Header.Get("Cache-Control") != "no-store" ||
		len(res.Header.Values("Content-Encoding")) != 0 || len(res.Header.Values("Trailer")) != 0 ||
		len(res.Header.Values("Upgrade")) != 0 || len(res.TransferEncoding) != 0 || len(res.Trailer) != 0 || res.StatusCode == http.StatusNoContent && seenLength {
		return -1
	}
	trace.phase("framing")
	if _, err := src.ReadByte(); err != io.EOF {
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
func signalReadiness(data []byte, now int64, deadline time.Time, trace *observerTrace) sample {
	trace.phase("pair_config")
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
	trace.phase("ca")
	raw, err := deployment.Read(p.CA)
	if err != nil || len(raw) > 16384 {
		return sample{}
	}
	block, tail := pem.Decode(raw)
	if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) || bytes.Count(raw, []byte("-----BEGIN")) != 1 || block == nil || block.Type != "CERTIFICATE" || len(tail) != 0 || len(block.Headers) != 0 {
		return sample{}
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !ca.IsCA {
		return sample{}
	}
	trust := x509.NewCertPool()
	trust.AddCert(ca)
	trace.phase("pair")
	start := time.Now()
	until := start.Add(400 * time.Millisecond)
	if deadline.Before(until) {
		until = deadline
	}
	ctx, cancel := context.WithDeadline(context.Background(), until)
	defer cancel()
	results := make(chan int, 2)
	go func() { results <- p.probe(ctx, trust, p.A, "arm_A", start) }()
	go func() { results <- p.probe(ctx, trust, p.B, "arm_B", start) }()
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
	if ctx.Err() != nil || !time.Now().Before(until) {
		return sample{}
	}
	return sample{now, now + 3, map[string]json.RawMessage{"arms": json.RawMessage(strconv.Itoa(ready)), "ready": json.RawMessage(strconv.FormatBool(ready == 2))}}
}
