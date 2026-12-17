// sender.go|proxy/backend/sender.go|rev 4.2.0
package backend

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
)

// Sender binds one outbox to one independently enrolled recipient. Address is
// the reviewed dial target. Name selects the certificate and the HTTP virtual
// host. Current must freshly authorize this operation and type of access.
type Sender struct {
	Outbox   Outbox
	Address  netip.AddrPort
	Name     string
	Leaf     string
	Roots    *x509.CertPool
	Identity tls.Certificate
	Current  func(context.Context, Reference, bool) bool
}

func (s Sender) ready() bool {
	ip := s.Address.Addr()
	if !s.Outbox.valid() || s.Current == nil || s.Roots == nil || s.Address.Port() == 0 ||
		!ip.IsValid() || ip.Is4In6() || ip.Zone() != "" || !(ip.IsPrivate() || ip.IsLoopback() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip)) ||
		s.Leaf == s.Outbox.Journal.GatewaySHA256 || !deployment.ValidHash(s.Leaf) || len(s.Identity.Certificate) == 0 || s.Identity.PrivateKey == nil || len(s.Name) > 253 || !strings.Contains(s.Name, ".") || net.ParseIP(s.Name) != nil {
		return false
	}
	for _, label := range strings.Split(s.Name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	leaf, err := x509.ParseCertificate(s.Identity.Certificate[0])
	if err != nil || leaf.IsCA || deployment.SHA(leaf.Raw) == s.Leaf || deployment.SHA(leaf.Raw) == s.Outbox.Journal.GatewaySHA256 || !s.distinctKey(leaf) {
		return false
	}
	now := time.Now()
	return !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
}

func (s Sender) distinctKey(leaf *x509.Certificate) bool {
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	return !ok || !pub.Equal(s.Outbox.Verifier) && !pub.Equal(s.Outbox.Journal.Key.Public())
}

// Dispatch consumes a claim at most once. After a lost reply, callers must use
// Reconcile. Even a failed handshake after Claim cannot release another command.
func (s Sender) Dispatch(ctx context.Context, operation, intent string) (Confirmation, error) {
	return s.run(ctx, operation, intent, false)
}

// Reconcile can only request the retained disposition of a claimed operation.
// It has a separate read authorization and cannot reach the dispatch path.
func (s Sender) Reconcile(ctx context.Context, operation, intent string) (Confirmation, error) {
	return s.run(ctx, operation, intent, true)
}

func (s Sender) run(ctx context.Context, operation, intent string, lookup bool) (Confirmation, error) {
	if !s.ready() {
		return Confirmation{}, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	record, err := s.Outbox.History(ctx, operation, intent)
	if err != nil || record.Claimed != lookup {
		return Confirmation{}, ErrUnavailable
	}
	ref := Reference{Operation: operation, Commitment: record.Commitment}
	if !s.Current(ctx, ref, lookup) || ctx.Err() != nil {
		return Confirmation{}, ErrUnavailable
	}
	path := ConfirmationPath
	var request any = ref
	if !lookup {
		d, e := s.Outbox.Claim(ctx, operation, intent)
		if e != nil || d.Commitment() != ref.Commitment {
			return Confirmation{}, ErrUnavailable
		}
		var stop context.CancelFunc
		ctx, stop = context.WithDeadline(ctx, time.UnixMilli(d.ExpiresMS))
		defer stop()
		request, path = d, DispatchPath
	}
	body, err := json.Marshal(request)
	if err != nil || len(body) > 45056 || ctx.Err() != nil {
		return Confirmation{}, ErrUnavailable
	}
	defer clear(body)
	identity := s.Identity
	// Derive the local validity window from the bytes actually presented.
	identity.Leaf, err = x509.ParseCertificate(identity.Certificate[0])
	if err != nil {
		return Confirmation{}, ErrUnavailable
	}
	// A pinned server certificate alone does not prove that the peer asked
	// for this sender's identity. Check selection after the full handshake,
	// before writing either a command or a commitment.
	presented := false
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ServerName: s.Name, RootCAs: s.Roots,
		NextProtos: []string{"http/1.1"}, SessionTicketsDisabled: true,
		GetClientCertificate: func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if err := request.SupportsCertificate(&identity); err != nil {
				return nil, ErrUnavailable
			}
			presented = true
			return &identity, nil
		},
		VerifyConnection: func(state tls.ConnectionState) error {
			if state.DidResume || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
				return ErrUnavailable
			}
			leaf := state.PeerCertificates[0]
			if leaf.IsCA || deployment.SHA(leaf.Raw) != s.Leaf || !s.distinctKey(leaf) || bytes.Equal(leaf.RawSubjectPublicKeyInfo, identity.Leaf.RawSubjectPublicKeyInfo) {
				return ErrUnavailable
			}
			return nil
		}}
	ctx, stop := context.WithDeadline(ctx, identity.Leaf.NotAfter)
	defer stop()
	dialer := tls.Dialer{Config: cfg}
	conn, err := dialer.DialContext(ctx, "tcp", s.Address.String())
	if err != nil {
		return Confirmation{}, ErrUnavailable
	}
	defer conn.Close()
	if !presented {
		return Confirmation{}, ErrUnavailable
	}
	abort := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer abort()
	state := conn.(*tls.Conn).ConnectionState()
	until, _ := ctx.Deadline()
	for _, cert := range state.VerifiedChains[0] {
		if cert.NotAfter.Before(until) {
			until = cert.NotAfter
		}
	}
	ctx, end := context.WithDeadline(ctx, until)
	defer end()
	if conn.SetDeadline(until) != nil || !s.Current(ctx, ref, lookup) || ctx.Err() != nil || !time.Now().Before(until) {
		return Confirmation{}, ErrUnavailable
	}
	req := &http.Request{Method: http.MethodPost, Host: net.JoinHostPort(s.Name, strconv.Itoa(int(s.Address.Port()))),
		URL: &url.URL{Path: path}, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Close: true}
	req.Header.Set("Content-Type", "application/json")
	if req.Write(conn) != nil {
		return Confirmation{}, ErrUnavailable
	}
	result, err := readConfirmation(conn)
	if err != nil || !result.verify(s.Outbox.Verifier, ref.Commitment) || ctx.Err() != nil || !s.Current(ctx, ref, lookup) || ctx.Err() != nil ||
		s.Outbox.Confirm(ctx, operation, intent, ref.Commitment, result) != nil || ctx.Err() != nil || !s.Current(ctx, ref, lookup) || ctx.Err() != nil || !time.Now().Before(until) {
		return Confirmation{}, ErrUnavailable
	}
	return result, nil
}

// Only one bounded fixed-length response is accepted. Inspect fields before
// net/http normalization can conceal duplicate lengths or transfer codings.
func readConfirmation(r io.Reader) (Confirmation, error) {
	raw := bufio.NewReaderSize(io.LimitReader(r, 8193), 8193)
	var header bytes.Buffer
	seen := map[string]bool{}
	for {
		line, err := raw.ReadSlice('\n')
		if err != nil || !bytes.HasSuffix(line, []byte("\r\n")) || header.Len()+len(line) > 7168 {
			return Confirmation{}, ErrUnavailable
		}
		if header.Len() == 0 {
			if !bytes.HasPrefix(line, []byte("HTTP/1.1 200 ")) {
				return Confirmation{}, ErrUnavailable
			}
		} else if len(line) > 2 {
			name, _, ok := strings.Cut(string(line), ":")
			name = strings.ToLower(name)
			if !ok || seen[name] {
				return Confirmation{}, ErrUnavailable
			}
			switch name {
			case "cache-control", "content-type", "content-length", "connection", "date":
			default:
				return Confirmation{}, ErrUnavailable
			}
			seen[name] = true
		}
		header.Write(line)
		if len(line) == 2 {
			break
		}
	}
	frame := bufio.NewReader(io.MultiReader(&header, raw))
	res, err := http.ReadResponse(frame, nil)
	if err != nil {
		return Confirmation{}, ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || !res.Close || res.ContentLength < 1 || res.ContentLength > 1024 || res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Content-Type") != "application/json" {
		return Confirmation{}, ErrUnavailable
	}
	var c Confirmation
	data, err := io.ReadAll(res.Body)
	if err != nil || !exactJSON(data, &c) {
		return Confirmation{}, ErrUnavailable
	}
	// This is a one-request transport. The reader budget includes one
	// extra byte beyond the largest permitted header and body together.
	if _, err := frame.ReadByte(); err != io.EOF {
		return Confirmation{}, ErrUnavailable
	}
	return c, nil
}
