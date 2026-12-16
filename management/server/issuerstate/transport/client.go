// client.go|management/server/issuerstate/transport/client.go|rev 4.1.0

package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Address       string `json:"address"`
	SourceIP      string `json:"sourceIP"`
	Host          string `json:"host"`
	CAFile        string `json:"caFile"`
	CRLFile       string `json:"crlFile"`
	CertFile      string `json:"certFile"`
	KeyFile       string `json:"keyFile"`
	ClientSHA256  string `json:"clientSHA256"`
	ServerSHA256  string `json:"serverSHA256"`
	SigningKey    string `json:"signingKey"`
	SigningSHA256 string `json:"signingSHA256"`
	CRLFloor      int64  `json:"crlFloor"`
}

type Client struct {
	c          Config
	tlsConfig  *tls.Config
	key        ed25519.PublicKey
	local      *net.TCPAddr
	expires    time.Time
	pins       map[string]string
	clientSPKI string
}

// ClientSPKIDigest identifies the exact TLS client key loaded at enrollment.
// A reissued certificate does not create a separate key.
func (c *Client) ClientSPKIDigest() string { return c.clientSPKI }

// ReadFile requires root or service custody, no writable ancestors, no links,
// and private credentials unavailable to group and other users.
func ReadFile(name string, secret bool) ([]byte, error) {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return nil, ErrInvalid
	}
	for p := filepath.Dir(name); ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil || !info.IsDir() || !owned(info) || info.Mode().Perm()&0022 != 0 {
			return nil, ErrInvalid
		}
		if p == filepath.Dir(p) {
			break
		}
	}
	accept := func(i os.FileInfo) bool {
		return i.Mode().IsRegular() && owned(i) && i.Size() <= 1<<20 && i.Mode().Perm()&0022 == 0 &&
			(!secret || i.Mode().Perm() == 0400 || i.Mode().Perm() == 0600)
	}
	fi, e := os.Lstat(name)
	if e != nil || !accept(fi) {
		return nil, ErrInvalid
	}
	f, e := openRegular(name)
	if e != nil {
		return nil, ErrInvalid
	}
	defer f.Close()
	now, e := f.Stat()
	if e != nil || !os.SameFile(fi, now) || !accept(now) {
		return nil, ErrInvalid
	}
	data, e := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if e != nil || len(data) > 1<<20 {
		return nil, ErrInvalid
	}
	last, e := f.Stat()
	if e != nil || !accept(last) || last.Size() != int64(len(data)) || !last.ModTime().Equal(now.ModTime()) || last.Mode() != now.Mode() {
		return nil, ErrInvalid
	}
	return data, nil
}

func New(c Config) (*Client, error) {
	return newEndpoint(c, true)
}

// DatabaseChannel shares the private endpoint enrollment and revocation
// checks without exposing HTTP posting or weakening response signatures.
type DatabaseChannel struct{ client *Client }

// NewDatabaseChannel accepts only a PostgreSQL client profile without
// exchange signing fields. The caller supplies the PostgreSQL protocol.
func NewDatabaseChannel(c Config) (*DatabaseChannel, error) {
	if c.SigningKey != "" || c.SigningSHA256 != "" {
		return nil, ErrInvalid
	}
	cl, err := newEndpoint(c, false)
	if err != nil {
		return nil, err
	}
	return &DatabaseChannel{cl}, nil
}

// ClientSPKIDigest records the enrolled database credential identity.
func (ch *DatabaseChannel) ClientSPKIDigest() string { return ch.client.ClientSPKIDigest() }

// TLS checks local approvals before supplying a connection-specific copy.
func (ch *DatabaseChannel) TLS() (*tls.Config, error) {
	if !ch.client.active() {
		return nil, ErrRefused
	}
	return ch.client.tlsConfig.Clone(), nil
}

func newEndpoint(c Config, exchange bool) (*Client, error) {
	addr, e := netip.ParseAddrPort(c.Address)
	source, se := netip.ParseAddr(c.SourceIP)
	host, port, he := net.SplitHostPort(c.Host)
	pub, pe := hex.DecodeString(c.SigningKey)
	if e != nil || se != nil || he != nil || pe != nil || !addr.Addr().IsValid() || addr.Port() == 0 ||
		source.IsUnspecified() || addr.Addr().IsUnspecified() || source.IsMulticast() || addr.Addr().IsMulticast() ||
		source.BitLen() != addr.Addr().BitLen() || addr.Addr().Zone() != "" || source.Zone() != "" ||
		strconv.Itoa(int(addr.Port())) != port || host == "" || len(host) > 253 || net.ParseIP(host) != nil ||
		!Digest(c.ClientSHA256) || !Digest(c.ServerSHA256) || c.ClientSHA256 == c.ServerSHA256 ||
		exchange && (!Digest(c.SigningKey) || SHA256(pub) != c.SigningSHA256) || c.CRLFloor < 1 {
		return nil, ErrInvalid
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return nil, ErrInvalid
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return nil, ErrInvalid
			}
		}
	}
	pins := map[string]string{}
	var data [4][]byte
	for i, p := range []string{c.CAFile, c.CRLFile, c.CertFile, c.KeyFile} {
		if _, ok := pins[p]; ok {
			return nil, ErrInvalid
		}
		raw, err := ReadFile(p, i == 3)
		if err != nil {
			return nil, ErrInvalid
		}
		pins[p] = SHA256(raw)
		data[i] = raw
	}
	defer clear(data[3])
	block, rest := pem.Decode(data[0])
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrInvalid
	}
	ca, e := x509.ParseCertificate(block.Bytes)
	if e != nil || !ca.IsCA {
		return nil, ErrInvalid
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	block, rest = pem.Decode(data[1])
	if block == nil || block.Type != "X509 CRL" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrInvalid
	}
	crl, e := x509.ParseRevocationList(block.Bytes)
	if e != nil || crl.Number == nil || !crl.Number.IsInt64() || crl.Number.Int64() < c.CRLFloor ||
		!bytes.Equal(crl.RawIssuer, ca.RawSubject) || crl.CheckSignatureFrom(ca) != nil || crl.ThisUpdate.After(time.Now()) {
		return nil, ErrInvalid
	}
	for _, ext := range crl.Extensions {
		if ext.Critical {
			return nil, ErrInvalid
		}
	}
	pair, e := tls.X509KeyPair(data[2], data[3])
	if e != nil || SHA256(pair.Certificate[0]) != c.ClientSHA256 {
		return nil, ErrInvalid
	}
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil {
		return nil, ErrInvalid
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, ErrInvalid
	}
	expires := crl.NextUpdate
	for _, end := range []time.Time{leaf.NotAfter, ca.NotAfter} {
		if end.Before(expires) {
			expires = end
		}
	}
	check := func(cert *x509.Certificate) bool {
		if cert.IsCA || cert.CheckSignatureFrom(ca) != nil || !time.Now().Add(5*time.Second).Before(cert.NotAfter) {
			return false
		}
		for _, bad := range crl.RevokedCertificateEntries {
			if cert.SerialNumber.Cmp(bad.SerialNumber) == 0 {
				return false
			}
		}
		return true
	}
	if !check(leaf) || time.Until(expires) <= 5*time.Second {
		return nil, ErrInvalid
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		RootCAs: roots, ServerName: host, Certificates: []tls.Certificate{pair}, NextProtos: []string{"http/1.1"}, SessionTicketsDisabled: true}
	protocol := "http/1.1"
	if !exchange {
		// PostgreSQL 17 direct TLS requires its own ALPN protocol.
		protocol = "postgresql"
		tc.NextProtos = []string{protocol}
	}
	tc.VerifyConnection = func(s tls.ConnectionState) error {
		if s.DidResume || s.NegotiatedProtocol != protocol || len(s.PeerCertificates) == 0 || time.Until(expires) <= 5*time.Second {
			return ErrRefused
		}
		l := s.PeerCertificates[0]
		if !check(l) || SHA256(l.Raw) != c.ServerSHA256 || !slices.Contains(l.DNSNames, host) {
			return ErrRefused
		}
		return nil
	}
	return &Client{c: c, tlsConfig: tc, key: pub, local: &net.TCPAddr{IP: source.AsSlice()}, expires: expires, pins: pins,
		clientSPKI: SHA256(leaf.RawSubjectPublicKeyInfo)}, nil
}

func (c *Client) active() bool {
	if time.Until(c.expires) <= 5*time.Second {
		return false
	}
	for p, h := range c.pins {
		b, e := ReadFile(p, p == c.c.KeyFile)
		ok := e == nil && SHA256(b) == h
		clear(b)
		if !ok {
			return false
		}
	}
	return true
}

func (c *Client) Post(ctx context.Context, path string, request []byte) ([]byte, error) {
	raw, _, err := c.PostEvidence(ctx, path, request)
	return raw, err
}

// Evidence stores what an offline verifier needs in addition to the two body
// digests, exact path, and independently enrolled historical public key.
type Evidence struct {
	Signature     string
	SigningSHA256 string
	ClientSHA256  string
}

func (c *Client) PostEvidence(ctx context.Context, path string, request []byte) ([]byte, Evidence, error) {
	proof := Evidence{ClientSHA256: c.c.ClientSHA256, SigningSHA256: c.c.SigningSHA256}
	raw, err := c.post(ctx, path, request, &proof)
	if err != nil {
		return nil, Evidence{}, err
	}
	return raw, proof, nil
}

func (c *Client) post(ctx context.Context, path string, request []byte, evidence *Evidence) ([]byte, error) {
	limit := 4096
	switch path {
	case "/private/decide":
		limit = 16384
	case "/private/sponsor", "/private/credential-check", "/private/credential-status", "/private/resource-status", "/private/poll", "/private/ack", "/private/entitlements", "/private/snapshot", "/private/credential":
	default:
		return nil, ErrInvalid
	}
	if len(request) == 0 || len(request) > limit || !c.active() {
		return nil, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	end, _ := ctx.Deadline()
	d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: c.local}
	raw, e := d.DialContext(ctx, "tcp", c.c.Address)
	if e != nil {
		return nil, ErrUnavailable
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	conn := tls.Client(raw, c.tlsConfig)
	subdeadline := func() time.Time {
		t := time.Now().Add(2 * time.Second)
		if end.Before(t) {
			return end
		}
		return t
	}
	if conn.SetDeadline(subdeadline()) != nil || conn.HandshakeContext(ctx) != nil {
		return nil, ErrUnavailable
	}
	state := conn.ConnectionState()
	header := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", path, c.c.Host, len(request))
	// Keep the exact signed body and Content-Length together in one TLS
	// write. A second short record needlessly adds scheduling latency before
	// the issuer can validate the complete request. Clear the temporary copy.
	frame := make([]byte, len(header)+len(request))
	copy(frame, header)
	copy(frame[len(header):], request)
	n, err := conn.Write(frame)
	clear(frame)
	if err != nil || n != len(frame) {
		return nil, ErrUnavailable
	}
	if conn.SetReadDeadline(subdeadline()) != nil {
		return nil, ErrUnavailable
	}
	result, err := c.reply(conn, end, path, request, evidence)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil || !c.active() || c.tlsConfig.VerifyConnection(state) != nil {
		return nil, ErrUnavailable
	}
	return result, nil
}

func (c *Client) reply(conn net.Conn, end time.Time, path string, request []byte, evidence *Evidence) ([]byte, error) {
	reader := bufio.NewReaderSize(conn, 4096)
	headers := map[string]string{}
	total := 0
	for {
		raw, e := reader.ReadSlice('\n')
		total += len(raw)
		// An interrupted response has no authenticated payload. Keep the
		// scope closed but allow the original operation to be reconciled.
		if e != nil && e != bufio.ErrBufferFull {
			return nil, ErrUnavailable
		}
		if e != nil || total > 4096 || !bytes.HasSuffix(raw, []byte("\r\n")) {
			return nil, ErrInvalid
		}
		line := string(raw[:len(raw)-2])
		if total == len(raw) {
			switch line {
			case "HTTP/1.1 200 OK":
			default:
				switch {
				case strings.HasPrefix(line, "HTTP/1.1 409 "):
					return nil, ErrConflict
				case strings.HasPrefix(line, "HTTP/1.1 403 "):
					return nil, ErrRefused
				case strings.HasPrefix(line, "HTTP/1.1 400 "):
					return nil, ErrInvalid
				default:
					return nil, ErrUnavailable
				}
			}
			continue
		}
		if line == "" {
			break
		}
		name, value, ok := strings.Cut(line, ": ")
		name = strings.ToLower(name)
		if !ok || headers[name] != "" || len(value) == 0 || len(value) > 256 {
			return nil, ErrInvalid
		}
		for _, r := range line {
			if r < 32 || r > 126 {
				return nil, ErrInvalid
			}
		}
		headers[name] = value
	}
	n, e := strconv.Atoi(headers["content-length"])
	if len(headers) != 8 || headers["connection"] != "close" || headers["content-type"] != "application/json" ||
		headers["cache-control"] != "no-store" || headers["x-content-type-options"] != "nosniff" ||
		headers["x-wave-signing-key"] != c.c.SigningSHA256 || e != nil || n <= 0 || n > 1<<20 || strconv.Itoa(n) != headers["content-length"] {
		return nil, ErrInvalid
	}
	if conn.SetReadDeadline(end) != nil {
		return nil, ErrUnavailable
	}
	body := make([]byte, n)
	if _, e := io.ReadFull(reader, body); e != nil {
		return nil, ErrUnavailable
	}
	if _, e := reader.ReadByte(); e == nil {
		return nil, ErrInvalid
	} else if e != io.EOF {
		return nil, ErrUnavailable
	}
	if body[n-1] != '\n' || SHA256(body) != headers["x-wave-content-sha256"] {
		return nil, ErrInvalid
	}
	if !Verify(c.key, path, c.c.ClientSHA256, request, body, headers["x-wave-signature"]) {
		return nil, ErrRefused
	}
	evidence.Signature = headers["x-wave-signature"]
	return body, nil
}

// Verify uses the actual request and response bytes including terminal LF.
func Verify(key ed25519.PublicKey, path, leaf string, request, reply []byte, signature string) bool {
	return VerifyDigests(key, path, leaf, SHA256(request), SHA256(reply), signature)
}

// VerifyDigests verifies a stored exchange receipt without retaining the sensitive
// request or reply. The signed canonical path separates operation purposes.
func VerifyDigests(key ed25519.PublicKey, path, leaf, requestSHA256, replySHA256, signature string) bool {
	if len(key) != ed25519.PublicKeySize || !Digest(leaf) || len(signature) != 86 || !Digest(requestSHA256) || !Digest(replySHA256) {
		return false
	}
	sig, e := base64.RawURLEncoding.Strict().DecodeString(signature)
	const prefix = "WAVE-EXCHANGE"
	switch path {
	case "/private/poll", "/private/ack", "/private/entitlements", "/private/snapshot", "/private/credential", "/private/decide",
		"/private/sponsor", "/private/credential-check", "/private/credential-status", "/private/resource-status":
	default:
		return false
	}
	msg := prefix + "\n" + path + "\n" + leaf + "\n" + requestSHA256 + "\n" + replySHA256 + "\n"
	return e == nil && ed25519.Verify(key, []byte(msg), sig)
}
