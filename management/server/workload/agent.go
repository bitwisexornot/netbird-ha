// agent.go|management/server/workload/agent.go|rev 4.2.0
package workload

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	"github.com/google/uuid"
)

// ClientProfile is an independently installed, private device file. Authority
// credentials, receipt signers and database logins are never provisioned here.
type ClientProfile struct {
	Version       int       `json:"version"`
	Grant         Grant     `json:"grant"`
	Binding       Binding   `json:"binding"`
	Address       string    `json:"address"`
	Source        string    `json:"source"`
	GatewayLeaf   string    `json:"gatewayLeaf"`
	CertFile      string    `json:"certFile"`
	KeyFile       string    `json:"keyFile"`
	CAFile        string    `json:"caFile"`
	PeerFile      string    `json:"peerFile"`
	RecipientFile string    `json:"recipientFile"`
	Delivery      *Envelope `json:"delivery"`
	Journal       string    `json:"journal"`
}
type device struct {
	p      ClientProfile
	config *tls.Config
	key    ed25519.PrivateKey
	local  *net.TCPAddr
}

func loadDevice(path string) (device, error) {
	var c device
	data, e := transport.ReadFile(path, true)
	p := &c.p
	if e != nil || transport.Decode(data, p) != nil || p.Version != 2 || !p.Binding.valid() || !p.Grant.valid(time.Now().UnixMilli()) ||
		!pin(p.GatewayLeaf) || !unique(p.GatewayLeaf, p.Grant.DeviceLeaf) || !filepath.IsAbs(p.Journal) || filepath.Clean(p.Journal) != p.Journal {
		return c, errDenied
	}
	addr, ae := netip.ParseAddrPort(p.Address)
	source, se := netip.ParseAddr(p.Source)
	u, err := url.Parse(p.Grant.Origin)
	if ae != nil || se != nil || err != nil || !addr.Addr().IsPrivate() || !source.IsPrivate() ||
		addr.Addr().Zone() != "" || source.Zone() != "" || dec(int64(addr.Port())) != u.Port() {
		return c, errDenied
	}
	c.local = &net.TCPAddr{IP: source.AsSlice()}
	if p.Grant.Family == "machine" {
		if p.RecipientFile != "" || p.Delivery != nil {
			return c, errDenied
		}
	} else if p.Delivery == nil || p.RecipientFile == "" {
		return c, errDenied
	}
	if (p.Grant.Family == "pat") != (p.PeerFile == "") {
		return c, errDenied
	}
	cert, e := transport.ReadFile(p.CertFile, false)
	if e != nil {
		return c, errDenied
	}
	pem, e := transport.ReadFile(p.KeyFile, true)
	if e != nil {
		return c, errDenied
	}
	defer clear(pem)
	pair, e := tls.X509KeyPair(cert, pem)
	if e != nil || digest(pair.Certificate[0]) != p.Grant.DeviceLeaf {
		return c, errDenied
	}
	key, ok := pair.PrivateKey.(ed25519.PrivateKey)
	if !ok || !key.Public().(ed25519.PublicKey).Equal(p.Grant.device()) {
		return c, errDenied
	}
	c.key = key
	pool := x509.NewCertPool()
	ca, e := transport.ReadFile(p.CAFile, false)
	if e != nil || !pool.AppendCertsFromPEM(ca) {
		return c, errDenied
	}
	c.config = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, RootCAs: pool,
		ServerName: u.Hostname(), Certificates: []tls.Certificate{pair}, SessionTicketsDisabled: true,
		NextProtos: []string{"http/1.1"}, VerifyConnection: func(conn tls.ConnectionState) error {
			if len(conn.VerifiedChains) == 0 || conn.DidResume || digest(conn.PeerCertificates[0].Raw) != p.GatewayLeaf ||
				time.Until(conn.PeerCertificates[0].NotAfter) < 5*time.Second {
				return errDenied
			}
			return nil
		}}
	return c, nil
}

func (c device) call(ctx context.Context, method, path string, payload any, proof, auth string, result any) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var body []byte
	if payload != nil {
		b, e := json.Marshal(payload)
		if e != nil {
			return errDenied
		}
		body = b
	}
	r, e := http.NewRequestWithContext(ctx, method, c.p.Grant.Origin+path, bytes.NewReader(body))
	if e != nil {
		return errDenied
	}
	r.Close = true
	r.Header.Set("Accept", "application/json")
	if payload != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if proof != "" {
		r.Header.Set("X-Device-Proof", proof)
	}
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	dialer := net.Dialer{Timeout: time.Second, LocalAddr: c.local}
	tr := http.Transport{DisableKeepAlives: true, DisableCompression: true, TLSClientConfig: c.config,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 4 * time.Second, MaxResponseHeaderBytes: 4096,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", c.p.Address)
		}}
	defer tr.CloseIdleConnections()
	resp, e := tr.RoundTrip(r)
	if e != nil {
		return errDenied
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Proto != "HTTP/1.1" || resp.Header.Get("Content-Type") != "application/json" ||
		resp.ContentLength < 1 || resp.ContentLength > 4096 || len(resp.TransferEncoding) != 0 || len(resp.Header.Values("Set-Cookie")) != 0 {
		return errDenied
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if e != nil || int64(len(b)) != resp.ContentLength || transport.Decode(b, result) != nil || !withinDeadline(ctx, time.Now()) {
		return errDenied
	}
	return nil
}

func newFile(path string, b []byte) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errDenied
	}
	dir := filepath.Dir(path)
	for d := dir; ; d = filepath.Dir(d) {
		info, e := os.Lstat(d)
		if e != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || d == dir && info.Mode().Perm()&0077 != 0 {
			return errDenied
		}
		if d == filepath.Dir(d) {
			break
		}
	}
	f, e := os.OpenFile(path, os.O_EXCL|os.O_WRONLY|os.O_CREATE, 0600)
	if e != nil {
		return errDenied
	}
	defer f.Close()
	if _, e = f.Write(b); e != nil || f.Sync() != nil {
		return errDenied
	}
	parent, e := os.Open(dir)
	if e != nil {
		return errDenied
	}
	defer parent.Close()
	if parent.Sync() != nil {
		return errDenied
	}
	return nil
}

// Act persists the operation before sending any consuming proof. A lost
// response can only be reconciled through the non-authorizing status path.
func Act(ctx context.Context, path, action string) (Result, error) {
	c, e := loadDevice(path)
	if e != nil {
		return Result{}, errDenied
	}
	defer clear(c.key)
	g, b := c.p.Grant, c.p.Binding
	var result Result
	if action == "status" {
		data, err := transport.ReadFile(c.p.Journal, true)
		var a challengeRequest
		if err != nil || transport.Decode(data, &a) != nil || !id(a.ID) || a.Credential != g.ID || a.Revision != g.Revision ||
			c.call(ctx, "POST", statusPath, a, "", "", &result) != nil || result.Operation != a.ID || result.Action != a.Action ||
			result.Until != 0 || result.Online != nil || result.Target != g.Target {
			return Result{}, errDenied
		}
		return result, nil
	}
	a := challengeRequest{uuid.NewString(), action, g.ID, g.Revision}
	var op Operation
	if c.call(ctx, "POST", challengePath, a, "", "", &op) != nil || !op.valid(g, time.Now().UnixMilli()) || op.ID != a.ID || op.Action != action {
		return Result{}, errDenied
	}
	var peer *ecdh.PrivateKey
	if g.Family != "pat" {
		k, err := read32(c.p.PeerFile)
		if err != nil {
			return Result{}, errDenied
		}
		peer, e = ecdh.X25519().NewPrivateKey(k)
		clear(k)
		if e != nil {
			return Result{}, errDenied
		}
	}
	p, e := op.sign(b, g, c.key, peer)
	if e != nil {
		return Result{}, errDenied
	}
	var auth, header string
	var payload any = p
	if g.Family != "machine" {
		recipient, err := read32(c.p.RecipientFile)
		if err != nil {
			return Result{}, errDenied
		}
		defer clear(recipient)
		secret, err := c.p.Delivery.open(b, g, recipient)
		if err != nil {
			return Result{}, errDenied
		}
		defer clear(secret)
		if g.Family == "setup" {
			auth = "NetBranch-Setup " + raw.EncodeToString(secret)
		} else {
			rawProof, err := json.Marshal(p)
			if err != nil {
				return Result{}, errDenied
			}
			header = raw.EncodeToString(rawProof)
			auth = "NetBranch-PAT " + raw.EncodeToString(secret)
			payload = nil
		}
	}
	marker, _ := json.Marshal(a)
	if newFile(c.p.Journal, marker) != nil {
		return Result{}, errDenied
	}
	if c.call(ctx, g.Method, g.Path, payload, header, auth, &result) != nil || result.Action != action || result.Operation != op.ID ||
		result.Outcome != "committed" || result.Target != g.Target || result.Until <= time.Now().UnixMilli() || result.Until > op.Expires ||
		(g.Family == "pat") != (result.Online != nil) {
		return Result{}, errDenied
	}
	return result, nil
}

type issuance struct {
	Grant      Grant   `json:"grant"`
	Binding    Binding `json:"binding"`
	Recipient  string  `json:"recipient"`
	PepperFile string  `json:"pepperFile"`
	Output     string  `json:"output"`
}

// Provision is an offline operator action. Its exclusive output includes a
// recipient-encrypted secret and the keyed verifier. Distribute only Delivery
// to the protected recipient. No gateway calls this method.
func Provision(path string) error {
	var in issuance
	data, err := transport.ReadFile(path, true)
	if err != nil || transport.Decode(data, &in) != nil || !in.Binding.valid() || !in.Grant.valid(time.Now().UnixMilli()) {
		return errDenied
	}
	g := in.Grant
	result := struct {
		Proof    string    `json:"proofSHA256"`
		Scope    string    `json:"scopeSHA256"`
		Verifier string    `json:"verifier"`
		Delivery *Envelope `json:"delivery"`
	}{}
	result.Proof, result.Scope = g.commitments(in.Binding)
	if g.Family != "machine" {
		pepper, e := read32(in.PepperFile)
		if e != nil {
			return errDenied
		}
		defer clear(pepper)
		box, tag, e := seal(in.Binding, g, bytes64(in.Recipient, 32), pepper)
		if e != nil {
			return errDenied
		}
		result.Verifier = tag
		result.Delivery = &box
	} else if in.PepperFile != "" || in.Recipient != "" {
		return errDenied
	}
	encoded, e := json.Marshal(result)
	if e != nil {
		return errDenied
	}
	return newFile(in.Output, encoded)
}
