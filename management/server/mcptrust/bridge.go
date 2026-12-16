// bridge.go|management/server/mcptrust/bridge.go|rev 3.0.0
package mcptrust

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	nbjwt "github.com/bitwisexornot/netbranch/shared/auth/jwt"
)

// The delivery identity is different from the assistant client. The
// independently authenticated sender can only advance a signed checkpoint.
type Receiver struct {
	Trust        string `json:"trust"`
	Catalog      string `json:"catalog"`
	Arm          string `json:"arm"`
	Listen       string `json:"listen"`
	Host         string `json:"host"`
	CA           string `json:"ca"`
	Certificate  string `json:"certificate"`
	PrivateKey   string `json:"privateKey"`
	SenderSHA256 string `json:"senderSHA256"`
}

func (v *Verifier) accept(b []byte) (int64, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	unlock, e := lock(v.c.LedgerDir)
	if e != nil {
		return 0, errDenied
	}
	defer unlock()
	if !v.enabled() {
		return 0, errDenied
	}
	d := filepath.Dir(v.c.StateFile)
	if !parents(d) || d == "/" || d == v.c.LedgerDir {
		return 0, errDenied
	}
	s, e := v.advance(b)
	if e != nil {
		return 0, errDenied
	}
	mode := os.FileMode(0600)
	if v.c.StateWriterUID != 0 {
		if !feedDir(d, v.c.StateWriterUID, true) {
			return 0, errDenied
		}
		mode = 0640
	}
	if replaceMode(d, filepath.Base(v.c.StateFile), b, mode) != nil || v.now().Unix() >= s.Exp {
		return 0, errDenied
	}
	return s.Seq, nil
}
func Serve(ctx context.Context, path string) error {
	var c Receiver
	b, e := read(path, 8192)
	if e != nil || !strict(b, &c) || (c.Arm != "A" && c.Arm != "B") || !nbjwt.ValidPairedEndpoint("https://"+c.Host) || !pin(c.SenderSHA256) {
		return errDenied
	}
	ap, e := netip.ParseAddrPort(c.Listen)
	if e != nil || ap.String() != c.Listen || ap.Addr().Zone() != "" || !ap.Addr().IsPrivate() || ap.Addr().Is4In6() || ap.Port() == 0 {
		return errDenied
	}
	addr := net.TCPAddrFromAddrPort(ap)
	if _, port, _ := net.SplitHostPort(c.Host); !strings.HasSuffix(c.Listen, ":"+port) {
		return errDenied
	}
	v, e := openProfile(c.Trust, c.Catalog, true)
	if e != nil || v.p.Leaf == c.SenderSHA256 {
		return errDenied
	}
	ca, a := read(c.CA, 65536)
	chain, x := read(c.Certificate, 65536)
	key, y := read(c.PrivateKey, 16384)
	roots := x509.NewCertPool()
	cert, z := tls.X509KeyPair(chain, key)
	if a != nil || x != nil || y != nil || z != nil || !roots.AppendCertsFromPEM(ca) {
		return errDenied
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != "POST" || r.Host != c.Host || r.RequestURI != "/mcp/state/"+c.Arm || r.TLS == nil || r.TLS.ServerName != strings.Split(c.Host, ":")[0] || len(r.TLS.VerifiedChains) == 0 || sum(r.TLS.PeerCertificates[0].Raw) != c.SenderSHA256 || r.ContentLength < 1 || r.ContentLength > 65536 || len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Encoding")) > 0 || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/octet-stream" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
		if err != nil || int64(len(data)) != r.ContentLength {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		seq, err := v.accept(data)
		if err != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{"arm": c.Arm, "profile": v.c.ProfileSHA256, "seq": seq, "digest": sum(data)}); err != nil {
			return
		}
	})
	s := http.Server{Handler: h, MaxHeaderBytes: 8192, ReadTimeout: 4 * time.Second, WriteTimeout: 4 * time.Second, IdleTimeout: 5 * time.Second, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true}}
	l, err := net.ListenTCP("tcp", addr)
	if err != nil {
		return fmt.Errorf("reader listen: %w", err)
	}
	defer l.Close()
	stop := context.AfterFunc(ctx, func() { _ = s.Close() })
	defer stop()
	if err = s.ServeTLS(l, "", ""); err != http.ErrServerClosed {
		return err
	}
	return nil
}
