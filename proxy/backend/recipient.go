// recipient.go|proxy/backend/recipient.go|rev 4.1.0
package backend

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
)

// The recipient must run on a dedicated mutually authenticated listener.
const (
	DispatchPath     = "/.well-known/netbranch-dispatch"
	ConfirmationPath = "/.well-known/netbranch-confirmation"
)

// Reference identifies a previously executed command without sending it again.
type Reference struct {
	Operation  string `json:"operation"`
	Commitment string `json:"commitment"`
}

// Receiver is a dedicated HTTP/1.1 handler. It opens no listener. Current
// checks live sender authority independently for each exact request and
// release. Execute must check the application grant and version inside tx.
// Do not wrap this handler with a router that rewrites requests or buffers
// responses. Set a bounded server ReadHeaderTimeout and MaxHeaderBytes.
type Receiver struct {
	Recipient Recipient
	Host      string
	Current   func(ctx context.Context, ref Reference, lookup bool) bool
	Execute   func(context.Context, *sql.Tx, Delivery) (bool, error)
}

func (h Receiver) allowed(r *http.Request) bool {
	if !h.Recipient.valid() || h.Current == nil || h.Execute == nil || r == nil || r.Body == nil ||
		r.Method != http.MethodPost || r.Host != h.Host || r.Proto != "HTTP/1.1" ||
		(r.RequestURI != DispatchPath && r.RequestURI != ConfirmationPath) ||
		r.ContentLength < 1 || r.ContentLength > 45056 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 ||
		one(r, "Content-Type") != "application/json" || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 ||
		r.TLS.DidResume || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return false
	}
	host, port, err := net.SplitHostPort(h.Host)
	number, e := strconv.ParseUint(port, 10, 16)
	if err != nil || e != nil || number == 0 || strconv.FormatUint(number, 10) != port ||
		host == "" || r.TLS.ServerName != host {
		return false
	}
	for name := range r.Header {
		switch name {
		case "Content-Type", "Content-Length", "Connection", "User-Agent", "Accept", "Accept-Encoding":
		default:
			return false
		}
	}
	leaf := r.TLS.PeerCertificates[0]
	if leaf == nil || deployment.SHA(leaf.Raw) != h.Recipient.SenderLeaf || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return false
	}
	if pub, ok := leaf.PublicKey.(ed25519.PublicKey); ok && (pub.Equal(h.Recipient.Sender) || pub.Equal(h.Recipient.Key.Public())) {
		return false
	}
	return true
}

func exactJSON(data []byte, v any) bool {
	if json.Unmarshal(data, v) != nil {
		return false
	}
	// Canonical round trip excludes duplicate fields, alternate encodings
	// and trailing data even when they decode to the same Go value.
	wire, err := json.Marshal(v)
	return err == nil && bytes.Equal(wire, data)
}

// ServeHTTP withholds answers on any uncertainty. A committed effect can be
// recovered later through ConfirmationPath under fresh authority.
func (h Receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "close")
	if !h.allowed(r) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	until := time.Now().Add(5 * time.Second)
	if end := r.TLS.PeerCertificates[0].NotAfter; end.Before(until) {
		until = end
	}
	controller := http.NewResponseController(w)
	if controller.SetReadDeadline(until) != nil || controller.SetWriteDeadline(until) != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, r.ContentLength+1))
	if err != nil || int64(len(body)) != r.ContentLength {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	lookup := r.RequestURI == ConfirmationPath
	var d Delivery
	var ref Reference
	if lookup {
		if !exactJSON(body, &ref) || !deployment.ID(ref.Operation) || !deployment.ValidHash(ref.Commitment) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	} else {
		if !exactJSON(body, &d) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ref = Reference{Operation: d.Operation, Commitment: d.Commitment()}
		if end := time.UnixMilli(d.ExpiresMS); end.Before(until) {
			until = end
		}
	}
	if !time.Now().Before(until) || controller.SetWriteDeadline(until) != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), until)
	defer cancel()
	var answer Confirmation
	if lookup {
		if !h.Current(ctx, ref, true) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		answer, err = h.Recipient.Lookup(ctx, ref.Operation, ref.Commitment)
	} else {
		answer, err = h.Recipient.Apply(ctx, d, func(ctx context.Context, tx *sql.Tx, _ []byte) (bool, error) {
			if !h.Current(ctx, ref, false) {
				return false, ErrUnavailable
			}
			return h.Execute(ctx, tx, d)
		})
	}
	if err != nil || !h.Current(ctx, ref, lookup) || ctx.Err() != nil || !time.Now().Before(until) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	data, err := json.Marshal(answer)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	if n, e := w.Write(data); e != nil || n != len(data) || controller.Flush() != nil {
		panic(http.ErrAbortHandler)
	}
}
