// status.go|proxy/internal/resource/status.go|rev 2.1.0
package resource

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	"github.com/bitwisexornot/netbranch/management/server/resourcegate"
	"github.com/bitwisexornot/netbranch/proxy/backend"
)

// Lookup accepts the exact nonsecret identifiers captured by Management.
// No application path, bearer, reply body or decision can be supplied.
type Lookup struct {
	Service   string `json:"service"`
	Proxy     string `json:"proxy"`
	Cluster   string `json:"cluster"`
	Operation string `json:"operation"`
	Policy    string `json:"policySHA256"`
	Owner     string `json:"ownerRequestSHA256,omitempty"`
	Intent    string `json:"applicationIntentSHA256,omitempty"`
}

type Evidence struct {
	Operation   string                           `json:"operation"`
	Owner       *resourcegate.OwnerEvidence      `json:"owner,omitempty"`
	Application *resourcegate.ApplicationOutcome `json:"application,omitempty"`
	Backend     string                           `json:"backendOperation,omitempty"`
	Intent      string                           `json:"applicationIntentSHA256,omitempty"`
	Receipt     string                           `json:"receipt,omitempty"`
}

// Reconcile is a service-account-only readback. Query one owner per operation
// so an unavailable dependency never conceals the other's retained evidence.
func Reconcile(ctx context.Context, path string) (Evidence, error) {
	data, err := deployment.Read(path)
	var lookup Lookup
	if err != nil || transport.Decode(data, &lookup) != nil || !deployment.ID(lookup.Operation) ||
		(lookup.Intent == "") == (lookup.Owner == "") {
		return Evidence{}, resourcegate.ErrDenied
	}
	g, err := prepare(ProfilePath, lookup.Proxy, lookup.Cluster, nil)
	if err != nil {
		return Evidence{}, resourcegate.ErrDenied
	}
	t := g.targets[lookup.Service]
	if t == nil || t.policy.Digest() != lookup.Policy {
		return Evidence{}, resourcegate.ErrDenied
	}
	return t.reconcile(ctx, lookup)
}

func (t *gatewayTarget) reconcile(ctx context.Context, q Lookup) (Evidence, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	p := t.policy
	op := q.Operation
	if q.Owner != "" {
		if !p.Integrated() {
			return Evidence{}, resourcegate.ErrDenied
		}
		evidence, err := resourcegate.LookupOwner(ctx, t.decisions, resourcegate.OwnerQuery{
			Deployment: p.Deployment, Organization: p.Org, Resource: p.Resource, Stream: p.Stream, Operation: op, Request: q.Owner,
		})
		if err != nil {
			return Evidence{}, resourcegate.ErrDenied
		}
		return Evidence{Operation: op, Owner: &evidence}, nil
	}
	if !deployment.ValidHash(q.Intent) || !deployment.ValidHash(p.ReceiptKey) || !deployment.ID(op) {
		return Evidence{}, resourcegate.ErrDenied
	}
	conn, err := t.dial(ctx)
	if err != nil {
		return Evidence{}, resourcegate.ErrDenied
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	until, _ := ctx.Deadline()
	key := resourcegate.BackendOperation(p.Deployment, p.Resource, op)
	req := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: backend.StatusPath}, Host: p.SAN, Header: make(http.Header), Close: true}
	req.Header.Set("X-NetBranch-Backend-Operation", key)
	req.Header.Set("X-NetBranch-Intent", q.Intent)
	if conn.SetDeadline(until) != nil || req.Write(conn) != nil {
		return Evidence{}, resourcegate.ErrDenied
	}
	receipt, err := readStatusReceipt(conn, req)
	if err != nil || ctx.Err() != nil || !t.check(conn) {
		return Evidence{}, resourcegate.ErrDenied
	}
	outcome, err := p.VerifyReceipt(key, q.Intent, receipt)
	if err != nil {
		return Evidence{}, resourcegate.ErrDenied
	}
	return Evidence{Operation: op, Backend: key, Intent: q.Intent, Receipt: receipt, Application: &outcome}, nil
}

// The historical outcome path has the same framing requirements as a live
// resource response. It returns exactly one signed, bodyless receipt. Parsing
// the raw header first prevents HTTP normalization from hiding invalid framing.
func readStatusReceipt(wire io.Reader, req *http.Request) (string, error) {
	res, err := response(io.LimitReader(wire, 8192), req)
	if err != nil {
		return "", resourcegate.ErrDenied
	}
	defer res.Body.Close()
	cache := res.Header.Values("Cache-Control")
	if res.StatusCode != http.StatusNoContent || len(res.Header.Values("X-NetBranch-Receipt")) != 1 ||
		len(cache) != 1 || cache[0] != "no-store" || len(res.Header.Values("Set-Cookie")) > 0 ||
		len(res.Header.Values("Location")) > 0 || res.ContentLength != 0 ||
		len(res.TransferEncoding) > 0 || len(res.Trailer) > 0 {
		return "", resourcegate.ErrDenied
	}
	return res.Header.Get("X-NetBranch-Receipt"), nil
}
