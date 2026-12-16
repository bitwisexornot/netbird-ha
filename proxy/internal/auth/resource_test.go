// resource_test.go|proxy/internal/auth/resource_test.go|rev 2.0.0
package auth

import (
	"net/http"
	"net/netip"
	"testing"

	"github.com/bitwisexornot/netbranch/proxy/internal/proxy"
)

type resourceFixture struct {
	t      *testing.T
	calls  int
	revoke func()
}

func (f *resourceFixture) Serve(w http.ResponseWriter, r *http.Request, account, service string, address netip.Addr, key string, live func() bool) (bool, int) {
	f.calls++
	if account != "acct-1" || service != "svc-1" || address != testTunnelIP || key != "registered" || !live() {
		f.t.Error("wrong tunnel identity")
	}
	if f.revoke != nil {
		f.revoke()
		if live() {
			f.t.Error("removed peer still live")
		}
		return false, 403
	}
	w.WriteHeader(204)
	return true, 0
}

func TestResourceTunnelOnly(t *testing.T) {
	m := newTunnelMiddleware(t, nil)
	g := &resourceFixture{t: t}
	m.SetResourceGateway(g)
	handler := m.Protect(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("must not use default transport") }))
	live := true
	lookup := func(ip netip.Addr) (PeerIdentity, bool) {
		return PeerIdentity{PubKey: "registered", TunnelIP: ip}, live && ip == testTunnelIP
	}
	for idx := range 5 {
		w, r := newTunnelRequest(testTunnelIP.String() + ":12001")
		cd := proxy.NewCapturedData("")
		cd.SetClientIP(testTunnelIP)
		r = r.WithContext(proxy.WithCapturedData(r.Context(), cd))
		if idx > 0 {
			r = r.WithContext(WithTunnelLookup(r.Context(), lookup))
		}
		switch idx {
		case 1:
			r.RemoteAddr = "100.89.0.55:1000"
		case 3:
			g.revoke = func() { live = false }
		}
		handler.ServeHTTP(w, r)
		if idx == 2 && w.Code != 204 || idx != 2 && w.Code < 400 {
			t.Fatalf("request %d: %d", idx, w.Code)
		}
	}
	if g.calls != 2 {
		t.Fatal("wrong number of admissions")
	}
}
