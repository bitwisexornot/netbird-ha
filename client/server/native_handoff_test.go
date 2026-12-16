// native_handoff_test.go | client/server/native_handoff_test.go | rev 1.0.0
package server

import (
	"context"
	"github.com/bitwisexornot/netbranch/client/internal/ipcauth"
	"testing"
	"time"
)

func TestNativeHandoff(t *testing.T) {
	id := ipcauth.KnownForTest(ipcauth.Identity{UID: 1234, PID: 123})
	now := time.Now()
	h := &nativeHandoff{owner: id, handle: "pending", expires: now.Add(time.Minute)}
	if !h.allows(id, "pending", false, now) {
		t.Fatal("owner denied")
	}
	other := id
	other.PID++
	if h.allows(other, "pending", false, now) || h.allows(id, "different", false, now) || h.allows(id, "pending", true, now) || h.allows(id, "pending", false, h.expires) {
		t.Fatal("handoff not bound")
	}
	other = id
	other.UID++
	if h.allows(other, "pending", false, now) {
		t.Fatal("cross-user access")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{pending: h, handoffCancel: cancel}
	s.clearPendingAuthFlows()
	if ctx.Err() == nil || s.pending != nil {
		t.Error("switch did not cancel pending authorization")
	}
}
