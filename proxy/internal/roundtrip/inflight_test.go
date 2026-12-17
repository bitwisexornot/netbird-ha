// inflight_test.go|proxy/internal/roundtrip/inflight_test.go|rev 4.2.0
package roundtrip

import "testing"

func TestBackendLeaseRetirement(t *testing.T) {
	e := &clientEntry{maxInflight: 1}
	for i := 0; i < 1000; i++ {
		release, ok := e.acquireInflight("a")
		if !ok {
			t.Fatal("leaked slot")
		}
		other, ok := e.acquireInflight("b")
		if !ok {
			t.Fatal("unrelated host blocked")
		}
		if _, ok = e.acquireInflight("a"); ok {
			t.Fatal("double admission")
		}
		release()
		newer, ok := e.acquireInflight("a")
		if !ok {
			t.Fatal("reuse")
		}
		release()
		if _, ok = e.acquireInflight("a"); ok {
			t.Fatal("stale release")
		}
		newer()
		other()
		if len(e.inflightMap) != 0 {
			t.Fatal("stale host")
		}
	}
}
