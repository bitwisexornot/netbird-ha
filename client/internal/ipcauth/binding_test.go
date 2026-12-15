// binding_test.go|client/internal/ipcauth/binding_test.go|rev 2.0.0
package ipcauth

import "testing"

func TestConnectionBinding(t *testing.T) {
	id := Identity{PID: 1234, UID: 501, known: true}
	if id.SameConnection(id) {
		t.Fatal("unverified caller")
	}
	id.bindConnection()
	if !id.SameConnection(id) {
		t.Fatal("same connection refused")
	}
	next := id
	next.bindConnection()
	if id.SameConnection(next) {
		t.Fatal("accepted PID reuse after reconnect")
	}
	next = id
	next.UID++
	if id.SameConnection(next) {
		t.Fatal("accepted principal change")
	}
}
