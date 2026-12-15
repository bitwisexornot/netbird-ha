// jwt_test.go | client/ssh/server/jwt_test.go | rev 1.0.0
package server

import "testing"

func TestShellRejectsPortalCredential(t *testing.T) {
	server := New(&Config{JWT: &JWTConfig{}})
	for _, value := range []string{"", "a.b.c", "Bearer arbitrary"} {
		if server.passwordHandler(nil, value) {
			t.Fatal("accepted unauthorized SSH password")
		}
	}
}
