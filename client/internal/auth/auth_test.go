// auth_test.go | client/internal/auth/auth_test.go | rev 1.0.0
package auth

import (
	"context"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"testing"
)

func TestNoMachineEnrollment(t *testing.T) {
	for _, proof := range []string{"", "other"} {
		err, terminal := new(Auth).Login(context.Background(), "unavailable", proof)
		if !terminal || status.Code(err) != codes.PermissionDenied {
			t.Error("setup key path should refuse before contacting any service")
		}
	}
}
func TestLoginChallenge(t *testing.T) {
	for _, c := range []codes.Code{codes.InvalidArgument, codes.Unavailable, codes.Internal, codes.DeadlineExceeded, codes.PermissionDenied, codes.Unauthenticated} {
		want := c == codes.PermissionDenied || c == codes.Unauthenticated
		if isLoginNeeded(status.Error(c, "")) != want {
			t.Errorf("unexpected sign-in response for %s", c)
		}
	}
}
