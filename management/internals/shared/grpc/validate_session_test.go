// validate_session_test.go | management/internals/shared/grpc | rev 1.0.0
package grpc

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/bitwisexornot/netbranch/shared/management/proto"
)

// A zero-value server verifies refusal does not depend on an issuer, store or network.
func TestInteractiveProxyRPCsRetired(t *testing.T) {
	server := &ProxyServiceServer{}
	res, err := server.GetOIDCURL(context.Background(), &proto.GetOIDCURLRequest{})
	require.Nil(t, res)
	require.Equal(t, codes.Unimplemented, status.Code(err))
	for _, req := range []*proto.ValidateSessionRequest{
		{Domain: "protected.invalid", SessionCode: "retired"},
		{Domain: "protected.invalid", SessionToken: "retired"},
	} {
		session, err := server.ValidateSession(context.Background(), req)
		require.Nil(t, session)
		require.Equal(t, codes.Unimplemented, status.Code(err))
	}
}

func liveTestLease(context.Context, string) (time.Time, error) {
	return time.Now().Add(time.Minute), nil
}
