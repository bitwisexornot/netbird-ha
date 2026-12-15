//go:build e2e && linux

package agentnetwork

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCombinedBootstrap exercises the externally provisioned administrator.
func TestCombinedBootstrap(t *testing.T) {
	ctx := context.Background()

	users, err := srv.API().Users.List(ctx)
	require.NoError(t, err, "authenticated Users.List must round-trip")
	require.NotEmpty(t, users, "the bootstrapped account must have at least one user")

}
