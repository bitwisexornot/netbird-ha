// auth_test.go | client/link/auth_test.go | rev 1.0.0
package link

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRefuseInteractiveLink(t *testing.T) {
	_, err := resolveCredentials(context.Background(), &Config{})
	require.Error(t, err)
}

func TestRefuseLinkSetupKey(t *testing.T) {
	cfg := &Config{SetupKey: "forbidden", ManagementURL: "https://management.invalid"}
	creds, err := resolveCredentials(context.Background(), cfg)
	require.Error(t, err)
	assert.Empty(t, creds)
	assert.NotContains(t, err.Error(), cfg.SetupKey)
}
