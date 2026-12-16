// version_test.go|management/server/instance/version_test.go|rev 4.1.0
package instance

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bitwisexornot/netbranch/version"
)

func TestVersionDescribesOnlyInstalledBuild(t *testing.T) {
	manager := NewManager()
	want := &VersionInfo{CurrentVersion: version.NetbranchVersion()}
	require.NotEmpty(t, want.CurrentVersion)
	first, err := manager.GetVersionInfo(t.Context())
	require.NoError(t, err)
	require.Equal(t, want, first)
	first.DashboardVersion = "unapproved"
	first.ManagementUpdateAvailable = true
	second, err := manager.GetVersionInfo(t.Context())
	require.NoError(t, err)
	require.Equal(t, want, second)
}

func TestCancelledVersionRequest(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	stop()
	info, err := NewManager().GetVersionInfo(ctx)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, info)
}
