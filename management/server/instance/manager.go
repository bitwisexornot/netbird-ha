// manager.go|management/server/instance/manager.go|rev 4.1.0
package instance

import (
	"context"

	"github.com/bitwisexornot/netbranch/version"
)

// VersionInfo describes the running Management process. Optional release
// fields are absent unless a separately reviewed source supplies them.
type VersionInfo struct {
	CurrentVersion            string
	DashboardVersion          string
	ManagementVersion         string
	ManagementUpdateAvailable bool
}

type Manager interface {
	GetVersionInfo(ctx context.Context) (*VersionInfo, error)
}

// DefaultManager never contacts an upstream release feed. NetBranch is
// commissioned as one matching set of binaries and a signed Dashboard.
type DefaultManager struct{}

func NewManager() Manager { return &DefaultManager{} }

func (*DefaultManager) GetVersionInfo(ctx context.Context) (*VersionInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &VersionInfo{CurrentVersion: version.NetbranchVersion()}, nil
}
