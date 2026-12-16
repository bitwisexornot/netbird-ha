// listener_other.go|proxy/internal/resource/listener_other.go|rev 2.0.0
//go:build !linux

package resource

import (
	"context"
	"net"

	"github.com/bitwisexornot/netbranch/management/server/resourcegate"
)

func (*Listener) Listen(context.Context) (net.Listener, error) { return nil, resourcegate.ErrDenied }
