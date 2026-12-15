// listener_other.go|proxy/internal/resource/listener_other.go|rev 2.0.0
//go:build !linux

package resource

import (
	"context"
	"net"

	"github.com/netbirdio/netbird/management/server/resourcegate"
)

func (*Listener) Listen(context.Context) (net.Listener, error) { return nil, resourcegate.ErrDenied }
