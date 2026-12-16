// main.go|management/tools/mcp-observer/main.go|rev 4.0.0
// Command mcp-observer answers scoped queries on one systemd Unix socket.
package main

import (
	"net"
	"os"
	"time"

	"github.com/bitwisexornot/netbranch/management/internals/modules/mcpapi"
)

func main() {
	if len(os.Args) != 2 || os.Geteuid() <= 0 {
		os.Exit(1)
	}
	// Socket activation supplies a single listening descriptor. No public
	// address or caller-selected port is supported.
	file := os.NewFile(3, "observer")
	if file == nil {
		os.Exit(1)
	}
	listener, err := net.FileListener(file)
	_ = file.Close()
	if err != nil || listener.Addr().Network() != "unix" {
		os.Exit(1)
	}
	slots := make(chan struct{}, 4)
	for {
		peer, err := listener.Accept()
		if err != nil {
			os.Exit(1)
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				defer peer.Close()
				if peer.SetDeadline(time.Now().Add(500*time.Millisecond)) == nil {
					// A failed query returns no bytes. Never log request material.
					_ = mcpapi.Publish(os.Args[1], peer, peer)
				}
			}()
		default:
			_ = peer.Close()
		}
	}
}
