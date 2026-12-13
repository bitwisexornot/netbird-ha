// listener.go|management/internals/server/config/listener.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package config

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
)

// ParseListenAddress validates an explicit service bind address. An empty host
// preserves the wildcard bind used by existing configurations.
func ParseListenAddress(value string) (string, int, error) {
	host, service, err := net.SplitHostPort(value)
	if err != nil {
		return "", 0, errors.New("listen address must have an IP and numeric port")
	}
	if host != "" {
		if addr, err := netip.ParseAddr(host); err != nil || addr.Zone() != "" {
			return "", 0, errors.New("listen address host must be a literal IP")
		}
	}
	port, err := strconv.ParseUint(service, 10, 16)
	if err != nil || port == 0 {
		return "", 0, errors.New("listen address port must be between 1 and 65535")
	}
	return host, int(port), nil
}
