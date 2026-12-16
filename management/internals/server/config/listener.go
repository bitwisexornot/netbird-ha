// listener.go|management/internals/server/config/listener.go|rev 4.0.0

package config

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
)

// ServicePort requires one concrete address at runtime. The configuration
// reader alone can parse historical wildcard selectors for offline migration.
func ServicePort(value string) (int, error) {
	host, port, err := ParseListenAddress(value)
	if err != nil {
		return 0, err
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Is4In6() || (!addr.IsLoopback() && !addr.IsGlobalUnicast()) || net.JoinHostPort(addr.String(), strconv.Itoa(port)) != value {
		return 0, errors.New("expected a canonical unicast IP address and port")
	}
	return port, nil
}

// ParseListenAddress validates the syntax and numeric port.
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
