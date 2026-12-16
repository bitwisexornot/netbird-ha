// env.go|signal/cmd/env.go|rev 4.0.0

package cmd

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/bitwisexornot/netbranch/shared/distributed"
)

// listenerHost replaces inherited network settings with a protected literal.
// Omission is deliberately local. A malformed selection must never widen it.
func listenerHost(path string, selected bool) (string, error) {
	if !selected {
		return "127.0.0.1", nil
	}
	data, err := distributed.ReadPrivateFile(path, 64)
	if err != nil {
		return "", err
	}
	return literalHost(strings.TrimSuffix(string(data), "\n"))
}

func literalHost(host string) (string, error) {
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" || addr.Is4In6() || addr.String() != host || !(addr.IsGlobalUnicast() || addr.IsLoopback()) {
		return "", errors.New("expected one canonical unicast or loopback IP address")
	}
	return host, nil
}

func challengeAddress(primary, selection string) (string, error) {
	if selection == defaultLetsencryptListenAddress {
		return net.JoinHostPort(primary, "443"), nil
	}
	host, port, err := net.SplitHostPort(selection)
	if err != nil {
		return "", err
	}
	if _, err = literalHost(host); err != nil {
		return "", err
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 || strconv.FormatUint(p, 10) != port {
		return "", errors.New("invalid challenge port")
	}
	return selection, nil
}
