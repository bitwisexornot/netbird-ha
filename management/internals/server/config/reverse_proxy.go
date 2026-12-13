// reverse_proxy.go | management/internals/server/config/reverse_proxy.go | rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package config

import (
	"errors"
	"fmt"
	"math"
	"net/netip"

	"github.com/netbirdio/netbird/trustedproxy"
)

// ParseTrustedProxyPrefixes parses the CIDRs from the Combined configuration.
// Diagnostics identify the setting and index without echoing file contents.
func ParseTrustedProxyPrefixes(field string, values []string) ([]netip.Prefix, error) {
	if len(values) == 0 {
		return nil, nil
	}
	prefixes := make([]netip.Prefix, 0, len(values))
	for i, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, fmt.Errorf("%s[%d] must be a valid IP CIDR", field, i)
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

// ValidateForwardingTrust checks both the Combined and standalone settings
// before their listeners start. An empty list grants no forwarding trust.
func (rp ReverseProxy) ValidateForwardingTrust() error {
	if err := trustedproxy.FromPrefixes(rp.TrustedPeers).ValidateForwardingTrust(); err != nil {
		return fmt.Errorf("trustedPeers: %w", err)
	}
	if err := trustedproxy.FromPrefixes(rp.TrustedHTTPProxies).ValidateForwardingTrust(); err != nil {
		return fmt.Errorf("trustedHTTPProxies: %w", err)
	}
	if rp.TrustedHTTPProxiesCount > 0 && len(rp.TrustedPeers) == 0 {
		return errors.New("trustedHTTPProxiesCount requires explicit trustedPeers")
	}
	if rp.TrustedHTTPProxiesCount > math.MaxInt {
		return errors.New("trustedHTTPProxiesCount is out of range")
	}
	return nil
}
