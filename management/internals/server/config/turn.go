// turn.go|management/internals/server/config/turn.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/pion/stun/v3"
	"gopkg.in/yaml.v3"

	"github.com/netbirdio/netbird/shared/distributed"
	"github.com/netbirdio/netbird/util"
)

var turnSharedSecret = regexp.MustCompile(`^[A-Za-z0-9+/=_-]{32,}$`)
var turnDNSName = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$`)

// LoadTURNConfig enables coturn REST authentication from protected inputs.
// Existing standalone inline TURN configuration continues to work when no
// file is configured. Read into a local value to leave Config unchanged on error.
func (c *Config) LoadTURNConfig() error {
	if c.TURNConfigFile == "" {
		return nil
	}
	if c.TURNConfig != nil {
		return errors.New("choose a protected TURNConfigFile or inline TURNConfig")
	}
	data, err := distributed.ReadPrivateFile(c.TURNConfigFile, 16*1024)
	if err != nil {
		return fmt.Errorf("TURN configuration file: %w", err)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var settings struct {
		SecretFile     string   `yaml:"secretFile"`
		CredentialsTTL string   `yaml:"credentialsTTL"`
		URIs           []string `yaml:"uris"`
	}
	if err := decoder.Decode(&settings); err != nil {
		return errors.New("invalid protected TURN configuration or unknown setting")
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("protected TURN configuration requires one document")
	}
	ttl, err := time.ParseDuration(settings.CredentialsTTL)
	if err != nil || ttl < 2*time.Second {
		return errors.New("TURN credentialsTTL must be an explicit duration of at least 2s")
	}
	secret, err := ReadManagementHASecret("TURN secretFile", settings.SecretFile)
	if err != nil {
		return err
	}
	if !turnSharedSecret.MatchString(secret) {
		return errors.New("TURN secretFile must contain at least 32 base64, URL-safe or hexadecimal characters")
	}
	if len(settings.URIs) == 0 {
		return errors.New("TURN configuration requires at least one TURN URI")
	}
	turns := make([]*Host, 0, len(settings.URIs))
	seen := make(map[string]struct{}, len(settings.URIs))
	for _, rawURI := range settings.URIs {
		host, err := parseTURNEndpoint(rawURI)
		if err != nil {
			return err
		}
		if _, found := seen[host.URI]; found {
			return errors.New("duplicate TURN URI")
		}
		seen[host.URI] = struct{}{}
		turns = append(turns, host)
	}
	c.TURNConfig = &TURNConfig{TimeBasedCredentials: true, CredentialsTTL: util.Duration{Duration: ttl}, Secret: secret, Turns: turns}
	return nil
}

func parseTURNEndpoint(rawURI string) (*Host, error) {
	invalid := errors.New("invalid TURN URI: expected turn: or turns: with a host and valid transport")
	address, query, hasQuery := strings.Cut(rawURI, "?")
	if strings.ContainsAny(address, "@/#\\ \t\r\n&%=") || (hasQuery && query != "transport=udp" && query != "transport=tcp") {
		return nil, invalid
	}
	endpoint, err := stun.ParseURI(rawURI)
	if err != nil || (endpoint.Scheme != stun.SchemeTypeTURN && endpoint.Scheme != stun.SchemeTypeTURNS) || endpoint.Port < 1 || endpoint.Port > 65535 || !validTURNHost(endpoint.Host) {
		return nil, invalid
	}
	protocol := UDP
	if endpoint.Proto == stun.ProtoTypeTCP {
		protocol = TCP
	} else if endpoint.Scheme == stun.SchemeTypeTURNS {
		protocol = DTLS
	}
	endpoint.Host = strings.ToLower(endpoint.Host)
	return &Host{URI: endpoint.String(), Proto: protocol}, nil
}

func validTURNHost(host string) bool {
	if address, err := netip.ParseAddr(host); err == nil {
		return address.Zone() == ""
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) > 63 || !turnDNSName.MatchString(label) {
			return false
		}
	}
	return true
}
