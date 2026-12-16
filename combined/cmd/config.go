// config.go|combined/cmd/config.go|rev 4.0.0

package cmd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	filePath "path/filepath"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	"bytes"
	nbconfig "github.com/bitwisexornot/netbranch/management/internals/server/config"
	"github.com/bitwisexornot/netbranch/management/server/types"
	nbjwt "github.com/bitwisexornot/netbranch/shared/auth/jwt"
	"github.com/bitwisexornot/netbranch/shared/distributed"
	"github.com/bitwisexornot/netbranch/shared/legacyha"
	"github.com/bitwisexornot/netbranch/shared/peerauth"
	"github.com/bitwisexornot/netbranch/util"
	"github.com/bitwisexornot/netbranch/util/crypt"
	"gopkg.in/yaml.v3"
	"io"
)

// CombinedConfig is the root configuration for the combined server.
// The combined server is primarily a Management server with optional embedded
// Signal, Relay, and STUN services.
//
// Architecture:
//   - Management: Always runs locally (this IS the management server)
//   - Signal: Runs locally by default; disabled if server.signalUri is set
//   - Relay: Runs locally by default; disabled if server.relays is set
//   - STUN: Runs locally on port 3478 by default; disabled if server.stuns is set
//
// All user-facing settings are under "server". The relay/signal/management
// fields are internal and populated automatically from server settings.
type CombinedConfig struct {
	Server ServerConfig `yaml:"server"`

	// Internal configs - populated from Server settings, not user-configurable
	Relay      RelayConfig      `yaml:"-"`
	Signal     SignalConfig     `yaml:"-"`
	Management ManagementConfig `yaml:"-"`
}

// ServerConfig contains server-wide settings
// In simplified mode, this contains all configuration
type ServerConfig struct {
	ListenAddress      string    `yaml:"listenAddress"`
	MetricsPort        int       `yaml:"metricsPort"`
	HealthcheckAddress string    `yaml:"healthcheckAddress"`
	LogLevel           string    `yaml:"logLevel"`
	LogFile            string    `yaml:"logFile"`
	TLS                TLSConfig `yaml:"tls"`

	// Simplified config fields (used when relay/signal/management sections are omitted)
	ExposedAddress string `yaml:"exposedAddress"` // Public address with protocol (e.g., "https://example.com:443")
	StunPorts      []int  `yaml:"stunPorts"`      // Local UDP ports on ListenAddress (default 3478)
	AuthSecret     string `yaml:"authSecret"`     // Shared secret for relay authentication
	DataDir        string `yaml:"dataDir"`        // Data directory for all services

	// External service overrides (simplified mode)
	// When these are set, the corresponding local service is NOT started
	// and these values are used for client configuration instead
	Stuns     []HostConfig `yaml:"stuns"`     // External STUN servers (disables local STUN)
	Relays    RelaysConfig `yaml:"relays"`    // External relay servers (disables local relay)
	SignalURI string       `yaml:"signalUri"` // External signal server (disables local signal)
	// TURNConfigFile selects external TURN and its protected REST credential inputs.
	TURNConfigFile string `yaml:"turnConfigFile" env:"-"`

	// SignalHAConfigFile selects the protected configuration for local Signal HA.
	SignalHAConfigFile string `yaml:"signalHAConfigFile" env:"-"`

	// Management settings (simplified mode)
	DisableAnonymousMetrics bool               `yaml:"disableAnonymousMetrics"`
	DisableGeoliteUpdate    bool               `yaml:"disableGeoliteUpdate"`
	DeploymentFile          string             `yaml:"deploymentFile" env:"-"`
	Identity                nbjwt.Profile      `yaml:"identity"`
	Store                   StoreConfig        `yaml:"store"`
	CacheRedisURLFile       string             `yaml:"cacheRedisURLFile"`
	ManagementHAConfigFile  string             `yaml:"managementHAConfigFile" env:"-"`
	ActivityStore           StoreConfig        `yaml:"activityStore"`
	AccessLogStore          StoreConfig        `yaml:"accessLogStore"`
	ReverseProxy            ReverseProxyConfig `yaml:"reverseProxy"`

	SupportedSyncMessageVersions           *int           `yaml:"supportedSyncMessageVersions,omitempty"`
	PerAccountSupportedSyncMessageVersions map[string]int `yaml:"perAccountSupportedSyncMessageVersions,omitempty"`

	AgentNetwork AgentNetworkConfig `yaml:"agentNetwork"`

	PeerAuth PeerAuthConfig `yaml:"peerAuth"`
}

// PeerAuthConfig controls the Signal and Relay tokens bound to the peer keys.
type PeerAuthConfig struct {
	// SigningKeyFile is Management's PEM PKCS#8 Ed25519 signing key. Set, peers that send an auth
	// key get the bound token, and the local Relay and Signal verify it with the derived public key.
	SigningKeyFile string `yaml:"signingKeyFile"`
	// Hostnames, if set, are the only hostnames the local Relay and Signal accept in proofs. They
	// share the exposed address host, so one list serves both.
	Hostnames []string `yaml:"hostnames"`
	// Required makes the local Relay and Signal refuse peers that present no bound token.
	Required bool `yaml:"required"`
	// CheckTime makes the local Relay and Signal refuse proofs signed more than
	// peerauth.DefaultSkew away from their clock. Enable only when every peer clock is in sync.
	CheckTime bool `yaml:"checkTime"`
}

// AgentNetworkConfig contains agent-network (LLM gateway) configuration.
type AgentNetworkConfig struct {
	PricingDefaultsFile string `yaml:"pricingDefaultsFile"`
}

// TLSConfig contains TLS/HTTPS settings
type TLSConfig struct {
	CertFile    string            `yaml:"certFile"`
	KeyFile     string            `yaml:"keyFile"`
	LetsEncrypt LetsEncryptConfig `yaml:"letsencrypt"`
}

// LetsEncryptConfig contains Let's Encrypt settings
type LetsEncryptConfig struct {
	Enabled    bool     `yaml:"enabled"`
	DataDir    string   `yaml:"dataDir"`
	Domains    []string `yaml:"domains"`
	Email      string   `yaml:"email"`
	AWSRoute53 bool     `yaml:"awsRoute53"`
}

// RelayConfig contains relay service settings
type RelayConfig struct {
	Enabled        bool       `yaml:"enabled"`
	ExposedAddress string     `yaml:"exposedAddress"`
	AuthSecret     string     `yaml:"authSecret"`
	LogLevel       string     `yaml:"logLevel"`
	Stun           StunConfig `yaml:"stun"`
}

// StunConfig contains embedded STUN service settings
type StunConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Ports    []int  `yaml:"ports"`
	LogLevel string `yaml:"logLevel"`
}

// SignalConfig contains signal service settings
type SignalConfig struct {
	Enabled  bool   `yaml:"enabled"`
	LogLevel string `yaml:"logLevel"`
}

// ManagementConfig contains management service settings
type ManagementConfig struct {
	Enabled                 bool               `yaml:"enabled"`
	LogLevel                string             `yaml:"logLevel"`
	DataDir                 string             `yaml:"dataDir"`
	DnsDomain               string             `yaml:"dnsDomain"`
	DisableAnonymousMetrics bool               `yaml:"disableAnonymousMetrics"`
	DisableGeoliteUpdate    bool               `yaml:"disableGeoliteUpdate"`
	DisableDefaultPolicy    bool               `yaml:"disableDefaultPolicy"`
	Stuns                   []HostConfig       `yaml:"stuns"`
	Relays                  RelaysConfig       `yaml:"relays"`
	SignalURI               string             `yaml:"signalUri"`
	Store                   StoreConfig        `yaml:"store"`
	ReverseProxy            ReverseProxyConfig `yaml:"reverseProxy"`
}

// HostConfig represents a STUN/TURN/Signal host
type HostConfig struct {
	URI      string `yaml:"uri"`
	Proto    string `yaml:"proto,omitempty"` // udp, dtls, tcp, http, https - defaults based on URI scheme
	Username string `yaml:"username,omitempty"`
	Password string `yaml:"password,omitempty"`
}

// RelaysConfig contains external relay server settings for clients
type RelaysConfig struct {
	Addresses      []string `yaml:"addresses"`
	CredentialsTTL string   `yaml:"credentialsTTL"`
	Secret         string   `yaml:"secret"`
}

// StoreConfig contains database settings
type StoreConfig struct {
	Engine        string `yaml:"engine"`
	EncryptionKey string `yaml:"encryptionKey"`
	DSN           string `yaml:"dsn"`  // Connection string for the postgres engine
	File          string `yaml:"file"` // SQLite database file path (optional, defaults to dataDir)
}

// ReverseProxyConfig contains reverse proxy settings
type ReverseProxyConfig struct {
	TrustedHTTPProxies            []string `yaml:"trustedHTTPProxies"`
	TrustedHTTPProxiesCount       uint     `yaml:"trustedHTTPProxiesCount"`
	TrustedPeers                  []string `yaml:"trustedPeers"`
	AccessLogRetentionDays        int      `yaml:"accessLogRetentionDays"`
	AccessLogCleanupIntervalHours int      `yaml:"accessLogCleanupIntervalHours"`
}

// DefaultConfig returns a CombinedConfig with default values
func DefaultConfig() *CombinedConfig {
	return &CombinedConfig{
		Server: ServerConfig{
			ListenAddress:      ":443",
			MetricsPort:        9090,
			HealthcheckAddress: ":9000",
			LogLevel:           "info",
			LogFile:            "console",
			StunPorts:          []int{3478},
			DataDir:            "/var/lib/netbranch/",
			Store: StoreConfig{
				Engine: "sqlite",
			},
		},
		Relay: RelayConfig{
			// LogLevel inherited from Server.LogLevel via ApplySimplifiedDefaults
			Stun: StunConfig{
				Enabled: false,
				Ports:   []int{3478},
				// LogLevel inherited from Server.LogLevel via ApplySimplifiedDefaults
			},
		},
		Signal: SignalConfig{
			// LogLevel inherited from Server.LogLevel via ApplySimplifiedDefaults
		},
		Management: ManagementConfig{
			DataDir: "/var/lib/netbranch/",
			Relays: RelaysConfig{
				CredentialsTTL: "12h",
			},
			Store: StoreConfig{
				Engine: "sqlite",
			},
		},
	}
}

// hasRequiredSettings returns true if the configuration has the required server settings
func (c *CombinedConfig) hasRequiredSettings() bool {
	return c.Server.ExposedAddress != ""
}

// parseExposedAddress extracts protocol, host, and host:port from the exposed address
// Input format: "https://example.com:443" or "http://example.com:8080" or "example.com:443"
// Returns: protocol ("https" or "http"), hostname only, and host:port
func parseExposedAddress(exposedAddress string) (protocol, hostname, hostPort string) {
	// Default to https if no protocol specified
	protocol = "https"
	hostPort = exposedAddress

	// Check for protocol prefix
	if strings.HasPrefix(exposedAddress, "https://") {
		protocol = "https"
		hostPort = strings.TrimPrefix(exposedAddress, "https://")
	} else if strings.HasPrefix(exposedAddress, "http://") {
		protocol = "http"
		hostPort = strings.TrimPrefix(exposedAddress, "http://")
	}

	// Extract hostname (without port)
	hostname = hostPort
	if host, _, err := net.SplitHostPort(hostPort); err == nil {
		hostname = host
	}

	return protocol, hostname, hostPort
}

// ApplySimplifiedDefaults populates internal relay/signal/management configs from server settings.
// Management is always enabled. Signal, Relay, and STUN are enabled unless external
// overrides are configured (server.signalUri, server.relays, server.stuns).
func (c *CombinedConfig) ApplySimplifiedDefaults() {
	if !c.hasRequiredSettings() {
		return
	}

	// Parse exposed address to extract protocol and hostname
	exposedProto, exposedHost, exposedHostPort := parseExposedAddress(c.Server.ExposedAddress)

	// Check for external service overrides
	hasExternalRelay := len(c.Server.Relays.Addresses) > 0
	hasExternalSignal := c.Server.SignalURI != ""
	hasExternalStuns := len(c.Server.Stuns) > 0

	// Default stunPorts to [3478] if not specified and no external STUN
	if len(c.Server.StunPorts) == 0 && !hasExternalStuns {
		c.Server.StunPorts = []int{3478}
	}

	c.applyRelayDefaults(exposedProto, exposedHostPort, hasExternalRelay, hasExternalStuns)
	c.applySignalDefaults(hasExternalSignal)
	c.applyManagementDefaults(exposedHost)

	// Auto-configure client settings (stuns, relays, signalUri)
	c.autoConfigureClientSettings(exposedProto, exposedHost, exposedHostPort, hasExternalStuns, hasExternalRelay, hasExternalSignal)
}

// ApplyAdminDefaults applies the management settings needed by admin commands even
// when the full server config is invalid and ApplySimplifiedDefaults cannot run.
func (c *CombinedConfig) ApplyAdminDefaults() {
	if c.Management.DataDir == "" || c.Management.DataDir == "/var/lib/netbranch/" {
		c.Management.DataDir = c.Server.DataDir
	}
	if c.Management.Store.Engine == "" || c.Management.Store.Engine == "sqlite" {
		if c.Server.Store.Engine != "" || c.Server.Store.File != "" || c.Server.Store.DSN != "" {
			c.Management.Store = c.Server.Store
		}
	}
}

// applyRelayDefaults configures the relay service if no external relay is configured.
func (c *CombinedConfig) applyRelayDefaults(exposedProto, exposedHostPort string, hasExternalRelay, hasExternalStuns bool) {
	if hasExternalRelay {
		return
	}

	c.Relay.Enabled = true
	relayProto := "rel"
	if exposedProto == "https" {
		relayProto = "rels"
	}
	c.Relay.ExposedAddress = fmt.Sprintf("%s://%s", relayProto, exposedHostPort)
	c.Relay.AuthSecret = c.Server.AuthSecret
	if c.Relay.LogLevel == "" {
		c.Relay.LogLevel = c.Server.LogLevel
	}

	// Enable local STUN only if no external STUN servers and stunPorts are configured
	if !hasExternalStuns && len(c.Server.StunPorts) > 0 {
		c.Relay.Stun.Enabled = true
		c.Relay.Stun.Ports = c.Server.StunPorts
		if c.Relay.Stun.LogLevel == "" {
			c.Relay.Stun.LogLevel = c.Server.LogLevel
		}
	}
}

// applySignalDefaults configures the signal service if no external signal is configured.
func (c *CombinedConfig) applySignalDefaults(hasExternalSignal bool) {
	if hasExternalSignal {
		return
	}

	c.Signal.Enabled = true
	if c.Signal.LogLevel == "" {
		c.Signal.LogLevel = c.Server.LogLevel
	}
}

// applyManagementDefaults configures the management service (always enabled).
func (c *CombinedConfig) applyManagementDefaults(exposedHost string) {
	c.Management.Enabled = true
	if c.Management.LogLevel == "" {
		c.Management.LogLevel = c.Server.LogLevel
	}
	if c.Management.DataDir == "" || c.Management.DataDir == "/var/lib/netbranch/" {
		c.Management.DataDir = c.Server.DataDir
	}
	c.Management.DnsDomain = exposedHost
	c.Management.DisableAnonymousMetrics = c.Server.DisableAnonymousMetrics
	c.Management.DisableGeoliteUpdate = c.Server.DisableGeoliteUpdate
	// Copy store config from server if not set
	if c.Management.Store.Engine == "" || c.Management.Store.Engine == "sqlite" {
		if c.Server.Store.Engine != "" {
			c.Management.Store = c.Server.Store
		}
	}

	// Copy reverse proxy config from server
	if len(c.Server.ReverseProxy.TrustedHTTPProxies) > 0 || c.Server.ReverseProxy.TrustedHTTPProxiesCount > 0 || len(c.Server.ReverseProxy.TrustedPeers) > 0 {
		c.Management.ReverseProxy = c.Server.ReverseProxy
	}
}

// autoConfigureClientSettings sets up STUN/relay/signal URIs for clients
// External overrides from server config take precedence over auto-generated values
func (c *CombinedConfig) autoConfigureClientSettings(exposedProto, exposedHost, exposedHostPort string, hasExternalStuns, hasExternalRelay, hasExternalSignal bool) {
	// Determine relay protocol from exposed protocol
	relayProto := "rel"
	if exposedProto == "https" {
		relayProto = "rels"
	}

	// Configure STUN servers for clients
	if hasExternalStuns {
		// Use external STUN servers from server config
		c.Management.Stuns = c.Server.Stuns
	} else if len(c.Server.StunPorts) > 0 && len(c.Management.Stuns) == 0 {
		// Auto-configure local STUN servers for all ports
		for _, port := range c.Server.StunPorts {
			c.Management.Stuns = append(c.Management.Stuns, HostConfig{
				URI: "stun:" + net.JoinHostPort(strings.Trim(exposedHost, "[]"), fmt.Sprintf("%d", port)),
			})
		}
	}

	// Configure relay for clients
	if hasExternalRelay {
		// Use external relay config from server
		c.Management.Relays = c.Server.Relays
	} else if len(c.Management.Relays.Addresses) == 0 {
		// Auto-configure local relay
		c.Management.Relays.Addresses = []string{
			fmt.Sprintf("%s://%s", relayProto, exposedHostPort),
		}
	}
	if c.Management.Relays.Secret == "" {
		c.Management.Relays.Secret = c.Server.AuthSecret
	}
	if c.Management.Relays.CredentialsTTL == "" {
		c.Management.Relays.CredentialsTTL = "12h"
	}

	// Configure signal for clients
	if hasExternalSignal {
		// Use external signal URI from server config
		c.Management.SignalURI = c.Server.SignalURI
	} else if c.Management.SignalURI == "" {
		// Auto-configure local signal
		c.Management.SignalURI = fmt.Sprintf("%s://%s", exposedProto, exposedHostPort)
	}
}

// LoadConfig loads the combined server configuration.
func LoadConfig(configPath string) (*CombinedConfig, error) {
	cfg := DefaultConfig()
	if configPath == "" {
		return cfg, nil
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return nil, errors.New("read Combined configuration file failed")
	}
	invalid := errors.New("failed to parse config file: invalid Combined YAML or field value")
	raw, err = legacyha.CheckCombinedYAML(raw)
	if errors.Is(err, legacyha.ErrUnavailable) {
		return nil, legacyha.ErrUnavailable
	}
	if err != nil {
		return nil, invalid
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if dec.Decode(cfg) != nil || dec.Decode(&yaml.Node{}) != io.EOF {
		return nil, invalid
	}
	cfg.ApplySimplifiedDefaults()
	return cfg, nil
}

// Validate validates the configuration
func (c *CombinedConfig) Validate() error {
	if err := c.Server.Identity.Validate(); err != nil {
		return err
	}
	if _, _, err := nbconfig.ParseListenAddress(c.Server.ListenAddress); err != nil {
		return fmt.Errorf("invalid server.listenAddress: %w", err)
	}
	if _, err := c.Server.ReverseProxy.managementConfig(); err != nil {
		return fmt.Errorf("invalid server.reverseProxy: %w", err)
	}
	if c.Server.ExposedAddress == "" {
		return fmt.Errorf("server.exposedAddress is required")
	}
	if c.Server.DataDir == "" {
		return fmt.Errorf("server.dataDir is required")
	}
	if c.Server.ManagementHAConfigFile != "" {
		store := c.Server.Store
		if store.Engine != "postgres" || store.DSN != "" || store.File != "" {
			return errors.New("management HA requires server.store.engine postgres and postgresDSNFile in the HA file; omit server.store.dsn and server.store.file")
		}
		if c.Server.ActivityStore != (StoreConfig{}) || c.Server.AccessLogStore != (StoreConfig{}) || c.Server.CacheRedisURLFile != "" {
			return errors.New("management HA requires data endpoints in the HA file; omit server.activityStore, server.accessLogStore and server.cacheRedisURLFile")
		}
	}
	if c.Server.SignalHAConfigFile != "" {
		if c.Server.SignalURI != "" {
			return fmt.Errorf("server.signalHAConfigFile requires local Signal and cannot be used with server.signalUri")
		}
		if !filePath.IsAbs(c.Server.SignalHAConfigFile) {
			return fmt.Errorf("server.signalHAConfigFile must be an absolute path")
		}
		if !c.Server.PeerAuth.Required {
			return errors.New("server.signalHAConfigFile requires server.peerAuth.required")
		}
		if !filePath.IsAbs(c.Server.PeerAuth.SigningKeyFile) {
			return errors.New("signal HA requires an absolute server.peerAuth.signingKeyFile")
		}
	}

	if err := validateSTUNPorts(c.Server.StunPorts); err != nil {
		return err
	}

	// The local relay verifies legacy tokens with authSecret until the flag day, when
	// peerAuth.required replaces it.
	hasExternalRelay := len(c.Server.Relays.Addresses) > 0
	if !hasExternalRelay && c.Server.AuthSecret == "" && !c.Server.PeerAuth.Required {
		return fmt.Errorf("server.authSecret is required when running local relay, unless server.peerAuth.required is set")
	}
	if !hasExternalRelay && c.Server.AuthSecret != "" && c.Server.PeerAuth.Required {
		return fmt.Errorf("server.authSecret and server.peerAuth.required are mutually exclusive for the local relay: drop the secret on the flag day")
	}
	if c.Server.PeerAuth.Required && c.Server.PeerAuth.SigningKeyFile == "" {
		return fmt.Errorf("server.peerAuth.required needs server.peerAuth.signingKeyFile")
	}

	return nil
}

func validateSTUNPorts(ports []int) error {
	seen := make(map[int]bool, len(ports))
	for _, port := range ports {
		if port <= 0 || port > 65535 {
			return fmt.Errorf("invalid server.stunPorts value %d: must be between 1 and 65535", port)
		}
		if seen[port] {
			return fmt.Errorf("duplicate STUN port %d in server.stunPorts", port)
		}
		seen[port] = true
	}
	return nil
}

// HasTLSCert returns true if TLS certificate files are configured
func (c *CombinedConfig) HasTLSCert() bool {
	return c.Server.TLS.CertFile != "" && c.Server.TLS.KeyFile != ""
}

// HasLetsEncrypt returns true if Let's Encrypt is configured
func (c *CombinedConfig) HasLetsEncrypt() bool {
	return c.Server.TLS.LetsEncrypt.Enabled &&
		c.Server.TLS.LetsEncrypt.DataDir != "" &&
		len(c.Server.TLS.LetsEncrypt.Domains) > 0
}

// parseExplicitProtocol parses an explicit protocol string to nbconfig.Protocol
func parseExplicitProtocol(proto string) (nbconfig.Protocol, bool) {
	switch strings.ToLower(proto) {
	case "udp":
		return nbconfig.UDP, true
	case "dtls":
		return nbconfig.DTLS, true
	case "tcp":
		return nbconfig.TCP, true
	case "http":
		return nbconfig.HTTP, true
	case "https":
		return nbconfig.HTTPS, true
	default:
		return "", false
	}
}

// parseStunProtocol determines protocol for STUN/TURN servers.
// stun: → UDP, stuns: → DTLS, turn: → UDP, turns: → DTLS
// Explicit proto overrides URI scheme. Defaults to UDP.
func parseStunProtocol(uri, proto string) nbconfig.Protocol {
	if proto != "" {
		if p, ok := parseExplicitProtocol(proto); ok {
			return p
		}
	}

	uri = strings.ToLower(uri)
	switch {
	case strings.HasPrefix(uri, "stuns:"):
		return nbconfig.DTLS
	case strings.HasPrefix(uri, "turns:"):
		return nbconfig.DTLS
	default:
		// stun:, turn:, or no scheme - default to UDP
		return nbconfig.UDP
	}
}

// parseSignalProtocol determines protocol for Signal servers.
// https:// → HTTPS, http:// → HTTP. Defaults to HTTPS.
func parseSignalProtocol(uri string) nbconfig.Protocol {
	uri = strings.ToLower(uri)
	switch {
	case strings.HasPrefix(uri, "http://"):
		return nbconfig.HTTP
	default:
		// https:// or no scheme - default to HTTPS
		return nbconfig.HTTPS
	}
}

// stripSignalProtocol removes the protocol prefix from a signal URI.
// Returns just the host:port (e.g., "selfhosted2.demo.netbranch.io:443").
func stripSignalProtocol(uri string) string {
	uri = strings.TrimPrefix(uri, "https://")
	uri = strings.TrimPrefix(uri, "http://")
	return uri
}

func buildRelayConfig(relays RelaysConfig) (*nbconfig.Relay, error) {
	var ttl time.Duration
	if relays.CredentialsTTL != "" {
		var err error
		ttl, err = time.ParseDuration(relays.CredentialsTTL)
		if err != nil {
			return nil, fmt.Errorf("invalid relay credentials TTL %q: %w", relays.CredentialsTTL, err)
		}
	}
	return &nbconfig.Relay{
		Addresses:      relays.Addresses,
		CredentialsTTL: util.Duration{Duration: ttl},
		Secret:         relays.Secret,
	}, nil
}

// managementConfig validates forwarding trust before service startup.
func (rp ReverseProxyConfig) managementConfig() (nbconfig.ReverseProxy, error) {
	proxies, err := nbconfig.ParseTrustedProxyPrefixes("trustedHTTPProxies", rp.TrustedHTTPProxies)
	if err != nil {
		return nbconfig.ReverseProxy{}, err
	}
	peers, err := nbconfig.ParseTrustedProxyPrefixes("trustedPeers", rp.TrustedPeers)
	if err != nil {
		return nbconfig.ReverseProxy{}, err
	}
	settings := nbconfig.ReverseProxy{
		TrustedHTTPProxies:            proxies,
		TrustedHTTPProxiesCount:       rp.TrustedHTTPProxiesCount,
		TrustedPeers:                  peers,
		AccessLogRetentionDays:        rp.AccessLogRetentionDays,
		AccessLogCleanupIntervalHours: rp.AccessLogCleanupIntervalHours,
	}
	return settings, settings.ValidateForwardingTrust()
}

// ToManagementConfig converts CombinedConfig to management server config
func (c *CombinedConfig) ToManagementConfig() (*nbconfig.Config, error) {
	mgmt := c.Management

	// Build STUN hosts
	var stuns []*nbconfig.Host
	for _, s := range mgmt.Stuns {
		stuns = append(stuns, &nbconfig.Host{
			URI:      s.URI,
			Proto:    parseStunProtocol(s.URI, s.Proto),
			Username: s.Username,
			Password: s.Password,
		})
	}

	// Build relay config
	var relayConfig *nbconfig.Relay
	if len(mgmt.Relays.Addresses) > 0 || mgmt.Relays.Secret != "" {
		relay, err := buildRelayConfig(mgmt.Relays)
		if err != nil {
			return nil, err
		}
		relayConfig = relay
	}

	// Build signal config
	var signalConfig *nbconfig.Host
	if mgmt.SignalURI != "" {
		signalConfig = &nbconfig.Host{
			URI:   stripSignalProtocol(mgmt.SignalURI),
			Proto: parseSignalProtocol(mgmt.SignalURI),
		}
	}

	// Build store config
	storeConfig := nbconfig.StoreConfig{
		Engine: types.Engine(mgmt.Store.Engine),
	}

	reverseProxy, err := mgmt.ReverseProxy.managementConfig()
	if err != nil {
		return nil, fmt.Errorf("invalid server.reverseProxy: %w", err)
	}

	// Build HTTP config (required, even if empty)
	httpConfig := &nbconfig.HttpServerConfig{}

	return &nbconfig.Config{
		Stuns:                              stuns,
		Relay:                              relayConfig,
		Signal:                             signalConfig,
		Datadir:                            mgmt.DataDir,
		DataStoreEncryptionKey:             mgmt.Store.EncryptionKey,
		HttpConfig:                         httpConfig,
		StoreConfig:                        storeConfig,
		CacheRedisURLFile:                  c.Server.CacheRedisURLFile,
		ManagementHAConfigFile:             c.Server.ManagementHAConfigFile,
		TURNConfigFile:                     c.Server.TURNConfigFile,
		ReverseProxy:                       reverseProxy,
		DisableDefaultPolicy:               mgmt.DisableDefaultPolicy,
		Identity:                           c.Server.Identity,
		DeploymentFile:                     c.Server.DeploymentFile,
		HighestSupportedSyncMessageVersion: c.Server.SupportedSyncMessageVersions,
		PerAccountHighestSupportedSyncMessageVersion: c.Server.PerAccountSupportedSyncMessageVersions,
		AgentNetwork: nbconfig.AgentNetwork{
			PricingDefaultsFile: c.Server.AgentNetwork.PricingDefaultsFile,
		},
		PeerAuth: nbconfig.PeerAuth{
			SigningKeyFile: c.Server.PeerAuth.SigningKeyFile,
		},
	}, nil
}

// EnsureEncryptionKey generates an encryption key if not set.
// Unlike management server, we don't write back to the config file.
func EnsureEncryptionKey(ctx context.Context, cfg *nbconfig.Config) error {
	if cfg.DataStoreEncryptionKey != "" {
		return nil
	}
	if cfg.ManagementHAConfigFile != "" {
		return errors.New("management HA requires server.store.encryptionKey to be shared through the configuration file")
	}

	log.WithContext(ctx).Infof("DataStoreEncryptionKey is not set, generating a new key")
	key, err := crypt.GenerateKey()
	if err != nil {
		return fmt.Errorf("failed to generate datastore encryption key: %v", err)
	}
	cfg.DataStoreEncryptionKey = key
	log.WithContext(ctx).Warn("generated an ephemeral datastore encryption key; configure server.store.encryptionKey for persistent state")

	return nil
}

// EnsurePeerAuthSigningKey requires a preprovisioned issuer key for Signal HA.
// Generating a key independently on each replica would split the trust domain.
// Single-instance deployments may generate a local key on first use.
func EnsurePeerAuthSigningKey(ctx context.Context, cfg *CombinedConfig) error {
	path := cfg.Server.PeerAuth.SigningKeyFile
	if cfg.Server.SignalHAConfigFile != "" {
		data, err := distributed.ReadPrivateFile(path, 16384)
		if err != nil {
			return fmt.Errorf("preprovisioned signal HA peer signing key: %w", err)
		}
		defer clear(data)
		key, err := peerauth.ParseSigningKeyPEM(data)
		clear(key)
		if err != nil {
			return errors.New("signal HA peer signing key must be an Ed25519 PKCS#8 PEM")
		}
		return nil
	}
	if path == "" {
		return nil
	}
	if _, err := os.Stat(path); err == nil || !os.IsNotExist(err) {
		return err
	}

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate peer auth signing key: %w", err)
	}
	data, err := peerauth.MarshalSigningKeyPEM(key)
	if err != nil {
		return err
	}
	if err := util.WriteBytesWithRestrictedPermission(ctx, path, data); err != nil {
		return fmt.Errorf("write peer auth signing key: %w", err)
	}
	log.Info("generated peer auth signing key at its configured path")
	return nil
}

// LogConfigInfo logs informational messages about the loaded configuration
func LogConfigInfo(cfg *nbconfig.Config) {
	if cfg.Relay != nil {
		log.WithField("count", len(cfg.Relay.Addresses)).Info("Relay endpoints configured")
	}
}
