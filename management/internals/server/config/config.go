package config

import (
	"net/netip"

	"github.com/bitwisexornot/netbranch/management/server/types"
	nbjwt "github.com/bitwisexornot/netbranch/shared/auth/jwt"

	"github.com/bitwisexornot/netbranch/util"
)

type (
	// Protocol type
	Protocol string
)

const (
	UDP   Protocol = "udp"
	DTLS  Protocol = "dtls"
	TCP   Protocol = "tcp"
	HTTP  Protocol = "http"
	HTTPS Protocol = "https"
)

var MgmtConfigPath string

// Config of the Management service
type Config struct {
	Stuns      []*Host
	TURNConfig *TURNConfig
	Relay      *Relay
	Signal     *Host

	// TURNConfigFile contains protected TURN REST settings and a secret file reference.
	TURNConfigFile string

	PeerAuth PeerAuth

	Datadir                string
	DataStoreEncryptionKey string
	// ListenAddress optionally binds standalone Management to a literal IP and port.
	ListenAddress string

	HttpConfig *HttpServerConfig

	Identity       nbjwt.Profile
	DeploymentFile string

	DeviceAuthorizationFlow *DeviceAuthorizationFlow `json:"-"`

	StoreConfig StoreConfig

	// CacheRedisURLFile is a private file containing the shared-cache Redis URL.
	CacheRedisURLFile string

	// ManagementHAConfigFile is an absolute path to protected Management HA settings.
	ManagementHAConfigFile string

	ReverseProxy ReverseProxy

	AgentNetwork AgentNetwork

	// disable default all-to-all policy
	DisableDefaultPolicy bool

	HighestSupportedSyncMessageVersion *int

	PerAccountHighestSupportedSyncMessageVersion map[string]int
}

// TURNConfig is a config of the TURNCredentialsManager
type TURNConfig struct {
	TimeBasedCredentials bool
	CredentialsTTL       util.Duration
	Secret               string
	Turns                []*Host
}

// Relay configuration type
type Relay struct {
	Addresses      []string
	CredentialsTTL util.Duration
	Secret         string
}

// PeerAuth configures the Signal and Relay tokens bound to the peer's WireGuard and auth keys.
type PeerAuth struct {
	// SigningKeyFile is the PEM PKCS#8 Ed25519 private key that signs the bound token. Set, every
	// peer that sends an auth key gets the bound token instead of the legacy relay token; unset,
	// peers keep the legacy relay token. Set it only once every Relay and Signal lists its public
	// key in --peer-auth-public-keys. A set but unreadable file fails startup.
	SigningKeyFile string
}

// HttpServerConfig is a config of the HTTP Management service server
type HttpServerConfig struct {
	LetsEncryptDomain string
	// CertFile is the location of the certificate
	CertFile string
	// CertKey is the location of the certificate private key
	CertKey string
}

// Host represents a Netbranch host (e.g. STUN, TURN, Signal)
type Host struct {
	Proto Protocol
	// URI e.g. turns://stun.netbranch.invalid:4430 or signal.netbranch.invalid:10000
	URI      string
	Username string
	Password string
}

// DeviceAuthorizationFlow is an empty compatibility argument for internal map formatters.
// No credential configuration is accepted or transmitted.
type DeviceAuthorizationFlow struct{}

type StoreConfig struct {
	Engine types.Engine
}

// AgentNetwork contains agent-network (LLM gateway) configuration.
type AgentNetwork struct {
	// PricingDefaultsFile is the path to the YAML file holding the default
	// LLM pricing table (defaults_llm_pricing.yaml). A relative path is
	// resolved against <Datadir>, so a bare filename lands alongside the
	// store. Empty falls back to probing <Datadir>/defaults_llm_pricing.yaml;
	// with no file present the compiled-in defaults serve. Schema: surface ("openai"/"anthropic"/
	// "bedrock") -> model -> rates in USD per 1k tokens (input_per_1k,
	// output_per_1k, and the optional cached_input_per_1k /
	// cache_read_per_1k / cache_creation_per_1k). File entries replace the
	// compiled-in entry for the same surface+model whole; everything else
	// keeps the compiled-in rates. The file is re-read periodically (mtime
	// poll), and the live table feeds both the synthesizer (what proxies
	// bill with) and the dashboard's catalog endpoint (what model rows
	// prefill with). An explicitly configured path that fails to load
	// fails startup; runtime reload errors keep the previous table.
	PricingDefaultsFile string
}

// ReverseProxy contains reverse proxy configuration in front of management.
type ReverseProxy struct {
	// TrustedHTTPProxies holds the allowed HTTP proxy CIDRs and gRPC forwarding-chain CIDRs.
	TrustedHTTPProxies []netip.Prefix

	// TrustedHTTPProxiesCount specifies the count of trusted HTTP proxies between the internet
	// and the server. When using the trusted proxy count method to extract the real IP address,
	// the middleware will search the X-Forwarded-For IP list from the rightmost by this count
	// minus one.
	TrustedHTTPProxiesCount uint

	// TrustedPeers holds the immediate proxy CIDRs permitted to supply gRPC forwarding metadata.
	// An empty list uses the remote socket address for every gRPC peer.
	TrustedPeers []netip.Prefix

	// AccessLogRetentionDays specifies the number of days to retain access logs.
	// Logs older than this duration will be automatically deleted during cleanup.
	// A value of 0 will default to 7 days. Negative means logs are kept indefinitely (no cleanup).
	AccessLogRetentionDays int

	// AccessLogCleanupIntervalHours specifies how often (in hours) to run the cleanup routine.
	// Defaults to 24 hours if not set or set to 0.
	AccessLogCleanupIntervalHours int
}
