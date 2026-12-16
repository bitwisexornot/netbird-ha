package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"

	"strings"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/acme"

	"github.com/bitwisexornot/netbranch/shared/externalipmap"
	"github.com/bitwisexornot/netbranch/shared/management/domain"
	"github.com/bitwisexornot/netbranch/shared/profiling"

	"github.com/bitwisexornot/netbranch/client/embed"
	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/types"
	"github.com/bitwisexornot/netbranch/proxy"
	nbacme "github.com/bitwisexornot/netbranch/proxy/internal/acme"
	"github.com/bitwisexornot/netbranch/proxy/internal/resource"
	"github.com/bitwisexornot/netbranch/trustedproxy"
	"github.com/bitwisexornot/netbranch/util"
)

const (
	applicationName = "proxy"
)

const DefaultManagementURL = "https://api.netbranch.invalid:443"

var (
	Version   = "dev"
	Commit    = "unknown"
	BuildDate = "unknown"
	GoVersion = "unknown"
)

var (
	logLevel              string
	debugLogs             bool
	mgmtAddr              string
	addr                  string
	proxyDomain           string
	maxDialTimeout        time.Duration
	maxSessionIdleTimeout time.Duration
	certDir               string
	acmeCerts             bool
	acmeAddr              string
	acmeDir               string
	acmeEABKID            string
	acmeEABHMACKey        string
	acmeChallengeType     string
	debugEndpoint         bool
	debugEndpointAddr     string
	healthAddr            string
	forwardedProto        string
	trustedProxies        string
	certFile              string
	certKeyFile           string
	certLockMethod        string
	wildcardCertDir       string
	wgPort                uint16
	externalIPMap         []string
	proxyProtocol         bool
	preSharedKey          string
	supportsCustomPorts   bool
	requireSubdomain      bool
	private               bool
	privateConfig         string
	geoDataDir            string
	crowdsecAPIURL        string
	crowdsecAPIKey        string
)

var rootCmd = &cobra.Command{
	Use:          "proxy",
	Short:        "NetBranch reverse proxy server",
	Long:         "NetBranch reverse proxy server for proxying traffic to NetBranch networks.",
	Version:      Version,
	SilenceUsage: true,
	RunE:         runServer,
}

func init() {
	rootCmd.PersistentFlags().StringVar(&logLevel, "log-level", "info", "Log level: panic, fatal, error, warn, info, debug, trace")
	rootCmd.PersistentFlags().BoolVar(&debugLogs, "debug", false, "Enable debug logs")
	_ = rootCmd.PersistentFlags().MarkDeprecated("debug", "use --log-level instead")
	rootCmd.Flags().StringVar(&mgmtAddr, "mgmt", DefaultManagementURL, "Management address to connect to")
	rootCmd.Flags().StringVar(&addr, "addr", ":443", "Reverse proxy address to listen on")
	rootCmd.Flags().StringVar(&proxyDomain, "domain", "", "The Domain at which this proxy will be reached. e.g., netbranch.example.com")
	rootCmd.Flags().StringVar(&certDir, "cert-dir", "./certs", "Directory to store certificates")
	rootCmd.Flags().BoolVar(&acmeCerts, "acme-certs", false, "Generate ACME certificates automatically")
	rootCmd.Flags().StringVar(&acmeAddr, "acme-addr", ":80", "HTTP address for ACME HTTP-01 challenges (only used when acme-challenge-type is http-01)")
	rootCmd.Flags().StringVar(&acmeDir, "acme-dir", acme.LetsEncryptURL, "URL of ACME challenge directory")
	rootCmd.Flags().StringVar(&acmeEABKID, "acme-eab-kid", "", "ACME EAB KID for account registration")
	rootCmd.Flags().StringVar(&acmeEABHMACKey, "acme-eab-hmac-key", "", "ACME EAB HMAC key for account registration")
	rootCmd.Flags().StringVar(&acmeChallengeType, "acme-challenge-type", "tls-alpn-01", "ACME challenge type: tls-alpn-01 (default, port 443 only) or http-01 (requires port 80)")
	rootCmd.Flags().BoolVar(&debugEndpoint, "debug-endpoint", false, "Enable debug HTTP endpoint")
	rootCmd.Flags().StringVar(&debugEndpointAddr, "debug-endpoint-addr", "localhost:8444", "Address for the debug HTTP endpoint")
	rootCmd.Flags().StringVar(&healthAddr, "health-addr", "localhost:8080", "Address for the health probe endpoint (liveness/readiness/startup)")
	rootCmd.Flags().StringVar(&forwardedProto, "forwarded-proto", "auto", "X-Forwarded-Proto value for backends: auto, http, or https")
	rootCmd.Flags().StringVar(&trustedProxies, "trusted-proxies", "", "Comma-separated list of trusted upstream proxy CIDR ranges (e.g. '10.0.0.0/8,192.168.1.1')")
	rootCmd.Flags().StringVar(&certFile, "cert-file", "tls.crt", "TLS certificate filename within the certificate directory")
	rootCmd.Flags().StringVar(&certKeyFile, "cert-key-file", "tls.key", "TLS certificate key filename within the certificate directory")
	rootCmd.Flags().StringVar(&certLockMethod, "cert-lock-method", "auto", "Certificate lock method for cross-replica coordination: auto, flock, or k8s-lease")
	rootCmd.Flags().StringVar(&wildcardCertDir, "wildcard-cert-dir", "", "Directory containing wildcard certificate pairs (<name>.crt/<name>.key). Wildcard patterns are extracted from SANs automatically")
	rootCmd.Flags().Uint16Var(&wgPort, "wg-port", 0, "WireGuard listen port (0 = random). Fixed port only works with single-account deployments")
	rootCmd.Flags().StringSliceVar(&externalIPMap, "external-ip-map", nil, "Comma-separated external IPs to advertise as ICE candidates, as IP or IP/internal-IP-or-interface (e.g. '203.0.113.5/10.0.0.5'). Requires a fixed --wg-port forwarded on the NAT")
	rootCmd.Flags().BoolVar(&proxyProtocol, "proxy-protocol", false, "Enable PROXY protocol on TCP listeners to preserve client IPs behind L4 proxies")
	rootCmd.Flags().StringVar(&preSharedKey, "preshared-key", "", "Define a pre-shared key for the tunnel between proxy and peers")
	rootCmd.Flags().BoolVar(&supportsCustomPorts, "supports-custom-ports", true, "Whether the proxy can bind arbitrary ports for UDP/TCP passthrough")
	rootCmd.Flags().BoolVar(&requireSubdomain, "require-subdomain", false, "Require a subdomain label in front of the cluster domain")
	rootCmd.Flags().StringVar(&privateConfig, "private-config", resource.ProfilePath, "Protected private resource profile")
	rootCmd.Flags().BoolVar(&private, "private", false, "Serve approved private HTTP resources using the protected file profile")
	rootCmd.Flags().DurationVar(&maxDialTimeout, "max-dial-timeout", 0, "Cap per-service backend dial timeout (0 = no cap)")
	rootCmd.Flags().DurationVar(&maxSessionIdleTimeout, "max-session-idle-timeout", 0, "Cap per-service session idle timeout (0 = no cap)")
	rootCmd.Flags().StringVar(&geoDataDir, "geo-data-dir", "/var/lib/netbranch/geolocation", "Directory for the GeoLite2 MMDB file (auto-downloaded if missing)")
	rootCmd.Flags().StringVar(&crowdsecAPIURL, "crowdsec-api-url", "", "CrowdSec LAPI URL for IP reputation checks")
	rootCmd.Flags().StringVar(&crowdsecAPIKey, "crowdsec-api-key", "", "CrowdSec bouncer API key")
}

// Execute runs the root command.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

// SetVersionInfo sets version information for the CLI.
func SetVersionInfo(version, commit, buildDate, goVersion string) {
	Version = version
	Commit = commit
	BuildDate = buildDate
	GoVersion = goVersion
	rootCmd.Version = version
	rootCmd.SetVersionTemplate("Version: {{.Version}}, Commit: " + Commit + ", BuildDate: " + BuildDate + ", Go: " + GoVersion + "\n")
}

func runServer(cmd *cobra.Command, args []string) error {
	raw, readErr := deployment.ReadSecret("/etc/netbranch/proxy.token")

	proxyToken := strings.TrimSuffix(string(raw), "\n")
	clear(raw)
	if readErr != nil || types.PlainProxyToken(proxyToken).Validate() != nil {
		return fmt.Errorf("invalid protected proxy token file")
	}
	if private {
		_, cluster, address, _, err := resource.Bootstrap(privateConfig)
		if err != nil {
			return fmt.Errorf("invalid private enrollment")
		}
		proxyDomain, mgmtAddr = cluster, address
	}

	level := logLevel
	if debugLogs {
		level = "debug"
	}
	logger := log.New()

	_ = util.InitLogger(logger, level, util.LogConsole)

	logger.Infof("configured log level: %s", level)

	if !private {
		stopProfiling := profiling.Start(applicationName)
		defer stopProfiling()
	}

	var perf embed.Performance

	switch forwardedProto {
	case "auto", "http", "https":
	default:
		return fmt.Errorf("invalid --forwarded-proto value %q: must be auto, http, or https", forwardedProto)
	}

	_, err := domain.ValidateDomains([]string{proxyDomain})
	if err != nil {
		return fmt.Errorf("invalid domain value %q: %w", proxyDomain, err)
	}

	parsedTrustedProxies, err := trustedproxy.Parse(trustedProxies)
	if err != nil {
		return fmt.Errorf("invalid --trusted-proxies: %w", err)
	}

	for i := range externalIPMap {
		externalIPMap[i] = strings.TrimSpace(externalIPMap[i])
	}
	if err := externalipmap.Validate(externalIPMap); err != nil {
		return fmt.Errorf("invalid --external-ip-map: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	srv := proxy.New(ctx, proxy.Config{
		ListenAddr:               addr,
		Logger:                   logger,
		Version:                  Version,
		ManagementAddress:        mgmtAddr,
		ProxyURL:                 proxyDomain,
		ProxyToken:               proxyToken,
		CertificateDirectory:     certDir,
		CertificateFile:          certFile,
		CertificateKeyFile:       certKeyFile,
		GenerateACMECertificates: acmeCerts,
		ACMEChallengeAddress:     acmeAddr,
		ACMEDirectory:            acmeDir,
		ACMEEABKID:               acmeEABKID,
		ACMEEABHMACKey:           acmeEABHMACKey,
		ACMEChallengeType:        acmeChallengeType,
		DebugEndpointEnabled:     debugEndpoint,
		DebugEndpointAddress:     debugEndpointAddr,
		HealthAddr:               healthAddr,
		ForwardedProto:           forwardedProto,
		TrustedProxies:           parsedTrustedProxies,
		CertLockMethod:           nbacme.CertLockMethod(certLockMethod),
		WildcardCertDir:          wildcardCertDir,
		WireguardPort:            wgPort,
		NATExternalIPs:           externalIPMap,
		Performance:              perf,
		ProxyProtocol:            proxyProtocol,
		PreSharedKey:             preSharedKey,
		SupportsCustomPorts:      supportsCustomPorts,
		RequireSubdomain:         requireSubdomain,
		Private:                  private,
		PrivateConfigFile:        privateConfig,
		MaxDialTimeout:           maxDialTimeout,
		MaxSessionIdleTimeout:    maxSessionIdleTimeout,
		MappingBatchWatchdog:     0,
		GeoDataDir:               geoDataDir,
		CrowdSecAPIURL:           crowdsecAPIURL,
		CrowdSecAPIKey:           crowdsecAPIKey,
	})

	return srv.ListenAndServe(ctx, addr)
}
