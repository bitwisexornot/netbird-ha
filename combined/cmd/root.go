// root.go|combined/cmd/root.go|rev 4.0.0

package cmd

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/go-multierror"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"go.opentelemetry.io/otel/metric"
	"google.golang.org/grpc"

	"github.com/bitwisexornot/netbranch/encryption"
	agentnetworkpricing "github.com/bitwisexornot/netbranch/management/internals/modules/agentnetwork/pricing"
	accesslogsmanager "github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/accesslogs/manager"
	mgmtServer "github.com/bitwisexornot/netbranch/management/internals/server"
	nbconfig "github.com/bitwisexornot/netbranch/management/internals/server/config"
	"github.com/bitwisexornot/netbranch/management/server/telemetry"
	"github.com/bitwisexornot/netbranch/relay/healthcheck"
	relayServer "github.com/bitwisexornot/netbranch/relay/server"
	"github.com/bitwisexornot/netbranch/relay/server/listener"
	"github.com/bitwisexornot/netbranch/relay/server/listener/ws"
	"github.com/bitwisexornot/netbranch/shared/distributed"
	"github.com/bitwisexornot/netbranch/shared/legacyha"
	syncgrpc "github.com/bitwisexornot/netbranch/shared/management/grpc"
	sharedMetrics "github.com/bitwisexornot/netbranch/shared/metrics"
	"github.com/bitwisexornot/netbranch/shared/peerauth"
	"github.com/bitwisexornot/netbranch/shared/relay/auth"
	"github.com/bitwisexornot/netbranch/shared/signal/proto"
	signalServer "github.com/bitwisexornot/netbranch/signal/server"
	"github.com/bitwisexornot/netbranch/stun"
	"github.com/bitwisexornot/netbranch/trustedproxy"
	"github.com/bitwisexornot/netbranch/util"
	"github.com/bitwisexornot/netbranch/util/wsproxy"
	wsproxyserver "github.com/bitwisexornot/netbranch/util/wsproxy/server"
)

var (
	configPath string
	config     *CombinedConfig

	rootCmd = &cobra.Command{
		Use:   "combined",
		Short: "Combined Netbranch server (Management + Signal + Relay + STUN)",
		Long: `Combined Netbranch server for self-hosted deployments.

All services (Management, Signal, Relay) are multiplexed on a single port.
Optional STUN server runs on separate UDP ports.

Configuration is loaded from the file specified with --config.
Embedded STUN uses the IP from server.listenAddress and server.stunPorts.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE:          execute,
	}
)

func init() {
	rootCmd.PersistentFlags().StringVarP(&configPath, "config", "c", "", "path to configuration file (required)")
	_ = rootCmd.MarkPersistentFlagRequired("config")

	rootCmd.AddCommand(newAdminCommands())
	rootCmd.AddCommand(newLegacyTokenCommand())
}

func RootCmd() *cobra.Command {
	return rootCmd
}

func Execute() error {
	return rootCmd.Execute()
}

func execute(cmd *cobra.Command, _ []string) (result error) {
	ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := legacyha.RequireDisabled(false); err != nil {
		return err
	}
	if err := initializeConfig(); err != nil {
		return err
	}

	// Management is required as the base server when signal or relay are enabled.
	if (config.Signal.Enabled || config.Relay.Enabled) && !config.Management.Enabled {
		return fmt.Errorf("management must be enabled when signal or relay are enabled (provides the base HTTP server)")
	}
	servers, err := createAllServers(ctx, config)
	if err != nil {
		return err
	}

	// Management.Stop closes the HTTP listener and waits for its Serve result.
	// Keep that path alive until it has observed the closure.
	managementCtx, cancelManagement := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelManagement()
	var wg sync.WaitGroup
	defer func() {
		stop()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		result = errors.Join(result, servers.shutdown(shutdownCtx))
		wg.Wait()
	}()

	setupServerHooks(servers, config)
	if servers.mgmtSrv != nil {
		if err := servers.mgmtSrv.Start(managementCtx); err != nil {
			return fmt.Errorf("failed to start management server: %w", err)
		}
		servers.managementStarted = true
	}

	errCh := make(chan error, 1)
	servers.start(&wg, errCh)
	select {
	case <-ctx.Done():
		return nil
	case err := <-errCh:
		return err
	}
}

// initializeConfig loads and validates the configuration, then initializes logging.
func applyServerStoreEnv(storeConfig StoreConfig) {
	if dsn := storeConfig.DSN; dsn != "" && strings.EqualFold(storeConfig.Engine, "postgres") {
		os.Setenv("NB_STORE_ENGINE_POSTGRES_DSN", dsn)
	}
	if file := storeConfig.File; file != "" {
		os.Setenv("NB_STORE_ENGINE_SQLITE_FILE", file)
	}
}

func applyActivityStoreEnv(storeConfig StoreConfig) error {
	if engine := storeConfig.Engine; engine != "" {
		engineLower := strings.ToLower(engine)
		if engineLower == "postgres" && storeConfig.DSN == "" {
			return fmt.Errorf("activityStore.dsn is required when activityStore.engine is postgres")
		}
		os.Setenv("NB_ACTIVITY_EVENT_STORE_ENGINE", engineLower)
		if dsn := storeConfig.DSN; dsn != "" {
			os.Setenv("NB_ACTIVITY_EVENT_POSTGRES_DSN", dsn)
		}
	}
	if file := storeConfig.File; file != "" {
		os.Setenv("NB_ACTIVITY_EVENT_SQLITE_FILE", file)
	}
	return nil
}

// applyAccessLogStoreEnv leaves unset fields to follow the main store, so a
// postgres engine without a DSN reuses the main store DSN.
func applyAccessLogStoreEnv(storeConfig StoreConfig) {
	if engine := storeConfig.Engine; engine != "" {
		os.Setenv(accesslogsmanager.StoreEngineEnv, strings.ToLower(engine))
	}
	if dsn := storeConfig.DSN; dsn != "" {
		os.Setenv(accesslogsmanager.PostgresDSNEnv, dsn)
	}
	if file := storeConfig.File; file != "" {
		os.Setenv(accesslogsmanager.SqliteFileEnv, file)
	}
}

func initializeConfig() error {
	var err error
	config, err = LoadConfig(configPath)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}

	if err := config.Validate(); err != nil {
		return fmt.Errorf("invalid config: %w", err)
	}

	if err := util.InitLog(config.Server.LogLevel, config.Server.LogFile); err != nil {
		return fmt.Errorf("failed to initialize log: %w", err)
	}

	if config.Server.ManagementHAConfigFile == "" {
		applyServerStoreEnv(config.Server.Store)
		if err := applyActivityStoreEnv(config.Server.ActivityStore); err != nil {
			return err
		}
		applyAccessLogStoreEnv(config.Server.AccessLogStore)
	}

	log.Infof("Starting combined NetBranch server")
	logConfig(config)
	return nil
}

// serverInstances holds all server instances created during startup.
type serverInstances struct {
	relaySrv          *relayServer.Server
	mgmtSrv           mgmtServer.Server
	signalSrv         *signalServer.Server
	healthcheck       *healthcheck.Server
	stunServer        *stun.Server
	stunListeners     []*net.UDPConn
	metricsServer     *sharedMetrics.Metrics
	managementStarted bool
}

// createAllServers creates all server instances based on configuration.
func createAllServers(ctx context.Context, cfg *CombinedConfig) (_ *serverInstances, startupErr error) {
	if cfg.Management.Enabled {
		if cfg.Server.DeploymentFile == "" {
			return nil, errors.New("missing server.deploymentFile")
		}
		if _, err := nbconfig.ServicePort(cfg.Server.ListenAddress); err != nil {
			return nil, fmt.Errorf("invalid server.listenAddress: %w", err)
		}
		if cfg.Relay.Enabled {
			if _, err := nbconfig.ServicePort(cfg.Server.HealthcheckAddress); err != nil {
				return nil, fmt.Errorf("invalid server.healthcheckAddress: %w", err)
			}
		}
	}
	var haConfig *distributed.Config
	if cfg.Server.SignalHAConfigFile != "" {
		ha, err := distributed.LoadConfig(cfg.Server.SignalHAConfigFile)
		if err != nil {
			return nil, fmt.Errorf("load Signal HA configuration: %w", err)
		}
		haConfig = &ha
	}
	metricsServer, err := sharedMetrics.NewServer(cfg.Server.MetricsPort, "")
	if err != nil {
		return nil, fmt.Errorf("failed to create metrics server: %w", err)
	}
	metricsServer.Addr = fmt.Sprintf("127.0.0.1:%d", cfg.Server.MetricsPort)
	servers := &serverInstances{metricsServer: metricsServer}
	defer func() {
		if startupErr == nil {
			return
		}
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		startupErr = errors.Join(startupErr, servers.shutdown(stopCtx))
	}()

	tlsConfig, tlsSupport, err := handleTLSConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to setup TLS config: %w", err)
	}
	if err := EnsurePeerAuthSigningKey(ctx, cfg); err != nil {
		return nil, err
	}
	if err := servers.createSignalServer(ctx, cfg, haConfig); err != nil {
		return nil, err
	}
	if err := servers.createRelayServer(cfg, tlsSupport); err != nil {
		return nil, err
	}
	if err := servers.createHealthcheckServer(cfg); err != nil {
		return nil, err
	}
	if err := servers.createManagementServer(ctx, cfg, tlsConfig); err != nil {
		return nil, err
	}
	return servers, nil
}

func (s *serverInstances) createRelayServer(cfg *CombinedConfig, tlsSupport bool) error {
	if !cfg.Relay.Enabled {
		return nil
	}

	var err error
	s.stunListeners, err = createSTUNListeners(cfg)
	if err != nil {
		return err
	}

	peerAuthKeys, err := localPeerAuthKeys(cfg)
	if err != nil {
		cleanupSTUNListeners(s.stunListeners)
		return err
	}

	relayCfg := relayServer.Config{
		Meter:          s.metricsServer.Meter,
		ExposedAddress: cfg.Relay.ExposedAddress,
		AuthValidator:  localLegacyValidator(cfg.Relay.AuthSecret),
		TLSSupport:     tlsSupport,
		PeerAuth: relayServer.PeerAuthConfig{
			Keys:      peerAuthKeys,
			Hostnames: cfg.Server.PeerAuth.Hostnames,
			Required:  cfg.Server.PeerAuth.Required,
			CheckTime: cfg.Server.PeerAuth.CheckTime,
		},
	}

	s.relaySrv, err = createRelayServer(relayCfg, s.stunListeners)
	if err != nil {
		return err
	}

	log.Infof("Relay server created")

	if len(s.stunListeners) > 0 {
		s.stunServer = stun.NewServer(s.stunListeners, cfg.Relay.Stun.LogLevel)
	}

	return nil
}

func (s *serverInstances) createManagementServer(ctx context.Context, cfg *CombinedConfig, tlsConfig *tls.Config) error {
	if !cfg.Management.Enabled {
		return nil
	}

	mgmtConfig, err := cfg.ToManagementConfig()
	if err != nil {
		return fmt.Errorf("failed to create management config: %w", err)
	}

	_, mgmtPort, err := nbconfig.ParseListenAddress(cfg.Server.ListenAddress)
	if err != nil {
		return fmt.Errorf("invalid server.listenAddress: %w", err)
	}

	if err := EnsureEncryptionKey(ctx, mgmtConfig); err != nil {
		cleanupSTUNListeners(s.stunListeners)
		return fmt.Errorf("failed to ensure encryption key: %w", err)
	}

	if err := loadAgentNetworkPricing(ctx, mgmtConfig); err != nil {
		cleanupSTUNListeners(s.stunListeners)
		return fmt.Errorf("failed to load agent-network pricing defaults: %w", err)
	}

	LogConfigInfo(mgmtConfig)

	s.mgmtSrv, err = createManagementServer(cfg, mgmtConfig, mgmtPort, tlsConfig)
	if err != nil {
		cleanupSTUNListeners(s.stunListeners)
		return fmt.Errorf("failed to create management server: %w", err)
	}

	// Inject externally-managed AppMetrics so management uses the shared metrics server
	appMetrics, err := telemetry.NewAppMetricsWithMeter(ctx, s.metricsServer.Meter)
	if err != nil {
		cleanupSTUNListeners(s.stunListeners)
		return fmt.Errorf("failed to create management app metrics: %w", err)
	}
	mgmtServer.Inject[telemetry.AppMetrics](s.mgmtSrv, appMetrics)

	log.Infof("Management server created")
	return nil
}

func (s *serverInstances) createSignalServer(ctx context.Context, cfg *CombinedConfig, haConfig *distributed.Config) error {
	if !cfg.Signal.Enabled {
		return nil
	}

	peerAuthKeys, err := localPeerAuthKeys(cfg)
	if err != nil {
		return err
	}
	pa := signalServer.PeerAuthConfig{
		Keys:      peerAuthKeys,
		Hostnames: cfg.Server.PeerAuth.Hostnames,
		Required:  cfg.Server.PeerAuth.Required,
		CheckTime: cfg.Server.PeerAuth.CheckTime,
	}
	s.signalSrv, err = signalServer.NewServerWithHA(ctx, s.metricsServer.Meter, pa, haConfig, "signal_")
	if err != nil {
		return fmt.Errorf("failed to create signal server: %w", err)
	}

	log.Infof("Signal server created")
	return nil
}

// localLegacyValidator returns the local Relay's validator of legacy relay tokens, or nil after the
// flag day, when there is no secret and peers without a bound token are refused.
func localLegacyValidator(secret string) relayServer.Validator {
	if secret == "" {
		return nil
	}
	hashedSecret := sha256.Sum256([]byte(secret))
	return auth.NewTimedHMACValidator(hashedSecret[:])
}

// localPeerAuthKeys returns the public key of the local Management's signing key, which the local
// Relay and Signal verify bound tokens with. Without a signing key no bound token is issued.
func localPeerAuthKeys(cfg *CombinedConfig) (peerauth.TokenKeys, error) {
	if cfg.Server.PeerAuth.SigningKeyFile == "" {
		return peerauth.TokenKeys{}, nil
	}
	key, err := peerauth.LoadSigningKeyFile(cfg.Server.PeerAuth.SigningKeyFile)
	if err != nil {
		return peerauth.TokenKeys{}, err
	}
	return peerauth.NewEd25519Keys([]ed25519.PublicKey{key.Public().(ed25519.PublicKey)})
}

func (s *serverInstances) createHealthcheckServer(cfg *CombinedConfig) error {
	if s.relaySrv == nil {
		return nil // An external Relay runs and reports its own readiness.
	}
	hCfg := healthcheck.Config{
		ListenAddress:  cfg.Server.HealthcheckAddress,
		ServiceChecker: s.relaySrv,
	}

	var err error
	s.healthcheck, err = createHealthCheck(hCfg, s.stunListeners)
	return err
}

// setupServerHooks registers services with management's gRPC server.
func setupServerHooks(servers *serverInstances, cfg *CombinedConfig) {
	if servers.mgmtSrv == nil {
		return
	}

	if s, ok := servers.mgmtSrv.GetContainer(mgmtServer.ContainerKeyBaseServer); ok {
		if baseServer, ok := s.(*mgmtServer.BaseServer); ok {
			baseServer.AfterInit(func(s *mgmtServer.BaseServer) {
				grpcSrv := s.GRPCServer()

				if servers.signalSrv != nil {
					proto.RegisterSignalExchangeServer(grpcSrv, servers.signalSrv)
					log.Infof("Signal server registered on port %s", cfg.Server.ListenAddress)
				}

				peers := trustedproxy.FromPrefixes(s.Config.ReverseProxy.TrustedPeers)
				handler := createCombinedHandler(grpcSrv, s.APIHandler(), servers.relaySrv, servers.metricsServer.Meter, cfg, peers)
				if servers.signalSrv != nil {
					handler = servers.signalSrv.WithHAReadiness(handler, cfg.Server.SignalHAConfigFile != "")
				}
				s.SetHandlerFunc(handler)
				if servers.relaySrv != nil {
					log.Infof("Relay WebSocket handler added (path: /relay)")
				}
			})
		}
	}
}

func (s *serverInstances) start(wg *sync.WaitGroup, errCh chan<- error) {
	if s.relaySrv != nil {
		log.Infof("Relay WebSocket multiplexed on management port (no separate relay listener)")
	}

	reportFailure := func(name string, err error) {
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			return
		}
		select {
		case errCh <- fmt.Errorf("run %s: %w", name, err):
		default:
		}
	}
	wg.Go(func() {
		log.Infof("running metrics server: %s%s", s.metricsServer.Addr, s.metricsServer.Endpoint)
		reportFailure("metrics server", s.metricsServer.ListenAndServe())
	})
	if s.healthcheck != nil {
		wg.Go(func() {
			reportFailure("healthcheck server", s.healthcheck.ListenAndServe())
		})
	}
	if s.stunServer != nil {
		wg.Go(func() {
			if err := s.stunServer.Listen(); err != nil && !errors.Is(err, stun.ErrServerClosed) {
				log.Errorf("STUN server error: %v", err)
			}
		})
	}
}

func (s *serverInstances) shutdown(ctx context.Context) error {
	var errs error
	if s.healthcheck != nil {
		if err := s.healthcheck.Shutdown(ctx); err != nil {
			errs = multierror.Append(errs, fmt.Errorf("failed to close healthcheck server: %w", err))
		}
	}
	// Closing the UDP sockets unblocks STUN. The service wait group joins its
	// listener loop after shutdown, including when startup was interrupted.
	cleanupSTUNListeners(s.stunListeners)
	if s.relaySrv != nil {
		if err := s.relaySrv.Shutdown(ctx); err != nil {
			errs = multierror.Append(errs, fmt.Errorf("failed to close relay server: %w", err))
		}
	}
	if s.managementStarted {
		log.Infof("shutting down management and signal servers")
		if err := s.mgmtSrv.Stop(); err != nil {
			errs = multierror.Append(errs, fmt.Errorf("failed to close management server: %w", err))
		}
	}
	if s.signalSrv != nil {
		s.signalSrv.Stop()
	}
	if s.metricsServer != nil {
		log.Infof("shutting down metrics server")
		if err := s.metricsServer.Shutdown(ctx); err != nil {
			_ = s.metricsServer.Close()
			errs = multierror.Append(errs, fmt.Errorf("failed to close metrics server: %w", err))
		}
	}
	return errs
}

func createHealthCheck(hCfg healthcheck.Config, stunListeners []*net.UDPConn) (*healthcheck.Server, error) {
	httpHealthcheck, err := healthcheck.NewServer(hCfg)
	if err != nil {
		cleanupSTUNListeners(stunListeners)
		return nil, fmt.Errorf("failed to create healthcheck server: %w", err)
	}
	return httpHealthcheck, nil
}

func createRelayServer(cfg relayServer.Config, stunListeners []*net.UDPConn) (*relayServer.Server, error) {
	srv, err := relayServer.NewServer(cfg)
	if err != nil {
		cleanupSTUNListeners(stunListeners)
		return nil, fmt.Errorf("failed to create relay server: %w", err)
	}
	return srv, nil
}

func cleanupSTUNListeners(stunListeners []*net.UDPConn) {
	for _, l := range stunListeners {
		_ = l.Close()
	}
}

func createSTUNListeners(cfg *CombinedConfig) ([]*net.UDPConn, error) {
	if !cfg.Relay.Stun.Enabled {
		return nil, nil
	}
	// Embedded STUN shares the explicit service address. An empty IP here
	// would publish the UDP socket on every interface, including management.
	if _, err := nbconfig.ServicePort(cfg.Server.ListenAddress); err != nil {
		return nil, fmt.Errorf("invalid STUN listen address: %w", err)
	}
	addr, err := net.ResolveUDPAddr("udp", cfg.Server.ListenAddress)
	if err != nil {
		return nil, fmt.Errorf("resolve STUN listen address: %w", err)
	}
	ports := cfg.Relay.Stun.Ports
	if err := validateSTUNPorts(ports); err != nil {
		return nil, err
	}
	stunListeners := make([]*net.UDPConn, 0, len(ports))
	for _, port := range ports {
		listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: addr.IP, Port: port})
		if err != nil {
			cleanupSTUNListeners(stunListeners)
			return nil, fmt.Errorf("failed to create STUN listener on port %d: %w", port, err)
		}
		stunListeners = append(stunListeners, listener)
		log.Infof("STUN server listening on UDP %s", listener.LocalAddr())
	}
	return stunListeners, nil
}

func handleTLSConfig(cfg *CombinedConfig) (*tls.Config, bool, error) {
	tlsCfg := cfg.Server.TLS

	if tlsCfg.LetsEncrypt.AWSRoute53 {
		log.Debugf("using Let's Encrypt DNS resolver with Route 53 support")
		r53 := encryption.Route53TLS{
			DataDir: tlsCfg.LetsEncrypt.DataDir,
			Email:   tlsCfg.LetsEncrypt.Email,
			Domains: tlsCfg.LetsEncrypt.Domains,
		}
		tc, err := r53.GetCertificate()
		if err != nil {
			return nil, false, err
		}
		return tc, true, nil
	}

	if cfg.HasLetsEncrypt() {
		log.Infof("setting up TLS with Let's Encrypt")
		certManager, err := encryption.CreateCertManager(tlsCfg.LetsEncrypt.DataDir, tlsCfg.LetsEncrypt.Domains...)
		if err != nil {
			return nil, false, fmt.Errorf("failed creating LetsEncrypt cert manager: %w", err)
		}
		return certManager.TLSConfig(), true, nil
	}

	if cfg.HasTLSCert() {
		log.Debugf("using file based TLS config")
		tc, err := encryption.LoadTLSConfig(tlsCfg.CertFile, tlsCfg.KeyFile)
		if err != nil {
			return nil, false, err
		}
		return tc, true, nil
	}

	return nil, false, nil
}

func createManagementServer(cfg *CombinedConfig, mgmtConfig *nbconfig.Config, mgmtPort int, tlsConfig *tls.Config) (mgmtServer.Server, error) {
	mgmt := cfg.Management

	if err := syncgrpc.ValidateSyncMessageVersion(mgmtConfig.HighestSupportedSyncMessageVersion); err != nil {
		return nil, err
	}

	for accountId, version := range mgmtConfig.PerAccountHighestSupportedSyncMessageVersion {
		if err := syncgrpc.ValidateSyncMessageVersion(&version); err != nil {
			return nil, fmt.Errorf("unrecognized sync message version in perAccountSupportedSyncMessageVersions for account %s %w", accountId, err)
		}
	}

	mgmtSrv := newServer(
		&mgmtServer.Config{
			NbConfig:                mgmtConfig,
			DNSDomain:               "",
			MgmtSingleAccModeDomain: mgmtServer.DefaultSelfHostedDomain,
			AutoResolveDomains:      true,
			MgmtPort:                mgmtPort,
			ListenAddress:           cfg.Server.ListenAddress,
			MgmtMetricsPort:         cfg.Server.MetricsPort,
			TLSConfig:               tlsConfig,
			DisableMetrics:          mgmt.DisableAnonymousMetrics,
			DisableGeoliteUpdate:    mgmt.DisableGeoliteUpdate,
		},
	)

	return mgmtSrv, nil
}

// createCombinedHandler creates an HTTP handler that multiplexes Management, Signal (via wsproxy), and Relay WebSocket traffic
func createCombinedHandler(grpcServer *grpc.Server, httpHandler http.Handler, relaySrv *relayServer.Server, meter metric.Meter, cfg *CombinedConfig, peers *trustedproxy.List) http.Handler {
	wsProxy := wsproxyserver.New(grpcServer, wsproxyserver.WithOTelMeter(meter))

	var relayAcceptFn func(conn listener.Conn)
	if relaySrv != nil {
		relayAcceptFn = relaySrv.RelayAccept()
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		// Native gRPC traffic (HTTP/2 with gRPC content-type)
		case r.ProtoMajor == 2 && (strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") ||
			strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc+proto")):
			grpcServer.ServeHTTP(w, r)

		// WebSocket proxy for Management gRPC
		case r.URL.Path == wsproxy.ProxyPath+wsproxy.ManagementComponent:
			wsProxy.Handler().ServeHTTP(w, r)

		// WebSocket proxy for Signal gRPC
		case r.URL.Path == wsproxy.ProxyPath+wsproxy.SignalComponent:
			if cfg.Signal.Enabled {
				wsProxy.Handler().ServeHTTP(w, r)
			} else {
				http.Error(w, "Signal service not enabled", http.StatusNotFound)
			}

		// Relay WebSocket
		case r.URL.Path == "/relay":
			if relayAcceptFn != nil {
				handleRelayWebSocket(w, r, relayAcceptFn, peers)
			} else {
				http.Error(w, "Relay service not enabled", http.StatusNotFound)
			}

		// Management HTTP API (default)
		default:
			httpHandler.ServeHTTP(w, r)
		}
	})
}

// handleRelayWebSocket handles incoming WebSocket connections for the relay service
func handleRelayWebSocket(w http.ResponseWriter, r *http.Request, acceptFn func(conn listener.Conn), peers *trustedproxy.List) {
	rAddr, err := ws.RemoteAddr(r, peers)
	if err != nil {
		http.Error(w, "invalid remote address", http.StatusBadRequest)
		return
	}
	acceptOptions := &websocket.AcceptOptions{
		OriginPatterns: []string{"*"},
	}

	wsConn, err := websocket.Accept(w, r, acceptOptions)
	if err != nil {
		log.Errorf("failed to accept relay ws connection: %s", err)
		return
	}

	log.Debugf("Relay WS client connected from: %s", rAddr)

	conn := ws.NewConn(wsConn, rAddr)
	acceptFn(conn)
}

// loadAgentNetworkPricing loads the management-side LLM pricing defaults
// file for the combined server and starts its periodic reloader. An
// explicitly configured PricingDefaultsFile is required to load (a typo
// must fail startup rather than silently bill with built-ins the operator
// believes they replaced); a relative path is resolved against the data
// directory so a bare filename like "pricing.yaml" lands in the datadir
// alongside the store. With no path configured, <datadir>/<DefaultFileName>
// is probed and may be absent (compiled-in defaults serve).
func loadAgentNetworkPricing(ctx context.Context, mgmtConfig *nbconfig.Config) error {
	pricingPath := mgmtConfig.AgentNetwork.PricingDefaultsFile
	required := pricingPath != ""
	if !required {
		pricingPath = agentnetworkpricing.DefaultFileName
	}
	if !filepath.IsAbs(pricingPath) {
		pricingPath = filepath.Join(mgmtConfig.Datadir, pricingPath)
	}

	log.WithContext(ctx).WithField("configured", required).Info("loading agent-network pricing defaults")
	if err := agentnetworkpricing.LoadFile(pricingPath, required); err != nil {
		return err
	}
	agentnetworkpricing.StartReloader(ctx, agentnetworkpricing.ReloadInterval)
	return nil
}

// logConfig reports an allowlisted summary of effective startup modes. Paths,
// arbitrary URLs, environment values, and credential material stay out of logs.
func logConfig(cfg *CombinedConfig) {
	tlsMode := "cleartext"
	switch {
	case cfg.HasTLSCert():
		tlsMode = "certificate-file"
	case cfg.HasLetsEncrypt():
		tlsMode = "letsencrypt"
	}
	log.WithFields(log.Fields{
		"tls":                   tlsMode,
		"listen":                cfg.Server.ListenAddress,
		"metrics_port":          cfg.Server.MetricsPort,
		"management_enabled":    cfg.Management.Enabled,
		"management_ha_enabled": cfg.Server.ManagementHAConfigFile != "",
		"signal_enabled":        cfg.Signal.Enabled,
		"signal_ha_enabled":     cfg.Server.SignalHAConfigFile != "",
		"relay_enabled":         cfg.Relay.Enabled,
		"stun_enabled":          cfg.Relay.Stun.Enabled,
		"peerAuth_required":     cfg.Server.PeerAuth.Required,
		"trusted_peers":         len(cfg.Management.ReverseProxy.TrustedPeers),
		"trusted_http_proxies":  len(cfg.Management.ReverseProxy.TrustedHTTPProxies),
	}).Info("Combined service configuration")
}
