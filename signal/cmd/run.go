// run.go|signal/cmd/run.go|rev 4.0.0

package cmd

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"go.opentelemetry.io/otel/metric"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c" //nolint:staticcheck

	"github.com/bitwisexornot/netbranch/shared/distributed"
	"github.com/bitwisexornot/netbranch/shared/legacyha"
	"github.com/bitwisexornot/netbranch/shared/metrics"
	"github.com/bitwisexornot/netbranch/shared/peerauth"

	"github.com/bitwisexornot/netbranch/encryption"
	"github.com/bitwisexornot/netbranch/shared/signal/proto"
	"github.com/bitwisexornot/netbranch/signal/server"
	"github.com/bitwisexornot/netbranch/util"
	"github.com/bitwisexornot/netbranch/util/wsproxy"
	wsproxyserver "github.com/bitwisexornot/netbranch/util/wsproxy/server"
	"github.com/bitwisexornot/netbranch/version"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
)

const (
	// defaultLetsencryptListenAddress is where Let's Encrypt connects for
	// TLS-ALPN-01 challenges unless public port 443 is forwarded elsewhere.
	defaultLetsencryptListenAddress = ":443"
	// h2cMaxReadFrameSize lowers the advertised HTTP/2 max frame size from Go's
	// 1 MiB default to 16 KiB. Go-based proxies size their per-stream buffer from it.
	h2cMaxReadFrameSize = 16 << 10
)

var (
	signalHostFile           string
	metricsHostFile          string
	signalPort               int
	metricsPort              int
	signalLetsencryptDomain  string
	signalLetsencryptEmail   string
	signalLetsencryptDataDir string
	signalLetsencryptListen  string
	signalCertFile           string
	signalCertKey            string
	signalHAConfigFile       string

	// Peer auth: tokens bound to the peer keys, signed with Management's Ed25519 key
	peerAuthPublicKeys []string
	peerAuthHostnames  []string
	peerAuthRequired   bool
	peerAuthCheckTime  bool

	signalKaep = grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
		MinTime:             5 * time.Second,
		PermitWithoutStream: true,
	})

	signalKasp = grpc.KeepaliveParams(keepalive.ServerParameters{
		MaxConnectionIdle:     15 * time.Second,
		MaxConnectionAgeGrace: 5 * time.Second,
		Time:                  5 * time.Second,
		Timeout:               2 * time.Second,
	})

	runCmd = &cobra.Command{
		Use:          "run",
		Short:        "start NetBranch Signal Server daemon",
		SilenceUsage: true,
		PreRunE: func(cmd *cobra.Command, args []string) error {
			if err := legacyha.RequireDisabled(legacyHA); err != nil {
				return err
			}
			err := util.InitLog(logLevel, logFile)
			if err != nil {
				return fmt.Errorf("failed initializing log: %w", err)
			}

			flag.Parse()

			// detect whether user specified a port
			userPort := cmd.Flag("port").Changed

			var tlsEnabled bool
			if signalLetsencryptDomain != "" || (signalCertFile != "" && signalCertKey != "") {
				tlsEnabled = true
			}

			if !userPort {
				// different defaults for signalPort
				if tlsEnabled {
					signalPort = 443
				} else {
					signalPort = 80
				}
			}

			return nil
		},
		RunE: runSignal,
	}
)

type signalHTTPListener struct {
	server   *http.Server
	listener net.Listener
	name     string
}

func runSignal(cmd *cobra.Command, _ []string) error {
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	primary, err := listenerHost(signalHostFile, cmd.Flags().Changed("listen-host-file"))
	if err != nil {
		return fmt.Errorf("signal listener: %w", err)
	}
	monitor, err := listenerHost(metricsHostFile, cmd.Flags().Changed("metrics-host-file"))
	if err != nil {
		return fmt.Errorf("signal metrics: %w", err)
	}
	challenge := signalLetsencryptListen
	if signalLetsencryptDomain != "" && signalPort != 443 && challenge != "" {
		challenge, err = challengeAddress(primary, challenge)
		if err != nil {
			return fmt.Errorf("challenge listener: %w", err)
		}
	}

	var haConfig *distributed.Config
	if cmd.Flags().Changed("signal-ha-config") {
		cfg, err := distributed.LoadConfig(signalHAConfigFile)
		if err != nil {
			return fmt.Errorf("load Signal HA configuration: %w", err)
		}
		haConfig = &cfg
	}

	peerAuthCfg, err := peerAuthConfig()
	if err != nil {
		return err
	}
	opts, certManager, tlsConfig, err := getTLSConfigurations()
	if err != nil {
		return err
	}
	metricsServer, err := metrics.NewServer(metricsPort, "")
	if err != nil {
		return fmt.Errorf("setup metrics: %w", err)
	}
	opts = append(opts, signalKaep, signalKasp, grpc.StatsHandler(otelgrpc.NewServerHandler()))
	grpcServer := grpc.NewServer(opts...)

	var listeners []signalHTTPListener
	var srv *server.Server
	defer func() {
		stop()
		for _, endpoint := range listeners {
			_ = endpoint.listener.Close()
		}
		grpcServer.Stop()
		if srv != nil {
			srv.Stop()
		}
		for _, endpoint := range listeners {
			_ = endpoint.server.Close()
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := metricsServer.Shutdown(shutdownCtx); err != nil {
			log.Errorf("failed to stop metrics server: %v", err)
		}
	}()

	srv, err = server.NewServerWithHA(ctx, metricsServer.Meter, peerAuthCfg, haConfig)
	if err != nil {
		return fmt.Errorf("creating signal server: %w", err)
	}
	proto.RegisterSignalExchangeServer(grpcServer, srv)

	handler := srv.WithHAReadiness(grpcHandlerFunc(grpcServer, metricsServer.Meter), haConfig != nil)
	var primaryListener net.Listener
	if certManager != nil && signalPort == 443 {
		handler = certManager.HTTPHandler(handler)
	}
	address := net.JoinHostPort(primary, strconv.Itoa(signalPort))
	if tlsConfig == nil {
		primaryListener, err = net.Listen("tcp", address)
	} else {
		primaryListener, err = tls.Listen("tcp", address, tlsConfig)
	}
	if err != nil {
		return fmt.Errorf("bind Signal listener: %w", err)
	}
	listeners = append(listeners, signalHTTPListener{
		server: newSignalHTTPServer(ctx, handler), listener: primaryListener, name: "Signal HTTP",
	})

	if certManager != nil && signalPort != 443 && challenge != "" {
		challengeListener, err := bindLetsEncryptChallenge(certManager, challenge)
		if err != nil {
			return err
		}
		listeners = append(listeners, signalHTTPListener{
			server: newSignalHTTPServer(ctx, certManager.HTTPHandler(nil)), listener: challengeListener, name: "Let's Encrypt challenge",
		})
	}
	metricsServer.Addr = net.JoinHostPort(monitor, strconv.Itoa(metricsPort))
	metricsListener, err := net.Listen("tcp", metricsServer.Addr)
	if err != nil {
		return fmt.Errorf("bind Signal metrics listener: %w", err)
	}
	listeners = append(listeners, signalHTTPListener{
		server: metricsServer.Server, listener: metricsListener, name: "Signal metrics",
	})
	// All sockets and the selected HA resources are ready before we accept traffic.
	errCh := make(chan error, 1)
	for _, endpoint := range listeners {
		log.Infof("running %s: %s", endpoint.name, endpoint.listener.Addr())
		go func() {
			reportServeError(errCh, endpoint.name, endpoint.server.Serve(endpoint.listener))
		}()
	}
	log.Infof("started Signal Service version %s", version.NetbranchVersion())

	select {
	case <-ctx.Done():
		return nil
	case err := <-errCh:
		return err
	}
}

func newSignalHTTPServer(ctx context.Context, handler http.Handler) *http.Server {
	return &http.Server{
		BaseContext: func(net.Listener) context.Context { return ctx },
		//nolint:staticcheck // h2c supports HTTP/1 Upgrade in addition to HTTP/2 prior knowledge.
		Handler: h2c.NewHandler(handler, &http2.Server{MaxReadFrameSize: h2cMaxReadFrameSize}),
	}
}

func reportServeError(errCh chan<- error, name string, err error) {
	if err == nil || errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed) || errors.Is(err, grpc.ErrServerStopped) {
		return
	}
	select {
	case errCh <- fmt.Errorf("run %s: %w", name, err):
	default:
		// The run loop will shut down after receiving the first server failure.
	}
}

func peerAuthConfig() (server.PeerAuthConfig, error) {
	cfg := server.PeerAuthConfig{Hostnames: peerAuthHostnames, Required: peerAuthRequired, CheckTime: peerAuthCheckTime}
	if len(peerAuthPublicKeys) == 0 {
		return cfg, nil
	}
	keys, err := peerauth.ParsePublicKeys(peerAuthPublicKeys)
	if err != nil {
		return cfg, fmt.Errorf("--peer-auth-public-keys: %w", err)
	}
	log.Infof("peer auth tokens verified with Management Ed25519 key ids %v", keys.KeyIDs())
	cfg.Keys = keys
	return cfg, nil
}

func getTLSConfigurations() ([]grpc.ServerOption, *autocert.Manager, *tls.Config, error) {
	var (
		err         error
		certManager *autocert.Manager
		tlsConfig   *tls.Config
	)

	if signalLetsencryptDomain == "" && signalCertFile == "" && signalCertKey == "" {
		log.Infof("running without TLS")
		return nil, nil, nil, nil
	}

	if signalLetsencryptDomain != "" {
		certManager, err = encryption.CreateCertManager(signalLetsencryptDataDir, signalLetsencryptDomain)
		if err != nil {
			return nil, certManager, nil, err
		}
		tlsConfig = certManager.TLSConfig()
		log.Infof("setting up TLS with LetsEncrypt.")
	} else {
		if signalCertFile == "" || signalCertKey == "" {
			log.Errorf("both cert-file and cert-key must be provided when not using LetsEncrypt")
			return nil, certManager, nil, errors.New("both cert-file and cert-key must be provided when not using LetsEncrypt")
		}

		tlsConfig, err = loadTLSConfig(signalCertFile, signalCertKey)
		if err != nil {
			log.Errorf("cannot load TLS credentials: %v", err)
			return nil, certManager, nil, err
		}
		log.Infof("setting up TLS with custom certificates.")
	}

	transportCredentials := credentials.NewTLS(tlsConfig)

	return []grpc.ServerOption{grpc.Creds(transportCredentials)}, certManager, tlsConfig, err
}

func bindLetsEncryptChallenge(certManager *autocert.Manager, address string) (net.Listener, error) {
	listener, err := tls.Listen("tcp", address, certManager.TLSConfig())
	if err != nil {
		return nil, fmt.Errorf("create Let's Encrypt challenge listener on %s: %w", address, err)
	}
	return listener, nil
}

func grpcHandlerFunc(grpcServer *grpc.Server, meter metric.Meter) http.Handler {
	wsProxy := wsproxyserver.New(grpcServer, wsproxyserver.WithOTelMeter(meter))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case wsproxy.ProxyPath + wsproxy.SignalComponent:
			wsProxy.Handler().ServeHTTP(w, r)
		default:
			grpcServer.ServeHTTP(w, r)
		}
	})
}

func loadTLSConfig(certFile string, certKey string) (*tls.Config, error) {
	// Load server's certificate and private key
	serverCert, err := tls.LoadX509KeyPair(certFile, certKey)
	if err != nil {
		return nil, err
	}

	// NewDefaultAppMetrics the credentials and return it
	config := &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.NoClientCert,
		NextProtos: []string{
			"h2", "http/1.1", // enable HTTP/2
		},
	}

	return config, nil
}

func init() {
	runCmd.PersistentFlags().IntVar(&signalPort, "port", 80, "Server port to listen on (defaults to 443 if TLS is enabled, 80 otherwise")
	runCmd.Flags().StringVar(&signalHAConfigFile, "signal-ha-config", "", "absolute path to the protected Signal HA YAML configuration")
	runCmd.Flags().IntVar(&metricsPort, "metrics-port", 9090, "metrics endpoint http port. Metrics are accessible under host:metrics-port/metrics")
	runCmd.PersistentFlags().StringVar(&signalLetsencryptDataDir, "letsencrypt-data-dir", "", "a directory to store Let's Encrypt data. Required if Let's Encrypt is enabled.")
	runCmd.PersistentFlags().StringVar(&signalLetsencryptDataDir, "ssl-dir", "", "server ssl directory location. *Required only for Let's Encrypt certificates. Deprecated: use --letsencrypt-data-dir")
	runCmd.PersistentFlags().StringVar(&signalLetsencryptDomain, "letsencrypt-domain", "", "a domain to issue Let's Encrypt certificate for. Enables TLS using Let's Encrypt. Will fetch and renew certificate, and run the server with TLS")
	runCmd.PersistentFlags().StringVar(&signalLetsencryptListen, "letsencrypt-listen-address", defaultLetsencryptListenAddress, "address of the separate Let's Encrypt challenge listener, used when --port is not 443. Set it empty when public port 443 is forwarded to --port, which answers the challenges itself")
	runCmd.PersistentFlags().StringVar(&signalLetsencryptEmail, "letsencrypt-email", "", "email address to use for Let's Encrypt certificate registration")
	runCmd.PersistentFlags().StringVar(&signalCertFile, "cert-file", "", "Location of your SSL certificate. Can be used when you have an existing certificate and don't want a new certificate be generated automatically. If letsencrypt-domain is specified this property has no effect")
	runCmd.PersistentFlags().StringSliceVar(&peerAuthPublicKeys, "peer-auth-public-keys", nil, "base64 Ed25519 public keys of Management, as it logs them, that peer auth tokens are verified with; unset, peer auth credentials are ignored. List two keys during a rotation")
	runCmd.PersistentFlags().StringSliceVar(&peerAuthHostnames, "peer-auth-hostnames", nil, "if set, the only hostnames accepted in peer auth proofs: list every name peers dial this Signal with")
	runCmd.PersistentFlags().BoolVar(&peerAuthRequired, "peer-auth-required", false, "refuse peers that present no token bound to their keys")
	runCmd.PersistentFlags().BoolVar(&peerAuthCheckTime, "peer-auth-check-time", false, "refuse peer auth proofs signed more than 10 minutes away from this Signal's clock; enable only when every peer clock is in sync. Off, a proof is valid as long as its token")
	runCmd.PersistentFlags().StringVar(&signalCertKey, "cert-key", "", "Location of your SSL certificate private key. Can be used when you have an existing certificate and don't want a new certificate be generated automatically. If letsencrypt-domain is specified this property has no effect")
	runCmd.Flags().StringVar(&signalHostFile, "listen-host-file", "", "protected file containing the Signal bind IP (default 127.0.0.1)")
	runCmd.Flags().StringVar(&metricsHostFile, "metrics-host-file", "", "protected file containing the metrics bind IP (default 127.0.0.1)")
}
