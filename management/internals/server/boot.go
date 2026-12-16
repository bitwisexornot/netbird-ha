// boot.go|management/internals/server/boot.go|rev 3.0.0
package server

// @note this file includes all the lower level dependencies, db, http and grpc BaseServer, metrics, logger, etc.

import (
	"context"
	"crypto/tls"
	"github.com/bitwisexornot/netbranch/management/server/resourcegate"
	"net/http"
	"os"
	"time"

	"github.com/gorilla/mux"
	grpcMiddleware "github.com/grpc-ecosystem/go-grpc-middleware/v2"
	"github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/realip"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/xid"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"

	"github.com/bitwisexornot/netbranch/encryption"
	"github.com/bitwisexornot/netbranch/formatter/hook"
	"github.com/bitwisexornot/netbranch/management/internals/modules/agentnetwork"
	"github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/accesslogs"
	accesslogsmanager "github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/accesslogs/manager"
	proxyactivity "github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/activity"
	proxyactivitymanager "github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/activity/manager"
	rpservice "github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/service"
	networkmapdb "github.com/bitwisexornot/netbranch/management/internals/network_map_db"
	networkmapdbfactory "github.com/bitwisexornot/netbranch/management/internals/network_map_db/factory"
	nbconfig "github.com/bitwisexornot/netbranch/management/internals/server/config"
	"github.com/bitwisexornot/netbranch/management/internals/shared/db"
	nbgrpc "github.com/bitwisexornot/netbranch/management/internals/shared/grpc"
	"github.com/bitwisexornot/netbranch/management/server/activity"
	activitystore "github.com/bitwisexornot/netbranch/management/server/activity/store"
	"github.com/bitwisexornot/netbranch/management/server/api/v1alpha1"
	peerAuth "github.com/bitwisexornot/netbranch/management/server/auth"
	nbcache "github.com/bitwisexornot/netbranch/management/server/cache"
	nbContext "github.com/bitwisexornot/netbranch/management/server/context"
	nbhttp "github.com/bitwisexornot/netbranch/management/server/http"
	"github.com/bitwisexornot/netbranch/management/server/http/middleware"
	"github.com/bitwisexornot/netbranch/management/server/store"
	"github.com/bitwisexornot/netbranch/management/server/telemetry"
	"github.com/bitwisexornot/netbranch/management/server/types"
	mgmtProto "github.com/bitwisexornot/netbranch/shared/management/proto"
	"github.com/bitwisexornot/netbranch/shared/ratelimit"
	"github.com/bitwisexornot/netbranch/trustedproxy"
	"github.com/bitwisexornot/netbranch/util/crypt"
)

const (
	apiPrefix   = "/api"
	apiV1Prefix = "/api/v1alpha1"
)

var (
	kaep = keepalive.EnforcementPolicy{
		MinTime:             15 * time.Second,
		PermitWithoutStream: true,
	}

	kasp = keepalive.ServerParameters{
		MaxConnectionIdle:     15 * time.Second,
		MaxConnectionAgeGrace: 5 * time.Second,
		Time:                  5 * time.Second,
		Timeout:               2 * time.Second,
	}
)

func (s *BaseServer) Metrics() telemetry.AppMetrics {
	return Create(s, func() telemetry.AppMetrics {
		appMetrics, err := telemetry.NewDefaultAppMetrics(context.Background())
		if err != nil {
			log.Fatalf("error while creating app metrics: %s", err)
		}
		return appMetrics
	})
}

type sharedCacheEndpoint struct{ redisURL string }

func (s *BaseServer) cacheRedisURL() string {
	return Create(s, func() sharedCacheEndpoint {
		redisURL, err := nbcache.ResolveRedisURL(s.Config.CacheRedisURLFile)
		if err != nil {
			log.Fatalf("failed to resolve shared cache configuration: %v", err)
		}
		return sharedCacheEndpoint{redisURL: redisURL}
	}).redisURL
}

// CacheStore returns the configured Redis-backed or in-memory cache.
// All consumers should reuse this store to avoid creating multiple Redis connections.
func (s *BaseServer) CacheStore() nbcache.Store {
	return Create(s, func() nbcache.Store {
		if h := s.managementHA; h != nil {
			return nbcache.NewRedisStore(h.redis, h.keyPrefix("cache"))
		}
		cs, err := nbcache.NewStoreWithRedisURL(context.Background(), s.cacheRedisURL(), nbcache.DefaultStoreMaxTimeout, nbcache.DefaultStoreCleanupInterval, nbcache.DefaultStoreMaxConn)
		if err != nil {
			log.Fatalf("failed to create shared cache store: %v", err)
		}
		return cs
	})
}

// DBConn opens the database connection shared by the store and the domain repositories.
func (s *BaseServer) DBConn() *db.Conn {
	if h := s.managementHA; h != nil {
		return h.authority
	}
	return Create(s, func() *db.Conn {
		conn, err := store.OpenConn(context.Background(), s.Config.StoreConfig.Engine, s.Config.Datadir)
		if err != nil {
			log.Fatalf("failed to open database connection: %v", err)
		}
		return conn
	})
}

func (s *BaseServer) Store() store.Store {
	return Create(s, func() store.Store {
		value, err := s.newMainStore(context.Background(), s.DBConn())
		if err != nil {
			log.Fatalf("failed to create store: %v", err)
		}
		return value
	})
}

func (s *BaseServer) newMainStore(ctx context.Context, conn *db.Conn) (store.Store, error) {
	var fieldEncrypt *crypt.FieldEncrypt
	if s.Config.DataStoreEncryptionKey != "" {
		var err error
		fieldEncrypt, err = crypt.NewFieldEncrypt(s.Config.DataStoreEncryptionKey)
		if err != nil {
			return nil, err
		}
	}
	value, err := store.NewSqlStore(ctx, conn, s.Metrics(), s.Config.ManagementHAConfigFile != "")
	if err != nil {
		return nil, err
	}
	if fieldEncrypt != nil {
		value.SetFieldEncrypt(fieldEncrypt)
	}
	return value, nil
}

// TODO dmitri: move all validation checks (e.g. config+env vars) from runtime to base server creation
// this way we don't need to spread defensive checks throughout the codebase
func (s *BaseServer) NetworkMapStore() *networkmapdb.NetworkMapDBStoreImpl {
	return Create(s, func() *networkmapdb.NetworkMapDBStoreImpl {
		value, err := s.newNetworkMapStore(context.Background())
		if err != nil {
			log.Fatalf("failed to create network map store: %v", err)
		}
		return value
	})
}

func (s *BaseServer) newNetworkMapStore(ctx context.Context) (*networkmapdb.NetworkMapDBStoreImpl, error) {
	builder := networkmapdb.NewNetworkMapDBStoreConfig().
		WithKind(s.DBConn().Engine()).
		WithSqliteDataDir(s.Config.Datadir)
	if h := s.managementHA; h != nil {
		builder.WithPostgresDSN(h.networkMapDSN)
	} else {
		builder.WithPostgresDSNFromEnv()
	}
	cfg, err := builder.Finish()
	if err != nil {
		return nil, err
	}
	value, err := networkmapdbfactory.NewNetworkMapDBStore(
		ctx, cfg, s.IntegratedValidator(), s.SettingsManager(), s.NetworkMapReplicaPool(), s.Metrics().GetMeter(),
	)
	if err != nil {
		return nil, err
	}
	s.OnStop(func() { _ = value.Store.Close() })
	return value, nil
}

// NetworkMapReplicaPool opens the pgx pool to the Postgres read replica serving
// network map data reads. It is nil unless the store engine is Postgres and
// networkmapdbfactory.ReplicaDsnEnv is set.
func (s *BaseServer) NetworkMapReplicaPool() *pgxpool.Pool {
	if h := s.managementHA; h != nil {
		return h.networkMapPool
	}
	return CreateNamed(s, "NetworkMapReplica", func() *pgxpool.Pool {
		dsn := os.Getenv(networkmapdbfactory.ReplicaDsnEnv)
		if dsn == "" || s.DBConn().Engine() != types.PostgresStoreEngine {
			return nil
		}
		pool, err := db.OpenPgxPool(context.Background(), dsn, db.DefaultPoolConfig)
		if err != nil {
			log.Errorf("network map data reads use the primary, connecting to the replica failed: %v", err)
			return nil
		}
		s.OnStop(pool.Close)
		return pool
	})
}

func (s *BaseServer) EventStore() activity.Store {
	if h := s.managementHA; h != nil {
		return h.activity
	}
	return Create(s, func() activity.Store {
		var err error
		key := s.Config.DataStoreEncryptionKey
		if key == "" {
			log.Debugf("generate new activity store encryption key")
			key, err = crypt.GenerateKey()
			if err != nil {
				log.Fatalf("failed to generate event store encryption key: %v", err)
			}
		}

		eventStore, err := activitystore.NewSqlStore(context.Background(), s.Config.Datadir, key)
		if err != nil {
			log.Fatalf("failed to initialize event store: %v", err)
		}

		return eventStore
	})
}

func (s *BaseServer) APIHandler() http.Handler {
	_ = CreateNamed(s, "http_v1api", func() http.Handler {
		apiv1Router := s.ApiV1Router()
		_, err := v1alpha1.NewAPIV1Handler(context.Background(), apiv1Router, s.AccountManager(), s.PeersManager(), s.NetworkMapController(), s.PermissionsManager())
		if err != nil {
			log.Fatalf("failed to create API handler: %v", err)
		}

		return apiv1Router
	})

	_ = CreateNamed(s, "http_v0api", func() http.Handler {
		apiRouter := s.ApiRouter()
		_, err := nbhttp.NewAPIHandler(
			context.Background(), apiRouter, s.AccountManager(), s.NetworksManager(), s.ResourcesManager(), s.RoutesManager(),
			s.GroupsManager(), s.GeoLocationManager(), s.PermissionsManager(), s.SettingsManager(), s.ZonesManager(),
			s.RecordsManager(), s.NetworkMapController(), s.ServiceManager(), s.ReverseProxyDomainManager(),
			s.AccessLogsManager(), s.AgentNetworkManager(), nil,
		)
		if err != nil {
			log.Fatalf("failed to create API handler: %v", err)
		}
		s.registerMCPAdmin(apiRouter)
		return apiRouter
	})

	return s.Router()
}

// Router returns the root HTTP router with the shared API middleware applied.
func (s *BaseServer) Router() *mux.Router {
	return Create(s, func() *mux.Router {
		router := mux.NewRouter()
		chain := middleware.BuildMiddleware(s.RateLimiter(), s.AuthManager(), s.AccountManager(), s.Metrics(),
			trustedproxy.FromPrefixes(s.Config.ReverseProxy.TrustedHTTPProxies))
		router.Use(chain...)
		return router
	})
}

// ApiV1Router returns the subrouter for the versioned API under apiV1Prefix.
func (s *BaseServer) ApiV1Router() *mux.Router {
	return CreateNamed(s, "apiv1_router", func() *mux.Router {
		return s.Router().PathPrefix(apiV1Prefix).Subrouter()
	})
}

// ApiRouter returns the subrouter for the unversioned API under apiPrefix.
func (s *BaseServer) ApiRouter() *mux.Router {
	return CreateNamed(s, "apiv0_router", func() *mux.Router {
		// The nested versioned prefix must be registered before the broader apiPrefix.
		s.ApiV1Router()
		return s.Router().PathPrefix(apiPrefix).Subrouter()
	})
}

func (s *BaseServer) RateLimiter() *ratelimit.APIRateLimiter {
	return Create(s, func() *ratelimit.APIRateLimiter {
		cfg, enabled := ratelimit.RateLimiterConfigFromEnv()
		limiter := ratelimit.NewAPIRateLimiter(cfg)
		limiter.SetEnabled(enabled)
		return limiter
	})
}

func (s *BaseServer) GRPCServer() *grpc.Server {
	return Create(s, func() *grpc.Server {
		realipOpts := realIPOptions(s.Config.ReverseProxy)
		proxyUnary, proxyStream, proxyAuthClose := nbgrpc.NewProxyAuthInterceptors(s.Store())
		s.proxyAuthClose = proxyAuthClose
		gRPCOpts := []grpc.ServerOption{
			grpc.KeepaliveEnforcementPolicy(kaep),
			grpc.KeepaliveParams(kasp),
			grpc.ChainUnaryInterceptor(realip.UnaryServerInterceptorOpts(realipOpts...), unaryInterceptor, proxyUnary),
			grpc.ChainStreamInterceptor(realip.StreamServerInterceptorOpts(realipOpts...), streamInterceptor, proxyStream),
			// Stop waits for the sync handlers, but only up to grpcStopTimeout; a
			// handler still running then is covered by the instance release.
			grpc.WaitForHandlers(true),
		}

		// Append interceptors contributed by registered gRPC extensions. These
		// run after the built-in chain (ChainUnaryInterceptor is additive).
		gRPCOpts = appendExtensionInterceptors(gRPCOpts, s.grpcExtensions)

		if s.Config.HttpConfig.LetsEncryptDomain != "" {
			certManager, err := encryption.CreateCertManager(s.Config.Datadir, s.Config.HttpConfig.LetsEncryptDomain)
			if err != nil {
				log.Fatalf("failed to create certificate service: %v", err)
			}
			transportCredentials := credentials.NewTLS(certManager.TLSConfig())
			gRPCOpts = append(gRPCOpts, grpc.Creds(transportCredentials))
		} else if s.Config.HttpConfig.CertFile != "" && s.Config.HttpConfig.CertKey != "" {
			tlsConfig, err := loadTLSConfig(s.Config.HttpConfig.CertFile, s.Config.HttpConfig.CertKey)
			if err != nil {
				log.Fatalf("cannot load TLS credentials: %v", err)
			}
			transportCredentials := credentials.NewTLS(tlsConfig)
			gRPCOpts = append(gRPCOpts, grpc.Creds(transportCredentials))
		}

		gRPCAPIHandler := grpc.NewServer(gRPCOpts...)
		mgmtProto.RegisterManagementServiceServer(gRPCAPIHandler, s.ManagementGRPCServer())

		mgmtProto.RegisterProxyServiceServer(gRPCAPIHandler, s.ReverseProxyGRPCServer())
		log.Info("ProxyService registered on gRPC server")

		// Register services contributed by external modules via the extension seam.
		registerExtensions(gRPCAPIHandler, s.grpcExtensions)

		return gRPCAPIHandler
	})
}

// ManagementGRPCServer returns the management gRPC service, created once and served by GRPCServer.
func (s *BaseServer) ManagementGRPCServer() *nbgrpc.Server {
	return Create(s, func() *nbgrpc.Server {
		var opts []nbgrpc.ServerOption
		if s.managementHA != nil {
			opts = append(opts, nbgrpc.WithLoginFilterStore(s.CacheStore()))
		}
		srv, err := nbgrpc.NewServer(s.Config, s.AccountManager(), s.SettingsManager(), s.JobManager(), s.SecretsManager(), s.Metrics(), s.AuthManager(), s.IntegratedValidator(), s.NetworkMapController(), s.SessionStore(), opts...)
		if err != nil {
			log.Fatalf("failed to create management server: %v", err)
		}
		serviceMgr := s.ServiceManager()
		srv.SetReverseProxyManager(serviceMgr)
		if serviceMgr != nil {
			serviceMgr.StartExposeReaper(context.Background())
		}
		return srv
	})
}

func (s *BaseServer) ReverseProxyGRPCServer() *nbgrpc.ProxyServiceServer {
	return Create(s, func() *nbgrpc.ProxyServiceServer {
		proxyService := nbgrpc.NewProxyServiceServer(s.AccessLogsManager(), s.ProxyTokenStore(), s.PeersManager(), s.UsersManager(), nil, s.ProxyManager(), s.Store())
		s.AfterInit(func(s *BaseServer) {
			if manager, ok := s.AuthManager().(peerAuth.PeerManager); ok && manager.Authority() != nil {
				proxyService.SetTunnelLease(manager.Authority().Lease)
			}
			if s.Config.DeploymentFile != "" {
				sqlStore, ok := s.Store().(*store.SqlStore)
				if !ok {
					log.Fatal("resource authorization requires PostgreSQL")
				}
				db, err := sqlStore.GetDB().DB()
				if err != nil {
					log.Fatal("resource database unavailable")
				}
				gate, err := resourcegate.Open(db, s.Config.DeploymentFile)
				if err != nil && err != resourcegate.ErrDisabled {
					log.Fatal("protected resource enrollment invalid")
				}
				proxyService.SetResourceAuthority(gate)
			}
			proxyService.SetServiceManager(s.ServiceManager())
			proxyService.SetActivityManager(s.ProxyActivityManager())
			proxyService.SetProxyController(s.ServiceProxyController())
			proxyService.SetAgentNetworkSynthesizer(newAgentNetworkSynthesizer(s.Store()))
			proxyService.SetAgentNetworkLimitsService(s.AgentNetworkManager())
		})
		return proxyService
	})
}

// agentNetworkSynthesizerAdapter implements nbgrpc.AgentNetworkSynthesizer by
// delegating to the agentnetwork package's store-backed synthesiser.
type agentNetworkSynthesizerAdapter struct {
	store store.Store
}

func newAgentNetworkSynthesizer(s store.Store) *agentNetworkSynthesizerAdapter {
	return &agentNetworkSynthesizerAdapter{store: s}
}

func (a *agentNetworkSynthesizerAdapter) SynthesizeServicesForCluster(ctx context.Context, clusterAddr string) ([]*rpservice.Service, error) {
	return agentnetwork.SynthesizeServicesForCluster(ctx, a.store, clusterAddr)
}

func (a *agentNetworkSynthesizerAdapter) SynthesizeServicesForAccount(ctx context.Context, accountID string) ([]*rpservice.Service, error) {
	return agentnetwork.SynthesizeServices(ctx, a.store, accountID)
}

func (a *agentNetworkSynthesizerAdapter) SynthesizeServiceForDomain(ctx context.Context, domain string) (*rpservice.Service, error) {
	return agentnetwork.SynthesizeServiceForDomain(ctx, a.store, domain)
}

func (s *BaseServer) ProxyTokenStore() *nbgrpc.OneTimeTokenStore {
	return Create(s, func() *nbgrpc.OneTimeTokenStore {
		tokenStore := nbgrpc.NewOneTimeTokenStore(context.Background(), s.CacheStore())
		log.Info("One-time token store initialized for proxy authentication")
		return tokenStore
	})
}

// ProxyActivityManager records reverse proxy usage for activity accounting.
func (s *BaseServer) ProxyActivityManager() proxyactivity.Manager {
	return Create(s, func() proxyactivity.Manager {
		return proxyactivitymanager.NewManager(s.Store())
	})
}

func (s *BaseServer) AccessLogDBConn() *db.Conn {
	if h := s.managementHA; h != nil {
		return h.accessLogs
	}
	return CreateNamed(s, "accesslogs", func() *db.Conn {
		conn, err := accesslogsmanager.OpenConn(context.Background(), s.Config.Datadir, s.DBConn().Engine())
		if err != nil {
			log.Fatalf("failed to open access log database connection: %v", err)
		}
		s.OnStop(func() {
			if err := conn.Close(); err != nil {
				log.Debugf("failed to close access log database connection: %v", err)
			}
		})
		return conn
	})
}

func (s *BaseServer) AccessLogsManager() accesslogs.Manager {
	return Create(s, func() accesslogs.Manager {
		accessLogManager := accesslogsmanager.NewManager(accesslogsmanager.NewRepository(s.AccessLogDBConn()), s.Store(), s.PermissionsManager(), s.GeoLocationManager())
		accessLogManager.StartPeriodicCleanup(
			context.Background(),
			s.Config.ReverseProxy.AccessLogRetentionDays,
			s.Config.ReverseProxy.AccessLogCleanupIntervalHours,
		)
		s.OnStop(accessLogManager.StopPeriodicCleanup)
		return accessLogManager
	})
}

func loadTLSConfig(certFile, certKey string) (*tls.Config, error) {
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

func unaryInterceptor(
	ctx context.Context,
	req interface{},
	info *grpc.UnaryServerInfo,
	handler grpc.UnaryHandler,
) (interface{}, error) {
	reqID := xid.New().String()
	//nolint
	ctx = context.WithValue(ctx, hook.ExecutionContextKey, hook.GRPCSource)
	//nolint
	ctx = context.WithValue(ctx, nbContext.RequestIDKey, reqID)
	return handler(ctx, req)
}

func streamInterceptor(
	srv interface{},
	ss grpc.ServerStream,
	info *grpc.StreamServerInfo,
	handler grpc.StreamHandler,
) error {
	reqID := xid.New().String()
	wrapped := grpcMiddleware.WrapServerStream(ss)
	//nolint
	ctx := context.WithValue(ss.Context(), hook.ExecutionContextKey, hook.GRPCSource)
	//nolint
	wrapped.WrappedContext = context.WithValue(ctx, nbContext.RequestIDKey, reqID)
	return handler(srv, wrapped)
}

// realIPOptions uses the transport peer unless it matches an explicitly
// configured proxy CIDR. X-Forwarded-For takes precedence over X-Real-IP.
func realIPOptions(cfg nbconfig.ReverseProxy) []realip.Option {
	if cfg.TrustedHTTPProxiesCount > 0 {
		log.WithContext(context.Background()).Warn(
			"TrustedHTTPProxiesCount skips X-Forwarded-For entries by position before TrustedHTTPProxies filters by address. " +
				"An incorrect count may skip the real client IP and produce an incorrect source address.",
		)
	}

	return []realip.Option{
		realip.WithTrustedPeers(cfg.TrustedPeers),
		realip.WithTrustedProxies(cfg.TrustedHTTPProxies),
		realip.WithTrustedProxiesCount(cfg.TrustedHTTPProxiesCount),
		realip.WithHeaders([]string{realip.XForwardedFor, realip.XRealIp}),
	}
}
