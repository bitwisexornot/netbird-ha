// management_ha.go|management/internals/server/management_ha.go|rev 4.1.0

package server

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/mcptrust"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	log "github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	nbconfig "github.com/bitwisexornot/netbranch/management/internals/server/config"
	"github.com/bitwisexornot/netbranch/management/internals/shared/db"
	"github.com/bitwisexornot/netbranch/management/server/activity"
	activitystore "github.com/bitwisexornot/netbranch/management/server/activity/store"
	"github.com/bitwisexornot/netbranch/management/server/store"
	"github.com/bitwisexornot/netbranch/management/server/types"
	"github.com/bitwisexornot/netbranch/shared/distributed"
	"github.com/bitwisexornot/netbranch/shared/peerauth"
)

const (
	managementHABootstrapLock = int64(0x4e424d474d544841)
	managementHABootstrapWait = 45 * time.Second
	managementHASchemaWait    = 2 * time.Minute
	managementHAProbeTimeout  = 5 * time.Second
)

type managementHAState struct {
	mcpConfigFile  string
	mcp            *mcptrust.Verifier
	mcpServer      *http.Server
	cluster        string
	authority      *db.Conn
	activity       activity.Store
	accessLogs     *db.Conn
	redis          *redis.Client
	networkMapDSN  string
	networkMapPool *pgxpool.Pool
	transportKey   wgtypes.Key
	stopUpdates    func()
}

func (h *managementHAState) keyPrefix(role string) string {
	return distributed.NamespaceKey(h.cluster, "management", role) + ":"
}

func (h *managementHAState) close() {
	if h.networkMapPool != nil {
		h.networkMapPool.Close()
	}
	if h.activity != nil {
		_ = h.activity.Close(context.Background())
	}
	if h.accessLogs != nil && h.accessLogs != h.authority {
		_ = h.accessLogs.Close()
	}
	if h.authority != nil {
		_ = h.authority.Close()
	}
	if h.redis != nil {
		_ = h.redis.Close()
	}
}

type managementHAInputs struct {
	primaryDSN  string
	activityDSN string
	accessDSN   string
	mapDSN      string
	replicaDSN  string
	redisURL    string
}

func readManagementHAInputs(cfg nbconfig.ManagementHA) (managementHAInputs, error) {
	var inputs managementHAInputs
	for _, file := range []struct {
		name, path string
		out        *string
	}{
		{"postgresDSNFile", cfg.PostgresDSNFile, &inputs.primaryDSN},
		{"eventPostgresDSNFile", cfg.EventPostgresDSNFile, &inputs.activityDSN},
		{"accessLogPostgresDSNFile", cfg.AccessLogPostgresDSNFile, &inputs.accessDSN},
		{"networkMapPrimaryDSNFile", cfg.NetworkMapPrimaryDSNFile, &inputs.mapDSN},
		{"networkMapReplicaDSNFile", cfg.NetworkMapReplicaDSNFile, &inputs.replicaDSN},
		{"redisURLFile", cfg.RedisURLFile, &inputs.redisURL},
	} {
		value, err := nbconfig.ReadManagementHASecret(file.name, file.path)
		if err != nil {
			return managementHAInputs{}, err
		}
		*file.out = value
	}
	if inputs.mapDSN == "" {
		inputs.mapDSN = inputs.primaryDSN
	}
	return inputs, nil
}

// prepareManagementHA binds the database and Redis namespaces before anything
// that can accept peer or API traffic is started. Replica startup and migrations
// share a PostgreSQL advisory lock on a dedicated session.
func (s *BaseServer) prepareManagementHA(parent context.Context) (_ func(), resultErr error) {
	if s.Config.ManagementHAConfigFile == "" {
		return nil, errors.New("file-backed PostgreSQL and Redis settings are required")
	}

	// Both replicas must present the same commissioned deployment.
	if s.Config.DeploymentFile == "" {
		return nil, errors.New("reviewed deployment file is required")
	}

	cfg, err := nbconfig.LoadManagementHA(s.Config.ManagementHAConfigFile)
	if err != nil {
		return nil, err
	}
	inputs, err := readManagementHAInputs(cfg)
	if err != nil {
		return nil, err
	}
	fingerprint, err := managementHAFingerprint(s.Config, cfg, inputs)
	if err != nil {
		return nil, err
	}
	opts, err := redis.ParseURL(inputs.redisURL)
	if err != nil || opts.Network != "tcp" {
		return nil, errors.New("management HA Redis URL must use redis or rediss TCP")
	}

	ctx, cancel := context.WithTimeout(parent, managementHABootstrapWait)
	defer cancel()
	h := &managementHAState{
		cluster: cfg.ClusterID, networkMapDSN: inputs.mapDSN, mcpConfigFile: cfg.MCPConfigFile,
	}
	defer func() {
		if resultErr != nil {
			h.close()
		}
	}()

	h.authority, err = db.OpenPostgres(ctx, inputs.primaryDSN, db.DefaultPoolConfig)
	if err != nil {
		return nil, errors.New("management HA could not connect to the primary PostgreSQL authority")
	}

	// Closing this dedicated connection releases the session lock even if
	// application startup ends while PostgreSQL is temporarily unreachable.
	lockConn, err := pgx.Connect(ctx, inputs.primaryDSN)
	if err != nil {
		return nil, errors.New("management HA could not reach PostgreSQL for startup serialization")
	}
	release := func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), managementHAProbeTimeout)
		defer cancel()
		_ = lockConn.Close(closeCtx)
	}
	defer func() {
		if resultErr != nil {
			release()
		}
	}()
	if _, err := lockConn.Exec(ctx, "SELECT pg_advisory_lock($1)", managementHABootstrapLock); err != nil {
		return nil, errors.New("management HA could not acquire the PostgreSQL startup lock")
	}
	if primary, err := postgresWritablePrimary(ctx, lockConn); err != nil || !primary {
		return nil, errors.New("management HA authority must be a writable PostgreSQL primary")
	}
	// The production listener must never create or migrate a site. Verify the
	// original commission record before acquiring the shared service marker.
	profile, err := deployment.Load(s.Config.DeploymentFile)
	if err != nil || profile.Match(s.Config.Identity) != nil {
		return nil, deployment.ErrInvalid
	}
	var approved bool
	if lockConn.QueryRow(ctx, `SELECT EXISTS (
 SELECT FROM authority_deployment d JOIN authority_site s ON s.operation_id=d.operation_id
 JOIN authority_audit a ON a.action='deployment.commission' AND a.operation_digest=s.plan_sha256 AND a.principal_digest=d.trust_sha256
 WHERE d.id AND d.active AND d.deployment_id=$1 AND d.organization_id=$2
 AND d.config_digest=$3 AND d.cli_stream=$4 AND d.dashboard_stream=$5 AND s.singleton
 AND d.review_sha256=s.plan_sha256 AND d.readback_sha256=s.approval_sha256
 AND s.issuer=$6 AND s.tenant=$7 AND s.version=2 AND s.jwks_epoch >= $8
 AND (s.jwks_epoch > $8 OR s.jwks_sha256=$9)
 AND (SELECT count(*) FROM pg_index WHERE indrelid='peers'::regclass
 AND indisvalid AND indisunique AND indexrelid IN ('idx_account_ip'::regclass,
 'idx_account_dnslabel'::regclass,'idx_peers_key_unique'::regclass))=3)`,
		profile.DeploymentID, profile.OrganizationID, profile.Digest, profile.CLIStream,
		profile.DashboardStream, profile.Issuer, profile.Tenant, profile.MinimumEpoch,
		profile.MinimumKeyset).Scan(&approved) != nil || !approved {
		return nil, errors.New("management HA requires a confirmed signed commission and current peer constraints")
	}
	if !probeWritableDatabase(ctx, inputs.activityDSN) {
		return nil, errors.New("management HA activity store must be a reachable writable PostgreSQL database")
	}

	marker := h.keyPrefix("deployment") + "authority"
	var expected atomic.Pointer[string]
	h.redis = openManagementHARedis(opts, marker, &expected)
	authorityID, err := bindManagementHA(ctx, lockConn, h.redis, marker, cfg.ClusterID, fingerprint, endpointFingerprint(opts))
	if err != nil {
		return nil, err
	}
	expected.Store(&authorityID)
	h.transportKey, err = managementHATransportKey(s.Config.DataStoreEncryptionKey, authorityID)
	if err != nil {
		return nil, err
	}

	if h.networkMapDSN != inputs.primaryDSN {
		if err := verifyManagementHAMapPrimary(ctx, h.networkMapDSN, authorityID); err != nil {
			return nil, err
		}
	}
	if inputs.replicaDSN != "" {
		h.networkMapPool, err = openManagementHAMapReplica(ctx, inputs.replicaDSN, authorityID)
		if err != nil {
			return nil, err
		}
	}
	// Schema inspection of a populated primary is not a client operation.
	// Give it a separate bound after lock acquisition. No listener is open.
	if ctx.Err() != nil {
		return nil, errors.New("management HA startup checks timed out")
	}
	schemaCtx, stopSchema := context.WithTimeout(parent, managementHASchemaWait)
	defer stopSchema()
	h.activity, err = activitystore.OpenCommissioned(schemaCtx, inputs.activityDSN, s.Config.DataStoreEncryptionKey)
	if err != nil {
		return nil, errors.New("management HA could not initialize the PostgreSQL activity store")
	}
	h.accessLogs = h.authority
	if inputs.accessDSN != "" {
		if !probeWritableDatabase(schemaCtx, inputs.accessDSN) {
			return nil, errors.New("management HA access log store must be a reachable writable PostgreSQL database")
		}
		h.accessLogs, err = db.OpenPostgresWithoutPool(schemaCtx, inputs.accessDSN)
		if err != nil {
			return nil, errors.New("management HA could not initialize the PostgreSQL access log store")
		}
	}
	if err := h.accessLogs.DB(nil).WithContext(schemaCtx).Exec("SELECT account_id, timestamp FROM access_log_entries LIMIT 0").Error; err != nil {
		return nil, errors.New("management HA requires the commissioned PostgreSQL access log store")
	}

	// Reuse the commissioned schema without running historical backfills.
	mainStore, err := s.newMainStore(schemaCtx, h.authority)
	if err != nil {
		return nil, errors.New("management HA could not initialize the primary store")
	}
	// A lost lock session or a demoted primary cannot publish a writer.
	if primary, err := postgresWritablePrimary(schemaCtx, lockConn); err != nil || !primary || schemaCtx.Err() != nil {
		return nil, errors.New("management HA lost the primary during schema initialization")
	}
	if endpoints, ok := inputs.endpointDigest(opts); ok {
		log.WithField("endpoint_sha256", endpoints).Info("Management HA storage endpoints")
	}
	s.managementHA = h
	Inject[store.Store](s, mainStore)
	s.OnStop(h.close)
	return release, nil
}

// managementHATransportKey binds the encrypted Management RPC identity to the
// shared datastore secret and the durable PostgreSQL deployment identity.
func managementHATransportKey(dataStoreKey, authorityID string) (wgtypes.Key, error) {
	var key wgtypes.Key
	rawKey, err := base64.StdEncoding.DecodeString(dataStoreKey)
	if err != nil || len(rawKey) != len(key) || authorityID == "" {
		return key, errors.New("management HA cannot derive the transport key without a datastore key and authority identity")
	}
	material, err := hkdf.Key(sha256.New, rawKey, []byte(authorityID), "netbranch-management-ha-rpc-wireguard-v1", len(key))
	if err != nil {
		return key, errors.New("management HA could not derive the transport key")
	}
	copy(key[:], material)
	// Keep the RFC 7748 scalar encoding used by the WireGuard key generator.
	key[0] &= 248
	key[31] &= 127
	key[31] |= 64
	return key, nil
}

func postgresWritablePrimary(ctx context.Context, conn *pgx.Conn) (bool, error) {
	var primary bool
	err := conn.QueryRow(ctx, "SELECT NOT pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off'").Scan(&primary)
	return primary, err
}

func managementHAFingerprint(cfg *nbconfig.Config, ha nbconfig.ManagementHA, inputs managementHAInputs) (string, error) {
	if cfg.StoreConfig.Engine != types.PostgresStoreEngine {
		return "", errors.New("management HA requires the configured store engine postgres")
	}
	if cfg.CacheRedisURLFile != "" {
		return "", errors.New("management HA supplies the shared Redis cache; omit the standalone cache Redis URL file")
	}
	rawKey, err := base64.StdEncoding.DecodeString(cfg.DataStoreEncryptionKey)
	if err != nil || len(rawKey) != 32 {
		return "", errors.New("management HA requires an explicitly configured 32-byte base64 datastore encryption key")
	}
	primary, err := postgresEndpoint(inputs.primaryDSN)
	if err != nil {
		return "", errors.New("management HA primary PostgreSQL DSN is invalid")
	}
	activity, err := postgresEndpoint(inputs.activityDSN)
	if err != nil {
		return "", errors.New("management HA activity PostgreSQL DSN is invalid")
	}
	if activity == primary {
		return "", errors.New("management HA activity and primary stores must be separate PostgreSQL databases")
	}
	accessLogs := "authority"
	if inputs.accessDSN != "" {
		accessLogs, err = postgresEndpoint(inputs.accessDSN)
		if err != nil {
			return "", errors.New("management HA access log PostgreSQL DSN is invalid")
		}
	}
	peerKey := ""
	if file := cfg.PeerAuth.SigningKeyFile; file != "" {
		key, err := peerauth.LoadSigningKeyFile(file)
		if err != nil {
			return "", errors.New("management HA could not verify the peer-auth signing key")
		}
		peerKey = fmt.Sprint(key.Public())
	}
	profile := cfg.Identity
	if err := profile.Validate(); err != nil {
		return "", err
	}
	roots, err := os.ReadFile(profile.CAFile)
	if err != nil || len(roots) == 0 {
		return "", errors.New("management HA cannot read identity CA bundle")
	}
	settings := digest("netbranch/management", cfg.DataStoreEncryptionKey, primary, activity, accessLogs, peerKey,
		"host-grants", "user-only", "netbranch-dashboard", "netbranch-cli", strconv.Itoa(profile.Version),
		profile.Issuer, profile.Tenant, profile.JWKSURL, digest(string(roots)), profile.DashboardOrigin, profile.ClientOrigin,
		strconv.Itoa(profile.RefreshSeconds), strconv.Itoa(profile.MaxStaleSeconds), strconv.Itoa(profile.PeerLeaseSeconds))
	d, err := deployment.Load(cfg.DeploymentFile)
	if err != nil || d.Match(profile) != nil {
		return "", deployment.ErrInvalid
	}
	return digest("netbranch/deployment", settings, d.Digest), nil
}

func postgresEndpoint(dsn string) (string, error) {
	parsed, err := pgx.ParseConfig(dsn)
	if err != nil {
		return "", err
	}
	if parsed.Host == "" || parsed.Database == "" {
		return "", errors.New("host and database are required")
	}
	return digest(strings.ToLower(parsed.Host), strconv.Itoa(int(parsed.Port)), parsed.Database), nil
}

func digest(fields ...string) string {
	hash := sha256.New()
	for _, field := range fields {
		// Length framing handles embedded separators and empty fields.
		_, _ = fmt.Fprintf(hash, "%d:%s", len(field), field)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func endpointFingerprint(opts *redis.Options) string {
	return digest(strings.ToLower(opts.Addr), strconv.Itoa(opts.DB), strconv.FormatBool(opts.TLSConfig != nil))
}

// endpointDigest reports effective storage targets without the deployment
// fingerprint, credentials, raw DSNs or paths to protected files.
func (in managementHAInputs) endpointDigest(opts *redis.Options) (string, bool) {
	if in.accessDSN == "" {
		in.accessDSN = in.primaryDSN
	}
	if in.mapDSN == "" {
		in.mapDSN = in.primaryDSN
	}
	fields := []string{"storage-v1", endpointFingerprint(opts)}
	for _, dsn := range []string{in.primaryDSN, in.activityDSN, in.accessDSN, in.mapDSN, in.replicaDSN} {
		if dsn == "" {
			fields = append(fields, "")
			continue
		}
		endpoint, err := postgresEndpoint(dsn)
		if err != nil {
			return "", false
		}
		fields = append(fields, endpoint)
	}
	return digest(fields...), true
}

func probeWritableDatabase(parent context.Context, dsn string) bool {
	ctx, cancel := context.WithTimeout(parent, managementHAProbeTimeout)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return false
	}
	defer conn.Close(context.Background())
	writable, err := postgresWritablePrimary(ctx, conn)
	return err == nil && writable
}

func openManagementHARedis(opts *redis.Options, marker string, expected *atomic.Pointer[string]) *redis.Client {
	opts.ContextTimeoutEnabled = true
	opts.MaxRetries = -1 // Never replay a consuming Redis command after an ambiguous reply.
	opts.DialerRetries = 1
	opts.DialTimeout = managementHAProbeTimeout
	opts.ReadTimeout = 2 * time.Second
	opts.WriteTimeout = 2 * time.Second
	opts.PoolTimeout = 2 * time.Second
	opts.PoolSize = 16
	opts.MaxActiveConns = 32
	opts.DisableIdentity = true
	opts.OnConnect = func(ctx context.Context, conn *redis.Conn) error {
		authority := expected.Load()
		if authority == nil {
			return nil // Bootstrap checks this connection before any users start.
		}
		value, err := conn.Get(ctx, marker).Result()
		if err != nil || value != *authority {
			return errors.New("management HA Redis authority marker changed")
		}
		return nil
	}
	return redis.NewClient(opts)
}

// bindManagementHA records a single deployment in the main database and
// checks that Redis points to the same deployment. The bootstrap row allows
// recovery after interruption between PostgreSQL and Redis writes. Once
// initialized, a missing marker is a failed startup rather than a clean cache.
func bindManagementHA(parent context.Context, db *pgx.Conn, cache *redis.Client, marker, cluster, fingerprint, endpoint string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, managementHAProbeTimeout)
	defer cancel()
	if err := cache.Ping(ctx).Err(); err != nil {
		return "", errors.New("management HA could not reach the shared Redis cache")
	}

	const table = "netbranch_management_ha_deployment"
	if _, err := db.Exec(ctx, "CREATE TABLE IF NOT EXISTS "+table+" ("+
		"singleton BOOLEAN PRIMARY KEY CHECK (singleton), cluster_id TEXT NOT NULL, "+
		"fingerprint TEXT NOT NULL, authority_id TEXT NOT NULL, "+
		"redis_bootstrap TEXT NOT NULL, initialized BOOLEAN NOT NULL)"); err != nil {
		return "", errors.New("management HA could not create the PostgreSQL deployment binding")
	}

	var storedCluster, storedFingerprint, authority, storedEndpoint string
	var initialized bool
	err := db.QueryRow(ctx, "SELECT cluster_id, fingerprint, authority_id, redis_bootstrap, initialized FROM "+table+
		" WHERE singleton").Scan(&storedCluster, &storedFingerprint, &authority, &storedEndpoint, &initialized)
	if errors.Is(err, pgx.ErrNoRows) {
		authority, err = distributed.NewToken()
		if err != nil {
			return "", err
		}
		if _, err := db.Exec(ctx, "INSERT INTO "+table+" VALUES (TRUE, $1, $2, $3, $4, FALSE)",
			cluster, fingerprint, authority, endpoint); err != nil {
			return "", errors.New("management HA could not persist the PostgreSQL deployment binding")
		}
		storedCluster, storedFingerprint, storedEndpoint = cluster, fingerprint, endpoint
	} else if err != nil {
		return "", errors.New("management HA could not read the PostgreSQL deployment binding")
	}
	if storedCluster != cluster || storedFingerprint != fingerprint {
		return "", errors.New("management HA deployment mismatch for cluster, issuer, store or signing keys")
	}
	if !initialized && storedEndpoint != endpoint {
		return "", errors.New("management HA Redis endpoint changed during deployment bootstrap")
	}

	current, err := cache.Get(ctx, marker).Result()
	if errors.Is(err, redis.Nil) && !initialized {
		created, putErr := cache.SetNX(ctx, marker, authority, 0).Result()
		if putErr != nil {
			return "", errors.New("management HA could not bootstrap the Redis authority marker")
		}
		if created {
			current, err = authority, nil
		} else {
			current, err = cache.Get(ctx, marker).Result()
		}
	}
	if err != nil || current != authority {
		return "", errors.New("management HA Redis authority marker is missing or does not match PostgreSQL")
	}
	if !initialized {
		if _, err := db.Exec(ctx, "UPDATE "+table+" SET initialized = TRUE WHERE singleton"); err != nil {
			return "", errors.New("management HA could not finish the PostgreSQL deployment binding")
		}
	}
	return authority, nil
}

func verifyManagementHAMapPrimary(parent context.Context, dsn, expected string) error {
	ctx, cancel := context.WithTimeout(parent, managementHAProbeTimeout)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return errors.New("management HA could not connect to the network-map primary")
	}
	defer conn.Close(context.Background())
	var replica bool
	var id string
	if err := conn.QueryRow(ctx, "SELECT pg_is_in_recovery(), authority_id "+
		"FROM netbranch_management_ha_deployment WHERE singleton").Scan(&replica, &id); err != nil || replica || id != expected {
		return errors.New("management HA network-map primary must read the same PostgreSQL authority")
	}
	return nil
}

func openManagementHAMapReplica(parent context.Context, dsn, expected string) (*pgxpool.Pool, error) {
	ctx, cancel := context.WithTimeout(parent, managementHAProbeTimeout)
	defer cancel()
	pool, err := db.OpenPgxPool(ctx, dsn, db.DefaultPoolConfig)
	if err != nil {
		return nil, errors.New("management HA could not connect to the network-map replica")
	}
	var replica bool
	var id string
	if err := pool.QueryRow(ctx, "SELECT pg_is_in_recovery(), authority_id "+
		"FROM netbranch_management_ha_deployment WHERE singleton").Scan(&replica, &id); err != nil || !replica || id != expected {
		pool.Close()
		return nil, errors.New("management HA network-map replica must follow the same PostgreSQL authority")
	}
	log.Info("Management HA verified the network-map replica authority")
	return pool, nil
}
