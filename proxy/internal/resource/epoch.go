// epoch.go|proxy/internal/resource/epoch.go|rev 4.1.0
package resource

import (
	"context"
	"net"
	"net/netip"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	"github.com/bitwisexornot/netbranch/management/server/resourcegate"
)

// EpochDatabase is the per-resource, certificate-only reader enrollment.
// Management owns the sole writable floor in the authority database.
type EpochDatabase struct {
	Name string           `json:"database"`
	User string           `json:"user"`
	TLS  transport.Config `json:"tls"`
}

type sharedEpoch struct {
	server  EpochDatabase
	channel *transport.DatabaseChannel
	policy  resourcegate.Policy
	tenant  string
}

var dbID = regexp.MustCompile("^[a-z][a-z0-9_]{0,62}$")

func connectEpochs(c EpochDatabase, p resourcegate.Policy, tenant string) (*sharedEpoch, error) {
	to, err := netip.ParseAddrPort(c.TLS.Address)
	from, se := netip.ParseAddr(c.TLS.SourceIP)
	if err != nil || se != nil || !to.Addr().Is4() || !to.Addr().IsPrivate() || !from.Is4() || !from.IsPrivate() ||
		from == to.Addr() || !dbID.MatchString(c.Name) || !dbID.MatchString(c.User) || tenant == "" {
		return nil, resourcegate.ErrDenied
	}
	channel, e := transport.NewDatabaseChannel(c.TLS)
	if e != nil {
		return nil, resourcegate.ErrDenied
	}
	return &sharedEpoch{server: c, channel: channel, policy: p, tenant: tenant}, nil
}

// AcceptEpoch intentionally never advances the shared row. A different
// snapshot, restore, stale cached key, role replacement or network partition
// must all fail before either a reservation or a backend connection.
func (s *sharedEpoch) AcceptEpoch(ctx context.Context, issuer string, epoch int64, digest string) error {
	p, c := s.policy, s.server
	if issuer != p.Issuer || epoch < 1 || !deployment.ValidHash(digest) {
		return resourcegate.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tlsConfig, err := s.channel.TLS()
	if err != nil {
		return resourcegate.ErrDenied
	}
	// The pgx constructor initializes its protocol defaults. Override every
	// connection and credential field before opening a single pinned TLS
	// channel. No password, DNS, service file or plaintext fallback.
	cfg, err := pgx.ParseConfig("host=127.0.0.1 port=5432 dbname=postgres user=postgres sslmode=disable connect_timeout=2")
	if err != nil {
		return resourcegate.ErrDenied
	}
	dest := netip.MustParseAddrPort(c.TLS.Address)
	cfg.Host, cfg.Port, cfg.Database, cfg.User, cfg.Password = dest.Addr().String(), dest.Port(), c.Name, c.User, ""
	cfg.Fallbacks, cfg.TLSConfig = nil, tlsConfig
	// One query per fresh authenticated connection. Direct TLS and a single
	// extended-protocol exchange avoid negotiating SSL and then preparing a
	// statement that will never be reused. Retain the complete role check.
	cfg.SSLNegotiation = "direct"
	cfg.DefaultQueryExecMode = pgx.QueryExecModeExec
	cfg.RuntimeParams = map[string]string{"search_path": "pg_catalog", "default_transaction_read_only": "on", "statement_timeout": "1200"}
	cfg.ValidateConnect, cfg.AfterConnect = nil, nil
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(c.TLS.SourceIP)}}
	cfg.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != c.TLS.Address {
			return nil, resourcegate.ErrDenied
		}
		return dialer.DialContext(ctx, "tcp4", address)
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return resourcegate.ErrDenied
	}
	defer func() { _ = conn.Close(ctx) }()
	var same bool
	err = conn.QueryRow(ctx, `SELECT session_user=current_user AND current_user=$1::text
        AND nb_resource_epoch.matches($2::uuid,$3::uuid,$4::uuid,$5,$6,$7,$8::bigint,$9)`,
		c.User, p.Deployment, p.Org, p.Resource, p.Proxy, s.tenant, issuer, epoch, digest).Scan(&same)
	if err != nil || !same || ctx.Err() != nil {
		return resourcegate.ErrDenied
	}
	if _, err = s.channel.TLS(); err != nil || ctx.Err() != nil {
		return resourcegate.ErrDenied
	}
	return nil
}
