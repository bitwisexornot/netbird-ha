// mcp.go|management/internals/server/mcp.go|rev 4.0.0
package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/redis/go-redis/v9"
	log "github.com/sirupsen/logrus"

	"github.com/bitwisexornot/netbranch/management/internals/modules/mcpapi"
	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/mcptrust"
	"github.com/bitwisexornot/netbranch/management/server/resourcegate"
)

func enrolledMCP(path string, d deployment.Profile, until int64) (*mcptrust.Verifier, *deployment.MCPScope, error) {
	v, err := mcptrust.Open(path, mcpapi.CatalogSHA256())
	if err != nil {
		return nil, nil, deployment.ErrInvalid
	}
	issuer, tenant, id, hash, epoch, tools := v.Binding()
	if issuer != d.Issuer || tenant != d.Tenant || id != d.DeploymentID || !mcpapi.ValidScope(v.MaxMode(), tools) {
		return nil, nil, deployment.ErrInvalid
	}
	stream, previous, expires := v.Lineage()
	enrollment := &deployment.MCPScope{SHA256: hash, Stream: stream, Previous: previous, Epoch: epoch, Expires: expires}
	var resources []deployment.RotationResource
	if d.ResourceFile != "" {
		resources, err = resourcegate.RotationResources(d, until)
	}
	if err != nil || !d.AllowsMCP(enrollment, resources, until) {
		return nil, nil, deployment.ErrInvalid
	}
	return v, enrollment, nil
}

// startMCP is shared by standalone and Combined startup. The ordinary HTTP
// listener never sees this endpoint, the mTLS credential or the assertion.
func (s *BaseServer) startMCP(ctx context.Context) error {
	h := s.managementHA
	var d deployment.Profile
	if s.Config.DeploymentFile != "" {
		var err error
		d, err = deployment.Load(s.Config.DeploymentFile)
		if err != nil || d.Match(s.Config.Identity) != nil {
			return deployment.ErrInvalid
		}
	}
	if h == nil || h.mcpConfigFile == "" {
		if d.MCPSHA256 != "" {
			return errors.New("commissioned MCP listener missing")
		}
		return nil
	}
	if d.MCPSHA256 == "" {
		return errors.New("MCP requires a commissioned deployment")
	}
	cfg, err := mcpapi.Load(h.mcpConfigFile)
	if err != nil {
		return err
	}
	v, _, err := enrolledMCP(cfg.TrustFile, d, 0)
	if err != nil {
		return errors.New("MCP policy differs from the enrolled deployment")
	}
	scope := h.keyPrefix("mcp") + d.Digest + ":"
	c := mcpapi.Controls{
		Local: func(ctx context.Context, p *mcptrust.Proof) bool { return s.mcpLocal(ctx, p, d) },
		Admit: func(ctx context.Context, p *mcptrust.Proof) bool { return mcpAdmit(ctx, h.redis, scope, p.ClientID) },
		Observe: func(ctx context.Context, p *mcptrust.Proof, tool string) (map[string]any, int64, int64) {
			if tool == "get_placement_status" {
				observed, expires, ok := d.PlacementObservation()
				if !ok {
					return nil, 1, 0
				}
				// Round down, never extending the signed millisecond validity window.
				return map[string]any{"eligible": true, "expiresAt": expires / 1000}, observed / 1000, expires / 1000
			}
			return s.mcpObservation(ctx, p, d, tool)
		},
	}
	if cfg.WitnessFile != "" {
		c.Witnesses, err = mcpapi.LoadWitnesses(cfg.WitnessFile, d.MCPSHA256)
		if err != nil {
			return errors.New("MCP witness enrollment invalid")
		}
	}
	srv, err := cfg.HTTPServer(mcpapi.New(v, s.Router(), c))
	if err != nil {
		return err
	}
	srv.BaseContext = func(net.Listener) context.Context { return ctx }
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return errors.New("MCP listener unavailable")
	}
	h.mcp = v
	h.mcpServer = srv
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.WithContext(ctx).Error("MCP listener stopped")
		}
	}()
	return nil
}

// An MCP assertion cannot provision a user, refresh a peer lease, reconcile
// groups, or elevate the role approved in the local enrollment ceremony.
const mcpAuthorization = `SELECT EXISTS (
 SELECT FROM authority_bindings b
 JOIN users u ON u.id=b.user_id AND u.account_id=b.account_id
 JOIN accounts a ON a.id=b.account_id
 CROSS JOIN authority_site s CROSS JOIN authority_deployment d
 WHERE b.subject=$1 AND b.user_id=$2 AND b.account_id=$3
 AND NOT b.disabled AND NOT b.conflicted AND b.fenced_at<$4
 AND (NOT COALESCE(a.settings_jwt_groups_enabled,false) OR b.reconciled)
 AND u.role IN ('owner','admin') AND u.role=b.approved_role
 AND NOT u.blocked AND NOT u.pending_approval AND NOT u.is_service_user
 AND s.singleton AND s.version=2 AND s.tenant=$5 AND s.issuer=$6
 AND d.id AND d.active AND d.config_digest=$7 AND NOT pg_is_in_recovery())`

func (s *BaseServer) mcpLocal(ctx context.Context, p *mcptrust.Proof, d deployment.Profile) bool {
	h := s.managementHA
	q, stop := context.WithTimeout(ctx, 750*time.Millisecond)
	defer stop()
	if !deployment.ID(p.Subject) || !d.Placed() || s.mcpSuspended(q, p.AccountID) {
		return false
	}
	var active bool
	err := h.authority.DB(nil).Statement.ConnPool.QueryRowContext(q, mcpAuthorization, p.Subject, p.UserID, p.AccountID, p.IssuedAt.Unix(), d.Tenant, d.Issuer, d.Digest).Scan(&active)
	return err == nil && active && q.Err() == nil
}

// Counters share one Redis authority across all arms. The keys use only the
// cluster, deployment digest (including tenant and generation) and client hash.
// The first request opens a 60-second window. Refusals never extend its TTL.
var mcpWindow = redis.NewScript(`
local function allowed(k,limit)
 local n=redis.call('INCR',k)
 if n==1 then redis.call('PEXPIRE',k,60000) end
 return n<=limit and redis.call('PTTL',k)>0
end
if allowed(KEYS[1],60) and allowed(KEYS[2],240) then return 1 end
return 0`)

func mcpAdmit(ctx context.Context, r *redis.Client, scope, client string) bool {
	if r == nil || client == "" || scope == "" {
		return false
	}
	q, stop := context.WithTimeout(ctx, 500*time.Millisecond)
	defer stop()
	val, err := mcpWindow.Run(q, r, []string{scope + deployment.SHA([]byte(client)), scope + "all"}).Int()
	return err == nil && val == 1
}
