// resource.go|management/internals/shared/grpc/resource.go|rev 2.0.0
package grpc

import (
	"context"
	"net"
	"net/netip"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	svc "github.com/bitwisexornot/netbranch/management/internals/modules/reverseproxy/service"
	"github.com/bitwisexornot/netbranch/management/server/resourcegate"
	pb "github.com/bitwisexornot/netbranch/shared/management/proto"
)

func (s *ProxyServiceServer) SetResourceAuthority(g *resourcegate.Manager) { s.resources = g }

// resourceMapping deliberately accepts just one immutable HTTPS destination.
// More complex target selection must not take place after approval.
func resourceMapping(service *svc.Service, p resourcegate.Policy) bool {
	if service == nil || !service.Private || !service.Enabled || service.RequiresInteractiveAuth() || service.ProxyCluster != p.Cluster ||
		service.AccountID != p.Account || service.ID != p.Service || service.Domain != p.Domain() || len(service.AccessGroups) == 0 ||
		service.Mode != svc.ModeHTTP || service.RewriteRedirects || len(service.Targets) != 1 {
		return false
	}
	t := service.Targets[0]
	return t != nil && t.ServiceID == p.Service && t.AccountID == p.Account && t.Enabled && t.Host == p.BackendIP && t.Port == p.BackendPort && t.Protocol == "https" &&
		(t.Path == nil || *t.Path == "/" || *t.Path == "") && (t.AccessAction == "" || t.AccessAction == svc.TargetAccessActionInherit) &&
		!t.Options.SkipTLSVerify && t.Options.DirectUpstream && !t.ProxyProtocol && len(t.Options.Middlewares) == 0 && len(t.Options.CustomHeaders) == 0 &&
		(t.Options.PathRewrite == "" || t.Options.PathRewrite == svc.PathRewritePreserve)
}

// AuthorizeResource always starts from the Management-authenticated access token
// and a live mapping stream on this replica. Client-supplied identifiers merely
// select enrolled records. They confer no authority.
func (s *ProxyServiceServer) AuthorizeResource(ctx context.Context, i *pb.ResourceIntent) (*pb.ResourceProof, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	deny := status.Error(codes.PermissionDenied, "resource refused")
	t := GetProxyTokenFromContext(ctx)
	if t == nil || !t.IsValid() || s.resources == nil || s.tunnelLease == nil || s.serviceManager == nil || i == nil || s.requireCurrentProxyToken(ctx, t.ID) != nil {
		return nil, deny
	}
	p, err := s.resources.Policy(i, t.ID)
	if err != nil || enforceAccountScope(ctx, p.Account) != nil {
		return nil, deny
	}
	c, ok := s.connectedProxies.Load(p.Proxy)
	conn, valid := c.(*proxyConnection)
	if !ok || !valid || conn == nil || conn.ctx == nil || conn.ctx.Err() != nil || conn.tokenID != t.ID || conn.address != p.Cluster || conn.proxyID != p.Proxy ||
		(conn.accountID != nil && *conn.accountID != p.Account) || !conn.capabilities.GetPrivate() || !conn.capabilities.GetSupportsPrivateService() {
		return nil, deny
	}
	svc, err := s.serviceManager.GetServiceByDomain(ctx, p.Domain())
	if err != nil || !resourceMapping(svc, p) {
		return nil, deny
	}
	addr, e := netip.ParseAddrPort(p.ListenerAddress)
	if e != nil || s.peersManager == nil {
		return nil, deny
	}
	listener, err := s.peersManager.GetPeerByTunnelIP(ctx, p.Account, net.IP(addr.Addr().AsSlice()))
	if err != nil || listener == nil || listener.Key != p.ListenerKey || listener.UserID == "" || listener.AccountID != p.Account || listener.IP.String() != addr.Addr().String() {
		return nil, deny
	}
	peer, err := s.peersManager.GetPeerByTunnelIP(ctx, p.Account, net.ParseIP(i.TunnelIp))
	if err != nil || peer == nil || peer.UserID == "" || peer.AccountID != p.Account || peer.IP.String() != i.TunnelIp {
		return nil, deny
	}
	digest, err := resourcegate.PeerHash(peer.Key)
	if err != nil || digest != i.PeerSha256 {
		return nil, deny
	}
	// The original live validator checks current membership, blocked owner,
	// enrollment and lease. Its user identity never leaves this server.
	result, err := s.ValidateTunnelPeer(ctx, &pb.ValidateTunnelPeerRequest{Domain: p.Domain(), TunnelIp: i.TunnelIp})
	if err != nil || !result.GetValid() {
		return nil, deny
	}
	deadline, err := s.tunnelLease(ctx, peer.Key)
	if err != nil || !deadline.After(time.Now()) || conn.ctx.Err() != nil {
		return nil, deny
	}
	if t.ExpiresAt != nil && t.ExpiresAt.Before(deadline) {
		deadline = *t.ExpiresAt
	}
	proof, err := s.resources.Apply(ctx, i, t.ID, peer.Key, deadline)
	if err != nil || conn.ctx.Err() != nil || ctx.Err() != nil {
		return nil, deny
	}
	return proof, nil
}
