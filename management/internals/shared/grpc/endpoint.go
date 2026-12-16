// endpoint.go|management/internals/shared/grpc/endpoint.go|rev 4.1.0
package grpc

import (
	"context"
	nbjwt "github.com/bitwisexornot/netbranch/shared/auth/jwt"
	pb "google.golang.org/protobuf/proto"
	"sort"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/auth"
	"github.com/bitwisexornot/netbranch/management/server/authority"
	"github.com/bitwisexornot/netbranch/shared/management/endpoint"
	sharedgrpc "github.com/bitwisexornot/netbranch/shared/management/grpc"
	"github.com/bitwisexornot/netbranch/shared/management/networkmap"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
)

// endpointSession is owned by one authenticated Sync stream. The writer
// accepts the acknowledgment on either replica over encrypted SyncMeta.
type endpointSession struct {
	disabled bool
	unsent   bool
	browser  bool
	identity *nbjwt.Profile
	store    *authority.Store
	hello    *rpc.EndpointHello
	frame    *rpc.EndpointFrame
	hosts    []endpoint.Host
	digest   []byte
}

func (s *Server) endpointPolicy() uint32 {
	if !s.requiresPolicy() {
		return 0
	}
	return s.authManager.(auth.PeerManager).Authority().EndpointPolicy()
}

func (s *Server) endpointStream(hello *rpc.EndpointHello) (*endpointSession, error) {
	if s.endpointPolicy() == 0 && hello == nil {
		return &endpointSession{disabled: true}, nil
	}
	if s.endpointPolicy() != endpoint.Version || !endpoint.Hello(hello) {
		return nil, deniedPeer()
	}
	return &endpointSession{store: s.authManager.(auth.PeerManager).Authority(), hello: hello}, nil
}

// materializeEndpoint converts either supported source shape to one full
// snapshot. Recalculating a component envelope independently on two hosts
// can change repeated-field order. Send the exact bytes we committed to.
// Only the unordered peer collections are sorted, never ordered ACLs.
func materializeEndpoint(ctx context.Context, key string, m *rpc.SyncResponse, serial uint64) error {
	var nm *rpc.NetworkMap
	switch m.Version {
	case int32(sharedgrpc.Base):
		if m.NetworkMap == nil || m.NetworkMapEnvelope != nil {
			return deniedPeer()
		}
		nm = pb.Clone(m.NetworkMap).(*rpc.NetworkMap)
	case int32(sharedgrpc.ComponentNetworkMap):
		if m.NetworkMapEnvelope.GetFull() == nil || m.NetworkMap != nil {
			return deniedPeer()
		}
		_, name, _ := strings.Cut(m.GetPeerConfig().GetFqdn(), ".")
		expanded, e := networkmap.EnvelopeToNetworkMap(ctx, m.NetworkMapEnvelope, key, name, false)
		if e != nil {
			return deniedPeer()
		}
		nm = expanded.NetworkMap
	default:
		return deniedPeer()
	}
	if nm == nil || nm.Serial != serial {
		return deniedPeer()
	}
	for _, peers := range [][]*rpc.RemotePeerConfig{nm.RemotePeers, nm.OfflinePeers} {
		sort.SliceStable(peers, func(i, j int) bool { return peers[i].GetWgPubKey() < peers[j].GetWgPubKey() })
	}
	m.Version = int32(sharedgrpc.Base)
	m.NetworkMap = nm
	m.NetworkMapEnvelope = nil
	return nil
}

func (p *endpointSession) issue(ctx context.Context, key string, m *rpc.SyncResponse) error {
	if p == nil {
		return nil
	}
	if p.browser {
		if p.identity == nil || browserOrigin(*p.identity, m.NetbranchConfig) != nil {
			return deniedPeer()
		}
	}
	if p.disabled {
		if serial, has := mapRevision(m); has && p.identity != nil {
			return p.hostMap(ctx, key, m, serial)
		}
		return nil
	}
	hosts, digest := p.hosts, p.digest
	serial, has := mapRevision(m)
	switch {
	case has:
		if err := p.hostMap(ctx, key, m, serial); err != nil {
			return err
		}
		var e error
		hosts, digest, e = endpoint.Snapshot(m.NetworkMap, key)
		if e != nil {
			return deniedPeer()
		}

	case p.frame == nil || m.NetworkMap != nil || m.NetworkMapEnvelope != nil:
		return deniedPeer()
	default:
		serial = p.frame.Serial
	}
	offer := p.store.OfferEndpoint
	if p.unsent {
		if !has || serial <= p.frame.Serial {
			return errStaleMap
		}
		offer = p.store.ReplaceUnsentEndpoint
	} else if p.frame != nil && p.store.WaitEndpoint(ctx, key, p.frame) != nil {
		return deniedPeer()
	}
	query, cancel := context.WithTimeout(ctx, syncSessionCheckTimeout)
	defer cancel()
	frame, e := offer(query, key, p.hello, p.frame, serial, digest, hosts, m.PolicyExpiresAt)
	if e == authority.ErrStaleMap {
		return errStaleMap
	}
	if e != nil || frame.Deadline <= time.Now().Unix() {
		return deniedPeer()
	}
	p.hosts, p.digest = hosts, digest
	p.frame = frame
	p.unsent = false
	m.Endpoint = frame
	return nil
}

func (s *Server) applied(ctx context.Context, key string, msg *rpc.SyncMetaRequest) (*rpc.Empty, error) {
	if s.endpointPolicy() != endpoint.Version || msg.Meta != nil || msg.Applied == nil || len(msg.ProtoReflect().GetUnknown()) != 0 {
		return nil, deniedPeer()
	}
	q, cancel := context.WithTimeout(ctx, syncSessionCheckTimeout)
	defer cancel()
	if e := s.authManager.(auth.PeerManager).Authority().AcknowledgeEndpoint(q, key, msg.Applied); e != nil {
		if e == authority.ErrStaleMap {
			return nil, errStaleMap
		}
		return nil, deniedPeer()
	}
	return &rpc.Empty{}, nil
}

func (pu *PeerUpdateHandler) withEndpoint(e *endpointSession) *PeerUpdateHandler {
	pu.endpoint = e
	return pu
}
