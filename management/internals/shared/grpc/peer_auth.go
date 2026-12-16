package grpc

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"

	log "github.com/sirupsen/logrus"

	nbpeer "github.com/bitwisexornot/netbranch/management/server/peer"
	"github.com/bitwisexornot/netbranch/shared/management/proto"
)

// loginAuthPubKey returns the peer's auth key from the login request, base64 encoded. A missing or
// malformed key yields empty: Login refuses the request.
func loginAuthPubKey(req *proto.LoginRequest) string {
	key := req.GetPeerKeys().GetAuthPubKey()
	if len(key) == 0 {
		return ""
	}
	if len(key) != ed25519.PublicKeySize {
		log.Infof("rejecting malformed peer auth key of %d bytes", len(key))
		return ""
	}
	return base64.StdEncoding.EncodeToString(key)
}

func peerAuthKeys(peer *nbpeer.Peer) PeerAuthKeys {
	return PeerAuthKeys{WGPubKey: peer.Key, AuthPubKey: peer.AuthPubKey}
}

// relayCredentials never substitutes a shared credential for a peer-bound token.
func (s *Server) relayCredentials(ctx context.Context, peer *nbpeer.Peer) ([]byte, error) {
	token, err := s.secretsManager.GenerateAuthToken(peerAuthKeys(peer))
	if err != nil || len(token) == 0 {
		log.WithContext(ctx).Errorf("cannot issue bound peer credentials for peer %s", peer.ID)
		return nil, deniedPeer()
	}
	return token, nil
}
