// managed.go|client/ssh/client/managed.go|rev 4.1.0
package client

import (
	"context"
	"errors"
	"net"
	"runtime"

	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc"
	"google.golang.org/grpc/peer"

	"github.com/bitwisexornot/netbranch/client/internal/daemonaddr"
	"github.com/bitwisexornot/netbranch/client/internal/ipcauth"
	"github.com/bitwisexornot/netbranch/client/proto"
	"github.com/bitwisexornot/netbranch/client/ssh/detection"
)

// DetectDestination selects the Dashboard proxy for an enrolled destination
// even if its host-admin policy blocks the initial TCP dial until sign-in.
// This is only a routing hint. The SSH handshake must still verify the current
// host key via the daemon before transmitting the newly issued credential.
func DetectDestination(ctx context.Context, host string, port int, daemonAddr string) (detection.ServerType, error) {
	probe, cancel := context.WithTimeout(ctx, detection.DefaultTimeout)
	kind, err := detection.DetectSSHServerType(probe, &net.Dialer{}, host, port)
	cancel()
	var op *net.OpError
	if err == nil || port != 22 || runtime.GOOS != "linux" || !daemonaddr.CarriesIdentity(daemonAddr) ||
		ctx.Err() != nil || !errors.As(err, &op) || op.Op != "dial" {
		return kind, err
	}
	if mappedSSHHost(ctx, host, daemonAddr) {
		return detection.ServerTypeNetBranchJWT, nil
	}
	return kind, err
}

func mappedSSHHost(ctx context.Context, host, daemonAddr string) bool {
	query, cancel := context.WithTimeout(ctx, detection.DefaultTimeout)
	defer cancel()
	conn, err := connectToDaemon(daemonAddr)
	if err != nil {
		return false
	}
	defer conn.Close()
	var server peer.Peer
	req := &proto.GetPeerSSHHostKeyRequest{PeerAddress: host}
	reply, err := proto.NewDaemonServiceClient(conn).GetPeerSSHHostKey(query, req, grpc.Peer(&server))
	id, ok := server.AuthInfo.(ipcauth.AuthInfo)
	if err != nil || !ok || !id.Identity.Known() || id.Identity.UID != 0 || !reply.GetFound() {
		return false
	}
	_, _, _, _, err = ssh.ParseAuthorizedKey(reply.GetSshHostKey())
	return err == nil
}
