// dashboard.go|client/ssh/dashboard.go|rev 4.2.0
package ssh

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/peer"

	"github.com/bitwisexornot/netbranch/client/internal/ipcauth"
	"github.com/bitwisexornot/netbranch/client/internal/portal"
	"github.com/bitwisexornot/netbranch/client/proto"
)

// RequestJWTToken gets one verified Dashboard proof. No device grant,
// cached bearer, browser callback, password on argv or shell environment.
func RequestJWTToken(ctx context.Context, daemon proto.DaemonServiceClient, showReceipt bool) (string, func(), error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var remote peer.Peer
	start, err := daemon.RequestJWTAuth(ctx, &proto.RequestJWTAuthRequest{}, grpc.Peer(&remote))
	if err != nil {
		return "", nil, err
	}
	identity, ok := remote.AuthInfo.(ipcauth.AuthInfo)
	op, err := uuid.Parse(start.GetOperation())
	if !ok || !identity.Identity.Known() || identity.Identity.UID != 0 || err != nil || op.Version() != 4 || op.String() != start.GetOperation() ||
		start.GetExpiresIn() != 120 || start.GetMaxTokenAge() != 600 || start.GetManagementOrigin() == "" {
		return "", nil, portal.ErrDenied
	}
	// Give the operator a correlation before any request can commit. The
	// independent review path can retire only that issuance if its response
	// or the eventual logout reply is lost. This reference grants no access.
	// A private terminal is required and stdout belongs to ProxyCommand.
	operation := uuid.NewString()
	tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
	if err != nil {
		return "", nil, portal.ErrDenied
	}
	_, err = fmt.Fprintf(tty, "Dashboard sign-in reference %s (keep for reconciliation if interrupted)\n", operation)
	closeErr := tty.Close()
	if err != nil || closeErr != nil {
		return "", nil, portal.ErrDenied
	}
	var token string
	session, err := portal.InteractiveSSH(ctx, start.GetManagementOrigin(), operation, sshPrompt, func(ctx context.Context, raw string) error {
		out, err := daemon.WaitJWTToken(ctx, &proto.WaitJWTTokenRequest{Operation: start.GetOperation(), DashboardToken: raw})
		if err != nil {
			return portal.ErrDenied
		}
		if out.GetToken() != raw || out.GetTokenType() != "Bearer" || out.GetExpiresIn() <= 0 || out.GetExpiresIn() > 3600 {
			return portal.ErrIdentity
		}
		token = out.GetToken()
		return nil
	})
	if err != nil || token == "" {
		if err == nil {
			err = portal.ErrIdentity
		}
		return "", nil, err
	}
	// Never send the receipt into ProxyCommand's SSH stream, a daemon log,
	// or the remote session. The UUID cannot be used as a bearer credential.
	if showReceipt {
		if tty, openErr := os.OpenFile("/dev/tty", os.O_WRONLY, 0); openErr == nil {
			_, _ = fmt.Fprintln(tty, "Verified Dashboard session", session.DashboardID())
			_ = tty.Close()
		}
	}
	return token, sync.OnceFunc(func() {
		// Revoke exactly the Dashboard generation opened for this connection,
		// including when a target rejects the credential. Logout is bounded and
		// independent of any cancellation of the SSH command itself.
		if err := session.Logout(context.Background()); err != nil {
			log.Warn("Could not confirm logout of the SSH Dashboard session")
		}
	}), nil
}

// ProxyCommand's standard descriptors are the SSH transport itself.
func sshPrompt(ctx context.Context, origin, subject string) (portal.Credentials, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return portal.Credentials{}, portal.ErrDenied
	}
	defer tty.Close()
	_, _ = fmt.Fprintf(tty, "NetBranch SSH sign-in at %s for account %s\n", origin, subject)
	c := portal.Credentials{}
	for i, field := range []*string{&c.Username, &c.Password, &c.TOTP} {
		if _, err = fmt.Fprint(tty, []string{"Username (hidden) ", "Password ", "Current one-time code "}[i]); err != nil {
			return portal.Credentials{}, portal.ErrDenied
		}
		line, err := portal.ReadHidden(ctx, tty)
		_, _ = fmt.Fprintln(tty)
		if err != nil {
			clear(line)
			return portal.Credentials{}, portal.ErrDenied
		}
		*field = string(line)
		clear(line)
	}
	return c, nil
}
