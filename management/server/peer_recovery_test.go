// peer_recovery_test.go|management/server/peer_recovery_test.go|rev 4.2.0
package server

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/mock/gomock"

	"github.com/bitwisexornot/netbranch/management/server/authority"
	"github.com/bitwisexornot/netbranch/management/server/store"
	"github.com/bitwisexornot/netbranch/management/server/types"
	"github.com/bitwisexornot/netbranch/shared/management/status"
)

func TestReconnectAccountRead(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want error
	}{
		{"database", status.NewGetAccountFromStoreError(context.DeadlineExceeded), authority.ErrUnavailable},
		{"timeout", context.DeadlineExceeded, authority.ErrUnavailable},
		{"cancel", context.Canceled, authority.ErrUnavailable},
		{"missing", status.Errorf(status.NotFound, "absent"), authority.ErrDenied},
		{"refusal", status.Errorf(status.PermissionDenied, "refused"), authority.ErrDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := store.NewMockStore(gomock.NewController(t))
			db.EXPECT().GetAccountIDByPeerPubKey(gomock.Any(), "peer").Return("", tc.err).Times(2)
			am := &DefaultAccountManager{Store: db}
			for _, committed := range []bool{false, true} {
				ctx := authority.WithReconnect(t.Context(), new(authority.Store))
				login := types.PeerLogin{WireGuardPubKey: "peer", AuthPubKey: "proof", SSHKey: "public"}
				if committed {
					ctx = (&authority.Claim{Committed: true}).WithContext(t.Context())
					login.UserID = "owner"
				}
				p, n, checks, ssh, err := am.LoginPeer(ctx, login)
				if !errors.Is(err, tc.want) || p != nil || n != nil || checks != nil || ssh {
					t.Fatalf("committed=%v: unexpected disposition %v", committed, err)
				}
			}
		})
	}
}
