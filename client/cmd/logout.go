// logout.go | client/cmd/logout.go | rev 4.0.0
package cmd

import (
	"context"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/bitwisexornot/netbranch/client/internal/profilemanager"
	"github.com/bitwisexornot/netbranch/client/proto"
)

var logoutCmd = &cobra.Command{
	Use:     "deregister",
	Aliases: []string{"logout"},
	Short:   "Withdraw the active peer lease and disconnect",
	Long:    "Request withdrawal of the peer lease and disconnect locally. The peer identity and key binding stay reserved. Fresh foreground approval is required to sign back in.",
	RunE: func(cmd *cobra.Command, args []string) error {
		cmd.SetOut(cmd.OutOrStdout())

		ctx, cancel := context.WithTimeout(cmd.Context(), time.Second*15)
		defer cancel()

		conn, err := DialClientGRPCServer(ctx, daemonAddr)
		if err != nil {
			return fmt.Errorf("connect to daemon: %v", err)
		}
		defer conn.Close()

		daemonClient := proto.NewDaemonServiceClient(conn)

		req := &proto.LogoutRequest{}

		if profileName != "" {
			req.ProfileName = &profileName

			currUser, err := profilemanager.InvokingUser()
			if err != nil {
				return fmt.Errorf("get current user: %v", err)
			}
			username := currUser.Username
			req.Username = &username
		}

		if _, err := daemonClient.Logout(ctx, req); err != nil {
			return daemonCallError("deregister", err)
		}

		cmd.Println("Peer lease withdrawn")
		return nil
	},
}

func init() {
	logoutCmd.PersistentFlags().StringVar(&profileName, profileNameFlag, "", profileNameDesc)
}
