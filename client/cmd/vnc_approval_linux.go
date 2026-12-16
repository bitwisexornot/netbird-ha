// vnc_approval_linux.go|client/cmd/vnc_approval_linux.go|rev 4.1.0
//go:build linux && !android

package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/bitwisexornot/netbranch/client/internal/approval"
	"github.com/bitwisexornot/netbranch/client/internal/portal"
	"github.com/bitwisexornot/netbranch/client/proto"
)

func init() {
	rootCmd.AddCommand(&cobra.Command{
		Use: "vnc-approval", Short: "Review the next incoming VNC request on the local console",
		Args: cobra.NoArgs, RunE: reviewVNC,
	})
}

// A terminal-only Linux host has no desktop prompt. Subscribe to the same
// approval event as the UI and confirm a single live request on /dev/tty.
func reviewVNC(cmd *cobra.Command, _ []string) error {
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if (daemonAddr != "unix:///var/run/netbranch.sock" && daemonAddr != "unix:///run/netbranch.sock") ||
		!portal.ApprovalForeground(ctx, uint32(os.Geteuid()), int32(os.Getpid())) {
		return errors.New("VNC review requires a local active system session")
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer tty.Close()
	conn, err := DialClientGRPCServer(ctx, daemonAddr)
	if err != nil {
		return err
	}
	defer conn.Close()
	client := proto.NewDaemonServiceClient(conn)
	stream, err := client.SubscribeEvents(ctx, &proto.SubscribeRequest{})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintln(tty, "Waiting for a VNC request")
	for {
		event, err := stream.Recv()
		if err != nil {
			return err
		}
		m := event.GetMetadata()
		if event.GetCategory() != proto.SystemEvent_APPROVAL || m[approval.MetaKind] != approval.KindVNC || m[approval.MetaRequestID] == "" {
			continue
		}
		expires, e := time.Parse(time.RFC3339, m[approval.MetaExpiresAt])
		if e != nil || !time.Now().Before(expires) {
			continue
		}
		deadline, cancel := context.WithDeadline(ctx, expires)
		defer cancel()
		if _, err = fmt.Fprintf(tty, "VNC request from %q via %q, mode %q, local user %q. Enter view or control to approve, anything else denies. ", m["initiator"], m["source_ip"], m["mode"], m["username"]); err != nil {
			return err
		}
		answer, err := portal.ReadHidden(deadline, tty)
		_, _ = fmt.Fprintln(tty)
		if err != nil {
			return err
		}
		view := string(answer) == "view"
		accept := view || string(answer) == "control"
		out, err := client.RespondApproval(deadline, &proto.RespondApprovalRequest{RequestId: m[approval.MetaRequestID], Accept: accept, ViewOnly: view})
		if err != nil {
			return err
		}
		if !out.GetMatched() {
			return errors.New("VNC review expired or already answered")
		}
		_, _ = fmt.Fprintf(tty, "VNC request answered, accepted=%t view-only=%t\n", accept, view)
		return nil
	}
}
