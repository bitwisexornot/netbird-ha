// main.go | client/link/cmd/nblink/main.go | rev 1.0.0
// Command nblink forwards local listeners into a NetBranch network from an
// unprivileged process.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/bitwisexornot/netbranch/client/link"
	"github.com/bitwisexornot/netbranch/util"
	"github.com/bitwisexornot/netbranch/version"
)

func main() {
	if err := rootCmd().Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "nblink: %v\n", err)
		os.Exit(1)
	}
}

func rootCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "nblink",
		Short:   "Check a local forwarding configuration",
		Long:    "Only --check is available. This build has no Link enrollment grant.",
		Example: "  nblink --check --forward 'http://8080=https://grafana.internal'",
		Version: version.NetbranchVersion(),
		// A stray positional argument is a mistake, most often a forward spec
		// that lost its --forward, and must not start the forwarder anyway.
		Args: cobra.NoArgs,
		// main prints the error, so cobra must not print it a second time.
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	raw := link.BindFlags(cmd)

	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		if err := link.SetFlagsFromEnvVars(cmd); err != nil {
			return err
		}

		cfg, err := raw.Resolve()
		if err != nil {
			return err
		}

		if err := util.InitLog(cfg.LogLevel, util.LogConsole); err != nil {
			return fmt.Errorf("init log: %w", err)
		}

		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()

		return link.Run(ctx, cfg)
	}

	return cmd
}
