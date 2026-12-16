package cmd

import (
	"os"
	"runtime"

	"github.com/spf13/cobra"

	"github.com/bitwisexornot/netbranch/version"
)

const (
	// ExitSetupFailed defines exit code
	ExitSetupFailed = 1
)

var (
	logLevel       string
	defaultLogFile string
	logFile        string
	legacyHA       bool

	rootCmd = &cobra.Command{
		Use:     "netbranch-signal",
		Short:   "",
		Long:    "",
		Version: version.NetbranchVersion(),
	}
)

// Execute executes the root command.
func Execute() error {
	return rootCmd.Execute()
}

func init() {
	defaultLogFile = "/var/log/netbranch/signal.log"

	if runtime.GOOS == "windows" {
		defaultLogFile = os.Getenv("PROGRAMDATA") + "\\Netbranch\\" + "signal.log"
	}

	rootCmd.PersistentFlags().StringVar(&logLevel, "log-level", "info", "")
	rootCmd.PersistentFlags().StringVar(&logFile, "log-file", defaultLogFile, "sets Netbranch log path. If console is specified the log will be output to stdout")
	rootCmd.PersistentFlags().BoolVar(&legacyHA, "ha-enabled", false, "legacy HA selection")
	_ = rootCmd.PersistentFlags().MarkHidden("ha-enabled")
	rootCmd.AddCommand(runCmd)
}
