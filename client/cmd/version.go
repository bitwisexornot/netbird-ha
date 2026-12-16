package cmd

import (
	"github.com/spf13/cobra"

	"github.com/bitwisexornot/netbranch/version"
)

var (
	versionCmd = &cobra.Command{
		Use:   "version",
		Short: "Print the NetBranch's client application version",
		Run: func(cmd *cobra.Command, args []string) {
			cmd.SetOut(cmd.OutOrStdout())
			out := version.NetbranchVersion()
			if version.IsDevelopmentVersion(out) {
				if commit := version.NetbranchCommit(); commit != "" {
					out += "-" + commit
				}
			}
			cmd.Println(out)
		},
	}
)
