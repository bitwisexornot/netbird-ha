// Package admincmd provides reusable cobra commands for self-hosted administrator helpers.
// Both the management and combined binaries use these commands, each providing
// their own opener to handle config loading and storage initialization.
package admincmd

import (
	"context"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	"github.com/bitwisexornot/netbranch/management/cmd/proxy"
	"github.com/bitwisexornot/netbranch/management/cmd/token"
	"github.com/bitwisexornot/netbranch/management/server/store"
)

// StoreOpener initializes only the management store from the command context and calls fn.
type StoreOpener func(cmd *cobra.Command, fn func(ctx context.Context, s store.Store) error) error

// NewCommands creates the admin command tree with the given resource openers.
func NewCommands(open StoreOpener) *cobra.Command {
	adminCmd := &cobra.Command{
		Use:   "admin",
		Short: "Self-hosted administrator helpers",
		Long:  "Manage service tokens and proxies. For user access or account recovery contact your site identity administrator.",
	}
	if open != nil {
		adminCmd.AddCommand(tokencmd.NewCommands(tokencmd.StoreOpener(open)))
		adminCmd.AddCommand(proxycmd.NewCommands(proxycmd.StoreOpener(open)))
	}
	return adminCmd
}

// CloseStore closes the management store and logs cleanup errors at debug level.
func CloseStore(ctx context.Context, s store.Store) {
	if s == nil {
		return
	}
	if err := s.Close(ctx); err != nil {
		log.Debugf("close store: %v", err)
	}
}
