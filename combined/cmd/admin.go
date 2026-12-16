package cmd

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/bitwisexornot/netbranch/formatter/hook"
	admincmd "github.com/bitwisexornot/netbranch/management/cmd/admin"
	tokencmd "github.com/bitwisexornot/netbranch/management/cmd/token"
	"github.com/bitwisexornot/netbranch/management/server/store"
	"github.com/bitwisexornot/netbranch/management/server/types"
	"github.com/bitwisexornot/netbranch/util"
)

// newAdminCommands creates the admin command tree with combined-specific resource openers.
func newAdminCommands() *cobra.Command {
	return admincmd.NewCommands(withAdminStoreOnly)
}

func newLegacyTokenCommand() *cobra.Command {
	cmd := tokencmd.NewCommands(tokencmd.StoreOpener(withAdminStoreOnly))
	cmd.Deprecated = "use 'admin token' instead"
	return cmd
}

// withAdminStoreOnly opens the management store for an administrative operation.
func withAdminStoreOnly(cmd *cobra.Command, fn func(ctx context.Context, s store.Store) error) error {
	return withAdminConfig(cmd, func(ctx context.Context, cfg *CombinedConfig) error {
		managementStore, err := openAdminStore(ctx, cfg)
		if err != nil {
			return err
		}
		defer admincmd.CloseStore(ctx, managementStore)

		return fn(ctx, managementStore)
	})
}

func withAdminConfig(cmd *cobra.Command, fn func(ctx context.Context, cfg *CombinedConfig) error) error {
	if err := util.InitLog("error", "console"); err != nil {
		return fmt.Errorf("init log: %w", err)
	}

	ctx := context.WithValue(cmd.Context(), hook.ExecutionContextKey, hook.SystemSource) //nolint:staticcheck

	cfg, err := LoadConfig(configPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	cfg.ApplyAdminDefaults()
	applyServerStoreEnv(cfg.Server.Store)

	return fn(ctx, cfg)
}

func openAdminStore(ctx context.Context, cfg *CombinedConfig) (store.Store, error) {
	managementStore, err := store.NewStore(ctx, types.Engine(cfg.Management.Store.Engine), cfg.Management.DataDir, nil, true)
	if err != nil {
		return nil, fmt.Errorf("create store: %w", err)
	}
	return managementStore, nil
}
