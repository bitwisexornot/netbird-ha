package cmd

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/netbirdio/netbird/formatter/hook"
	admincmd "github.com/netbirdio/netbird/management/cmd/admin"
	tokencmd "github.com/netbirdio/netbird/management/cmd/token"
	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/util"
)

var adminDatadir string

// newAdminCommands creates the admin command tree with management-specific resource openers.
func newAdminCommands() *cobra.Command {
	cmd := admincmd.NewCommands(withAdminStoreOnly)
	cmd.PersistentFlags().StringVar(&adminDatadir, "datadir", "", "Override the data directory from config")
	return cmd
}

func newLegacyTokenCommand() *cobra.Command {
	cmd := tokencmd.NewCommands(tokencmd.StoreOpener(withAdminStoreOnly))
	cmd.Deprecated = "use 'admin token' instead"
	cmd.PersistentFlags().StringVar(&nbconfig.MgmtConfigPath, "config", defaultMgmtConfig, "Netbird config file location")
	return cmd
}

// withAdminStoreOnly opens the management store for an administrative operation.
func withAdminStoreOnly(cmd *cobra.Command, fn func(ctx context.Context, s store.Store) error) error {
	return withAdminConfig(cmd, func(ctx context.Context, config *nbconfig.Config, datadir string) error {
		managementStore, err := openAdminStore(ctx, config, datadir)
		if err != nil {
			return err
		}
		defer admincmd.CloseStore(ctx, managementStore)

		return fn(ctx, managementStore)
	})
}

func withAdminConfig(cmd *cobra.Command, fn func(ctx context.Context, config *nbconfig.Config, datadir string) error) error {
	if err := util.InitLog("error", "console"); err != nil {
		return fmt.Errorf("init log: %w", err)
	}

	ctx := context.WithValue(cmd.Context(), hook.ExecutionContextKey, hook.SystemSource) //nolint:staticcheck

	config, datadir, err := loadAdminMgmtConfig()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	return fn(ctx, config, datadir)
}

func loadAdminMgmtConfig() (*nbconfig.Config, string, error) {
	config := &nbconfig.Config{}
	if _, err := util.ReadJsonWithEnvSub(nbconfig.MgmtConfigPath, config); err != nil {
		return nil, "", err
	}

	datadir := config.Datadir
	if adminDatadir != "" {
		datadir = adminDatadir
	}
	return config, datadir, nil
}

func openAdminStore(ctx context.Context, config *nbconfig.Config, datadir string) (store.Store, error) {
	managementStore, err := store.NewStore(ctx, config.StoreConfig.Engine, datadir, nil, true)
	if err != nil {
		return nil, fmt.Errorf("create store: %w", err)
	}
	return managementStore, nil
}
