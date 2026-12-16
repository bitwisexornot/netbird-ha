// admin_test.go | management/cmd/admin | rev 1.0.0
package admincmd

import (
	"context"
	"github.com/bitwisexornot/netbranch/management/server/store"
	"github.com/spf13/cobra"
	"testing"
)

func TestAdminCommands(t *testing.T) {
	root := NewCommands(func(_ *cobra.Command, _ func(context.Context, store.Store) error) error {
		t.Fatal("listing commands must not open a store")
		return nil
	})
	commands := map[string]bool{}
	for _, cmd := range root.Commands() {
		commands[cmd.Name()] = true
	}
	if len(commands) != 2 || !commands["token"] || !commands["proxy"] {
		t.Fatalf("unexpected administrator commands: %v", commands)
	}
}
