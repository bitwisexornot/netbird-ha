// main.go|management/tools/mcp-bridge/main.go|rev 3.0.0
package main

import (
	"context"
	"fmt"
	"github.com/bitwisexornot/netbranch/management/server/mcptrust"
	"os"
	"os/signal"
	"syscall"
)

func run() int {
	args := os.Args[1:]
	switch {
	case len(args) == 2 && args[0] == "serve":
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if mcptrust.Serve(ctx, args[1]) == nil {
			return 0
		}
	case len(args) == 3 && args[0] == "handoff":
		if mcptrust.Handoff(args[1], args[2]) == nil {
			return 0
		}
	case len(args) == 5 && args[0] == "apply":
		if mcptrust.Apply(args[1], args[2], args[3], args[4]) == nil {
			return 0
		}
	default:
		fmt.Fprintln(os.Stderr, "mcp-bridge serve CONFIG | handoff PINS BUNDLE | apply CONFIG PROPOSAL CLAIM RECEIPT")
		return 2
	}
	fmt.Fprintln(os.Stderr, "MCP operation withheld. Reconcile exact status before retrying.")
	return 1
}
func main() { os.Exit(run()) }
