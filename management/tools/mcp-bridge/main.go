// main.go|management/tools/mcp-bridge/main.go|rev 3.0.0
package main

import (
	"context"
	"fmt"
	"github.com/netbirdio/netbird/management/server/mcptrust"
	"os"
	"os/signal"
	"syscall"
)

func run() int {
	args := os.Args[1:]
	if len(args) == 2 && args[0] == "serve" {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if mcptrust.Serve(ctx, args[1]) == nil {
			return 0
		}
	} else if len(args) == 5 && args[0] == "apply" {
		if mcptrust.Apply(args[1], args[2], args[3], args[4]) == nil {
			return 0
		}
	} else {
		fmt.Fprintln(os.Stderr, "mcp-bridge serve CONFIG | apply CONFIG PROPOSAL CLAIM RECEIPT")
		return 2
	}
	fmt.Fprintln(os.Stderr, "MCP operation withheld. Reconcile exact status before retrying.")
	return 1
}
func main() { os.Exit(run()) }
