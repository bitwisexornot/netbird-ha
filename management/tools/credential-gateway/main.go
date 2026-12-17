// main.go|management/tools/credential-gateway/main.go|rev 4.2.0
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/bitwisexornot/netbranch/management/server/workload"
	"github.com/bitwisexornot/netbranch/version"
)

func main() { os.Exit(execute()) }
func execute() int {
	path := flag.String("config", "", "absolute path to the protected deployment")
	family := flag.String("family", "", "commissioned machine, setup or pat arm")
	commission := flag.Bool("import", false, "offline approved grant import, no listener")
	review := flag.Bool("review", false, "verify signed site enrollment without opening a listener or importing a grant")
	showVersion := flag.Bool("version", false, "print release version")
	flag.Parse()
	if *showVersion && flag.NArg() == 0 && flag.NFlag() == 1 {
		fmt.Fprintln(os.Stdout, version.NetbranchVersion())
		return 0
	}
	if *review {
		if *commission || *showVersion || flag.NArg() != 0 || workload.ReviewEnrollment(*path, *family) != nil {
			fmt.Fprintln(os.Stderr, "credential enrollment withheld")
			return 1
		}
		return 0
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if flag.NArg() != 0 || workload.Run(ctx, *path, *family, *commission) != nil {
		fmt.Fprintln(os.Stderr, "credential gateway withheld")
		return 1
	}
	return 0
}
