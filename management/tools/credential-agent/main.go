// main.go|management/tools/credential-agent/main.go|rev 2.0.0
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/bitwisexornot/netbranch/management/server/workload"
	"github.com/bitwisexornot/netbranch/version"
)

func main() {
	path := flag.String("config", "", "absolute protected agent or offline provisioning file")
	action := flag.String("action", "", "provision, machine_enroll, machine_connect, setup_redeem, pat_access or status")
	showVersion := flag.Bool("version", false, "print release version")
	flag.Parse()
	if *showVersion && flag.NArg() == 0 && flag.NFlag() == 1 {
		fmt.Fprintln(os.Stdout, version.NetbranchVersion())
		return
	}
	if flag.NArg() == 0 {
		switch *action {
		case "provision":
			if workload.Provision(*path) == nil {
				return
			}
		case "machine_enroll", "machine_connect", "setup_redeem", "pat_access", "status":
			result, e := workload.Act(context.Background(), *path, *action)
			if e == nil && json.NewEncoder(os.Stdout).Encode(result) == nil {
				return
			}
		}
	}
	fmt.Fprintln(os.Stderr, "credential operation withheld or unresolved")
	os.Exit(1)
}
