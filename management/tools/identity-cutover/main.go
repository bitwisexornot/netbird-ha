// main.go|management/tools/identity-cutover/main.go|rev 2.1.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"

	combined "github.com/netbirdio/netbird/combined/cmd"
	"github.com/netbirdio/netbird/management/internals/server"
	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
	nbjwt "github.com/netbirdio/netbird/shared/auth/jwt"
)

func read(path string, standalone bool) (*nbconfig.Config, error) {
	if !standalone {
		c, err := combined.LoadConfig(path)
		if err != nil {
			return nil, err
		}
		if err = c.Validate(); err != nil {
			return nil, err
		}
		return c.ToManagementConfig()
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var c nbconfig.Config
	if nbjwt.DecodeConfigJSON(file, &c) != nil {
		return nil, errors.New("invalid configuration")
	}
	return &c, nil
}
func main() {
	path := flag.String("config", "", "protected service configuration file")
	standalone := flag.Bool("standalone", false, "read standalone Management JSON")
	action := flag.String("action", "plan", "plan or apply, status for deployment transitions")
	transition := flag.String("transition", "", "protected successor deployment request")
	signatures := flag.String("signatures", "", "protected transition signature file for apply")
	approval := flag.String("approval", "", "approved plan digest")
	peer := flag.String("peer-approval", "", "independently compared peer plan digest")
	trust := flag.String("trust", "", "independent reviewer public keys")
	reviewPath := flag.String("review", "", "protected HA transition review for apply")
	flag.Parse()
	if flag.NArg() != 0 || *path == "" || (*action != "plan" && *action != "apply" && (*action != "status" || *transition == "")) || (*transition == "" && *signatures != "") {
		flag.Usage()
		os.Exit(2)
	}
	cfg, err := read(*path, *standalone)
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid service profile")
		os.Exit(1)
	}
	if *transition != "" {
		if *approval != "" || *peer != "" || *reviewPath != "" || *trust == "" || (*action == "apply") != (*signatures != "") {
			flag.Usage()
			os.Exit(2)
		}
		out, e := server.DeploymentTransition(context.Background(), cfg, *action, *transition, *trust, *signatures)
		if e != nil {
			fmt.Fprintln(os.Stderr, "deployment transition refused or unconfirmed, keep both writers fenced and inspect status")
			os.Exit(1)
		}
		if _, e = os.Stdout.Write(out); e != nil {
			os.Exit(1)
		}
		return
	}
	digest, err := server.IdentityCutover(context.Background(), cfg, *action == "apply", *approval, *peer, *trust, *reviewPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "transition refused or unconfirmed, verify profiles, approvals and deployment identity")
		os.Exit(1)
	}
	if _, err = fmt.Fprintln(os.Stdout, digest); err != nil {
		os.Exit(1)
	}
}
