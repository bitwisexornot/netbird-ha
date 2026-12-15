// main.go|management/internals/modules/mcpapi/testdata/fixture/main.go|rev 3.0.0
// Test-only listener. It exposes the real MCP transport and verifier over
// synthetic inventory. It neither touches a site nor implements Management.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"

	"github.com/gorilla/mux"
	"github.com/netbirdio/netbird/management/internals/modules/mcpapi"
	"github.com/netbirdio/netbird/management/server/mcptrust"
)

const row = `{"id":"peer-demo","name":"test","connected":true}`

func main() {
	path := flag.String("config", "", "absolute listener profile")
	userid := flag.String("user", "test", "synthetic caller")
	account := flag.String("account", "site-one", "synthetic account")
	catalog := flag.Bool("catalog", false, "print catalog digest")
	expected := flag.Bool("expected", false, "print expected REST projection")
	flag.Parse()
	if *catalog {
		fmt.Println(mcpapi.CatalogSHA256())
		return
	}
	if *expected {
		fmt.Println("[" + row + "]")
		return
	}
	b, e := exec.Command("/usr/bin/systemd-detect-virt", "--vm").Output()
	if e != nil || strings.TrimSpace(string(b)) != "qemu" || os.Geteuid() != 0 {
		log.Fatal("isolated QEMU guest required")
	}
	c, err := mcpapi.Load(*path)
	if err != nil {
		log.Fatal(err)
	}
	v, err := mcptrust.Open(c.TrustFile, mcpapi.CatalogSHA256())
	if err != nil {
		log.Fatal("failed to open MCP trust")
	}
	api := mux.NewRouter()
	api.HandleFunc("/api/peers", func(w http.ResponseWriter, r *http.Request) {
		p, ok := mcpapi.ReadIdentity(r)
		if !ok || p.UserId != *userid || p.AccountId != *account {
			w.WriteHeader(403)
			return
		}
		// The projection must drop the extra marker before returning a tool result.
		_, _ = fmt.Fprint(w, `[{"id":"peer-demo","name":"test","connected":true,"private":"excluded"}]`)
	}).Methods("GET")
	api.HandleFunc("/api/peers/{peerId}", func(w http.ResponseWriter, r *http.Request) {
		p, ok := mcpapi.ReadIdentity(r)
		if !ok || p.UserId != *userid || p.AccountId != *account || mux.Vars(r)["peerId"] != "peer-demo" {
			w.WriteHeader(403)
			return
		}
		_, _ = fmt.Fprint(w, row)
	}).Methods("GET")
	controls := mcpapi.Controls{
		Local: func(ctx context.Context, p *mcptrust.Proof) bool {
			return p.UserID == *userid && p.AccountID == *account
		},
		Admit:            func(context.Context, *mcptrust.Proof) bool { return true },
		ObservationsFile: c.ObservationsFile,
	}
	srv, err := c.HTTPServer(mcpapi.New(v, api, controls))
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
