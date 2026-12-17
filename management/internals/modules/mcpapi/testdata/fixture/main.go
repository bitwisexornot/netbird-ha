// main.go|management/internals/modules/mcpapi/testdata/fixture/main.go|rev 4.2.0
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
	"time"

	"github.com/bitwisexornot/netbranch/management/internals/modules/mcpapi"
	"github.com/bitwisexornot/netbranch/management/server/mcptrust"
	"github.com/gorilla/mux"
)

const row = `{"id":"peer-demo","name":"test","connected":true}`

func main() {
	path := flag.String("config", "", "absolute listener profile")
	userid := flag.String("user", "test", "synthetic caller")
	account := flag.String("account", "site-one", "synthetic account")
	catalog := flag.Bool("catalog", false, "print catalog digest")
	expected := flag.Bool("expected", false, "print expected REST projection")
	full := flag.Bool("all-projections", false, "exercise all test-only read and inspection shapes")
	expanded := flag.Bool("expanded-inventory", false, "exercise multiple pages and negative observations")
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
		if *expanded {
			_, _ = fmt.Fprint(w, "[")
			for i := 0; i < 52; i++ {
				_, _ = fmt.Fprintf(w, `{"id":"peer-%03d","name":"other","connected":true,"private":"excluded"},`, i)
			}
			_, _ = fmt.Fprint(w, row+"]")
			return
		}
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
		Admit: func(context.Context, *mcptrust.Proof) bool { return true },
	}
	if *full {
		for path, body := range map[string]string{
			"/api/peers/{peerId}/accessible-peers": `[{"id":"peer-other","name":"second","connected":false}]`,
			"/api/groups":                          `[{"id":"g","name":"test","peers_count":2,"resources_count":0}]`,
			"/api/policies":                        `[{"id":"p","name":"test","enabled":true}]`,
			"/api/routes":                          `[{"id":"r","enabled":true,"metric":10}]`,
		} {
			api.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
				p, ok := mcpapi.ReadIdentity(r)
				target := mux.Vars(r)["peerId"]
				if !ok || p.UserId != *userid || p.AccountId != *account || target != "" && target != "peer-demo" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				_, _ = fmt.Fprint(w, body)
			}).Methods(http.MethodGet)
		}
		controls.Observe = func(_ context.Context, _ *mcptrust.Proof, tool string) (map[string]any, int64, int64) {
			now := time.Now().Unix()
			rows := map[string]map[string]any{
				"get_cluster_health":                {"ready": true, "arms": 2},
				"list_management_replicas":          {"readyA": true, "readyB": true, "generation": 1},
				"get_issuer_sync_status":            {"lagSeconds": 1, "ack": 1},
				"get_withdrawal_status":             {"pending": 0, "ack": 1},
				"get_database_replication_status":   {"ready": true, "lagSeconds": 0},
				"get_gateway_health":                {"eligible": true, "draining": false},
				"get_placement_status":              {"eligible": true, "expiresAt": now + 5},
				"get_resource_authorization_status": {"ready": true, "policyEpoch": 1},
				"list_expiring_certificates":        {"expiresAt": now + 600, "due": 0},
				"get_peer_lease_status":             {"expiresAt": now + 60, "active": 1},
				"get_pending_operations":            {"pending": 0},
				"get_audit_status":                  {"continuous": true, "ageSeconds": 1},
			}
			if *expanded {
				switch tool {
				case "get_cluster_health":
					return map[string]any{"ready": false, "arms": 1}, now, now + 5
				case "get_gateway_health":
					return rows[tool], now - 7, now - 2
				case "get_audit_status":
					return nil, 1, 0
				}
			}
			return rows[tool], now, now + 5
		}
	}
	srv, err := c.HTTPServer(mcpapi.New(v, api, controls))
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
