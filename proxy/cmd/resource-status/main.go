// main.go|proxy/cmd/resource-status/main.go|rev 2.1.0
// Command resource-status obtains evidence for a previous operation only.
package main

import (
	"context"
	"encoding/json"
	"os"

	"github.com/bitwisexornot/netbranch/proxy/internal/resource"
)

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--help" || os.Args[1] == "-h") {
		_, _ = os.Stdout.WriteString("Usage: resource-status /absolute/path/to/approved-query.json\n")
		return
	}
	if len(os.Args) == 2 {
		if evidence, err := resource.Reconcile(context.Background(), os.Args[1]); err == nil && json.NewEncoder(os.Stdout).Encode(evidence) == nil {
			return
		}
	}
	_, _ = os.Stderr.WriteString("outcome unresolved\n")
	os.Exit(1)
}
