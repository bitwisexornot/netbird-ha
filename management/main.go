// main.go|management/main.go|rev 2.0.0
package main

import (
	"os"

	"github.com/bitwisexornot/netbranch/management/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		os.Exit(1)
	}
}
