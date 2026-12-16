// url.go|version/url.go|rev 4.1.0
package version

// DownloadUrl leads to the operator's build instructions. It never selects
// or launches an executable download.
func DownloadUrl() string {
	return "https://github.com/bitwisexornot/netbranch#readme"
}
