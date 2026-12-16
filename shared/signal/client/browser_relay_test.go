// browser_relay_test.go|shared/signal/client/browser_relay_test.go|rev 4.1.0
package client

import (
	"runtime"
	"slices"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/bitwisexornot/netbranch/shared/signal/proto"
)

func TestBrowserRelayHint(t *testing.T) {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []proto.Body_Type{proto.Body_OFFER, proto.Body_ANSWER} {
		for _, address := range []string{"", "rels://home.example:443"} {
			m, err := MarshalCredential(key, "remote", CredentialPayload{Type: kind, Credential: &Credential{}, RelaySrvAddress: address})
			if err != nil {
				t.Fatal(err)
			}
			if slices.Contains(m.GetBody().GetFeaturesSupported(), BrowserRelay) != (runtime.GOOS == "js" && address != "") {
				t.Fatalf("incorrect relay constraint for %s on %s", kind, runtime.GOOS)
			}
		}
	}
}
