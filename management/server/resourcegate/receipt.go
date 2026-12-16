// receipt.go|management/server/resourcegate/receipt.go|rev 2.1.0

package resourcegate

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/bitwisexornot/netbranch/management/server/deployment"
	pb "github.com/bitwisexornot/netbranch/shared/management/proto"
)

// BackendOperation is a separate, stable application idempotency key scoped
// to this deployment and resource. It conveys no authority.
func BackendOperation(deploymentID, resourceID, operationID string) string {
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte("netbranch/backend-operation/1\n"+deploymentID+"\n"+resourceID+"\n"+operationID+"\n")).String()
}

func Mutating(method string) bool { return method != "GET" && method != "HEAD" }

// IntentCommitment binds the stable, authenticated proxy request. The
// application sees only this digest, never the peer identity or compact.
func IntentCommitment(i *pb.ResourceIntent) string { return intentDigest(i) }

type ApplicationOutcome struct {
	ID          string `json:"receipt_id"`
	Disposition string `json:"disposition"`
	Status      int    `json:"status"`
}

// Authenticate an application receipt without restoring the original session.
func (p Policy) VerifyReceipt(operation, digest, header string) (ApplicationOutcome, error) {
	var zero ApplicationOutcome
	if !deployment.ID(operation) || !deployment.ValidHash(digest) || !deployment.ValidHash(p.ReceiptKey) || len(header) > 256 {
		return zero, ErrDenied
	}
	fields := strings.Split(header, ".")
	if len(fields) != 4 || !deployment.ID(fields[0]) || len(fields[2]) != 3 || len(fields[3]) != 86 {
		return zero, ErrDenied
	}
	status, e := strconv.Atoi(fields[2])
	if e != nil || !((fields[1] == "committed" && status >= 200 && status < 300) || (fields[1] == "refused" && status >= 400 && status < 500)) {
		return zero, ErrDenied
	}
	key, err := hex.DecodeString(p.ReceiptKey)
	sig, se := base64.RawURLEncoding.Strict().DecodeString(fields[3])
	msg := "netbranch/application-receipt/1\n" + operation + "\n" + digest + "\n" + strings.Join(fields[:3], ".") + "\n"
	if err != nil || se != nil || !ed25519.Verify(key, []byte(msg), sig) {
		return zero, ErrDenied
	}
	return ApplicationOutcome{ID: fields[0], Disposition: fields[1], Status: status}, nil
}
