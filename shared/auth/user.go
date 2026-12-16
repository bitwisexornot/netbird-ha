// user.go|shared/auth/user.go|rev 4.0.0

package auth

import (
	"time"
)

type UserAuth struct {
	// Verified external identity. UserId and AccountId remain unset until
	// Management resolves an approved local binding.
	Issuer           string
	Subject          string
	Audience         string
	TokenID          string
	PeerSHA256       string `json:"-"`
	MCPStopSHA256    string `json:"-"`
	SigningKeyID     string
	IssuerRevision   int64
	IssuerGroups     []string
	AuthorityVersion int
	IssuedAt         time.Time
	ExpiresAt        time.Time

	// The account id the user is accessing
	AccountId string
	// The account domain
	Domain string
	// The account domain category, TBC values
	DomainCategory string
	// Indicates whether this user was invited, TBC logic
	Invited bool
	// Indicates whether this is a child account
	IsChild bool

	// The user id
	UserId string
	// The user's email address
	Email string
	// The user's name
	Name string
	// The user's preferred name
	PreferredName string
	// Last login time for this user
	LastLogin time.Time
	// The Groups the user belongs to on this account
	Groups []string

	// Indicates whether this user has authenticated with a Personal Access Token
	IsPAT bool
}
