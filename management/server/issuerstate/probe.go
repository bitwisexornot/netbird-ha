// probe.go|management/server/issuerstate/probe.go|rev 2.1.0

package issuerstate

import (
	"context"
	"github.com/bitwisexornot/netbranch/management/server/issuerstate/transport"
	"time"
)

type Config struct {
	Transport     transport.Config `json:"transport"`
	Scope         Scope            `json:"scope"`
	UncertaintyMS int64            `json:"uncertaintyMS"`
	DSNFile       string           `json:"dsnFile,omitempty"`
	FloorFile     string           `json:"floorFile,omitempty"`
	Sponsors      []Sponsor        `json:"sponsors,omitempty"`
	Mappings      []Mapping        `json:"mappings,omitempty"`
}
type Mapping struct {
	Account string `json:"account"`
	Group   string `json:"group"`
	Version int64  `json:"version"`
	Member
}

func (c Config) reader() (*reader, error) {
	if !c.validSponsors() || !c.Scope.valid() || c.UncertaintyMS < 1 || c.UncertaintyMS > 2000 {
		return nil, ErrInvalid
	}
	client, e := transport.New(c.Transport)
	if e != nil {
		return nil, e
	}
	return &reader{scope: c.Scope, client: client, margin: c.UncertaintyMS, start: time.Now()}, nil
}

// Probe never acknowledges, persists or applies remote state.
func Probe(ctx context.Context, c Config) (int64, error) {
	r, e := c.reader()
	if e != nil {
		return 0, e
	}
	pos := cursor{0, Zero}
	for range 16 {
		p, rows, e := r.poll(ctx, pos)
		if e != nil {
			return 0, e
		}
		if len(rows) > 0 {
			last := rows[len(rows)-1]
			pos = cursor{last.Cursor, last.Digest}
		}
		if pos.Cursor == p.cp.Cursor {
			return pos.Cursor, nil
		}
	}
	return 0, ErrUnavailable
}
