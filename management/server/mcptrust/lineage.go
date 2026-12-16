// lineage.go|management/server/mcptrust/lineage.go|rev 3.0.0
package mcptrust

// Lineage identifies the separately signed MCP journal for inventory and
// approval checks. It exposes neither trust secrets nor caller assertions.
func (v *Verifier) Lineage() (stream, predecessor string, expires int64) {
	return v.p.Stream, v.p.Previous, v.p.Exp
}

// MaxMode returns the ceiling jointly approved by the local and signed profiles.
func (v *Verifier) MaxMode() int { return v.c.Mode }
