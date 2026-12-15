// mcp.go|management/server/deployment/mcp.go|rev 3.0.0
package deployment

import "strings"

// MCPScope is committed once in the reviewed plan, separate from human
// journal resources. MCP acknowledgments never count as human stream progress.
type MCPScope struct {
	SHA256   string `json:"profileSHA256"`
	Stream   string `json:"streamID"`
	Epoch    int64  `json:"epoch"`
	Previous string `json:"previousSHA256"`
	Expires  int64  `json:"expires"`
}

// A disabled deployment omits both fields. A live profile carries its own
// positive epoch in the protected deployment, independent of subsequent
// changes to the human issuer's minimum epoch.
func (p Profile) validMCPPin() bool {
	if p.MCPSHA256 == "" {
		return p.MCPEpoch == 0
	}
	return ValidHash(p.MCPSHA256) && p.MCPEpoch > 0 && p.MCPEpoch >= p.MinimumEpoch
}

// AllowsMCP checks unique enrollment and the complete approval window.
func (p Profile) AllowsMCP(scope *MCPScope, resources []RotationResource, until int64) bool {
	if !p.validMCPPin() {
		return false
	}
	if scope == nil {
		return p.MCPSHA256 == ""
	}
	zero := strings.Repeat("0", 64)
	if p.MCPSHA256 == "" || scope.SHA256 != p.MCPSHA256 || scope.Epoch != p.MCPEpoch || scope.Expires <= until ||
		!ID(scope.Stream) || scope.Stream == p.CLIStream || scope.Stream == p.DashboardStream || scope.Stream == p.DeploymentID || scope.Stream == p.OrganizationID ||
		scope.SHA256 == scope.Previous || scope.Previous != zero && (!ValidHash(scope.Previous) || p.Generation == 0) {
		return false
	}
	for _, r := range resources {
		if r.Stream == scope.Stream {
			return false
		}
	}
	return true
}

func rotationMCP(in TransitionInputs, resources []RotationResource, until int64) bool {
	if !in.Old.validMCPPin() || !in.Next.AllowsMCP(in.MCP, resources, until) {
		return false
	}
	if in.MCP == nil {
		return in.Old.MCPSHA256 == ""
	}
	// An unrelated deployment transition must preserve both commitments.
	// Changing the signed bytes requires a new epoch and exact predecessor.
	if in.Old.MCPSHA256 == in.Next.MCPSHA256 {
		return in.Old.MCPEpoch == in.Next.MCPEpoch
	}
	if in.Next.MCPEpoch <= in.Old.MCPEpoch {
		return false
	}
	previous := in.Old.MCPSHA256
	if previous == "" {
		previous = strings.Repeat("0", 64)
	}
	return in.MCP.Previous == previous
}
