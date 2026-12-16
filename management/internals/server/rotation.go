// rotation.go|management/internals/server/rotation.go|rev 3.0.0
package server

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/bitwisexornot/netbranch/management/internals/modules/mcpapi"
	nbconfig "github.com/bitwisexornot/netbranch/management/internals/server/config"
	d "github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/bitwisexornot/netbranch/management/server/resourcegate"
	"github.com/redis/go-redis/v9"
)

// DeploymentTransition is an offline operator path. No service startup
// automatically advances the accepted deployment digest.
func DeploymentTransition(parent context.Context, cfg *nbconfig.Config, action, request, keys, signatures string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, 40*time.Second)
	defer cancel()
	var r d.TransitionRequest
	raw, err := d.Read(request)
	if err != nil || d.Decode(raw, &r) != nil {
		return nil, d.ErrInvalid
	}
	var sig []byte
	if signatures != "" {
		sig, err = d.Read(signatures)
		if err != nil {
			return nil, err
		}
	}
	trust, td, err := d.ReadTrust(keys)
	if err != nil {
		return nil, err
	}
	ha, err := nbconfig.LoadManagementHA(cfg.ManagementHAConfigFile)
	if err != nil || ha.ClusterID != trust.Cluster {
		return nil, d.ErrInvalid
	}
	inputs, err := readManagementHAInputs(ha)
	if err != nil {
		return nil, err
	}
	old, err := d.Load(r.PreviousFile)
	if err != nil || old.Match(cfg.Identity) != nil {
		return nil, d.ErrInvalid
	}
	next, err := d.Load(cfg.DeploymentFile)
	if err != nil || next.Match(cfg.Identity) != nil {
		return nil, d.ErrInvalid
	}
	var mcp *d.MCPScope
	if action != "status" {
		if (ha.MCPConfigFile == "") != (next.MCPSHA256 == "") {
			return nil, d.ErrInvalid
		}
		if ha.MCPConfigFile != "" {
			listener, e := mcpapi.Load(ha.MCPConfigFile)
			if e != nil {
				return nil, d.ErrInvalid
			}
			_, mcp, e = enrolledMCP(listener.TrustFile, next, r.Expires)
			if e != nil {
				return nil, d.ErrInvalid
			}
		}
	}
	// Compute both fingerprints over the same public profile and infrastructure.
	// These transitions never replace storage, realm or network peer ownership.
	orig := cfg.DeploymentFile
	cfg.DeploymentFile = ""
	marker, err := managementHAFingerprint(cfg, ha, inputs)
	cfg.DeploymentFile = orig
	if err != nil {
		return nil, err
	}
	opts, err := redis.ParseURL(inputs.redisURL)
	if err != nil || opts.Network != "tcp" {
		return nil, d.ErrInvalid
	}
	key := (&managementHAState{cluster: ha.ClusterID}).keyPrefix("deployment") + "authority"
	cache := openManagementHARedis(opts, key, new(atomic.Pointer[string]))
	defer cache.Close()
	id, err := cache.Get(ctx, key).Result()
	if err != nil || id == "" {
		return nil, d.ErrInvalid
	}
	db, err := d.Primary(ctx, ha.PostgresDSNFile)
	if err != nil {
		return nil, err
	}
	defer db.Close(ctx)
	return d.Rotate(ctx, db, d.TransitionInputs{
		MCP: mcp, Resources: resourcegate.RotationResources, Old: old, Next: next, Trust: trust, TrustDigest: td, RedisID: id, Lock: managementHABootstrapLock,
		CurrentMarker: digest("management-ha-v3", marker, old.Digest), NextMarker: digest("management-ha-v3", marker, next.Digest),
	}, r, action, sig)
}
