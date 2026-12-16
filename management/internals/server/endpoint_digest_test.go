// endpoint_digest_test.go|management/internals/server/endpoint_digest_test.go|rev 4.0.0

package server

import (
	"testing"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestStorageDigestOmitsCredentials(t *testing.T) {
	db := managementHAInputs{primaryDSN: "postgres://first:before@db.example:5432/accounts", activityDSN: "postgres://events@db.example:5432/events"}
	cache := &redis.Options{Addr: "cache.example:6379", DB: 1, Password: "before"}
	first, ok := db.endpointDigest(cache)
	require.True(t, ok)
	require.Len(t, first, 64)
	db.primaryDSN = "postgres://second:after@db.example:5432/accounts"
	cache.Password = "after"
	second, ok := db.endpointDigest(cache)
	require.True(t, ok)
	require.Equal(t, first, second)
	db.mapDSN = "postgres://second:after@other.example:5432/accounts"
	third, ok := db.endpointDigest(cache)
	require.True(t, ok)
	require.NotEqual(t, first, third)
	db.mapDSN = "://%%"
	bad, ok := db.endpointDigest(cache)
	require.False(t, ok)
	require.Empty(t, bad)
}
