package grpc

import (
	"context"
	"encoding/json"
	"errors"
	"hash/fnv"
	"sync"
	"time"

	"github.com/eko/gocache/lib/v4/store"

	nbcache "github.com/bitwisexornot/netbranch/management/server/cache"
	nbpeer "github.com/bitwisexornot/netbranch/management/server/peer"
)

const (
	reconnThreshold   = 5 * time.Minute
	baseBlockDuration = 10 * time.Minute // Duration for which a peer is banned after exceeding the reconnection limit
	reconnLimitForBan = 30               // Number of reconnections within the reconnTreshold that triggers a ban
	metaChangeLimit   = 5                // Number of reconnections with different metadata that triggers a ban of one peer
	maxBanLevel       = 6                // Highest ban level; the ban duration doubles per level up to this one
	loginStatePrefix  = "login-filter:v1:"
	loginCASAttempts  = 12
)

type lfConfig struct {
	reconnThreshold   time.Duration
	baseBlockDuration time.Duration
	reconnLimitForBan int
	metaChangeLimit   int
	maxBanLevel       int
}

func initCfg() *lfConfig {
	return &lfConfig{
		reconnThreshold:   reconnThreshold,
		baseBlockDuration: baseBlockDuration,
		reconnLimitForBan: reconnLimitForBan,
		metaChangeLimit:   metaChangeLimit,
		maxBanLevel:       maxBanLevel,
	}
}

type loginFilter struct {
	mu     sync.RWMutex
	cfg    *lfConfig
	logged map[string]*peerState
	shared nbcache.Store
}

type peerState struct {
	CurrentHash           uint64
	SessionCounter        int
	SessionStart          time.Time
	LastSeen              time.Time
	IsBanned              bool
	BanLevel              int
	BanExpiresAt          time.Time
	MetaChangeCounter     int
	MetaChangeWindowStart time.Time
}

func newLoginFilter() *loginFilter {
	return newLoginFilterWithCfg(initCfg())
}

func newLoginFilterWithCfg(cfg *lfConfig) *loginFilter {
	return &loginFilter{
		logged: make(map[string]*peerState),
		cfg:    cfg,
	}
}

func (l *loginFilter) allowLogin(wgPubKey string, metaHash uint64) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.cfg.allows(l.logged[wgPubKey], metaHash, time.Now())
}

func (cfg *lfConfig) allows(state *peerState, metaHash uint64, now time.Time) bool {
	if state == nil {
		return true
	}
	if state.IsBanned && now.Before(state.BanExpiresAt) {
		return false
	}
	if metaHash != state.CurrentHash {
		if now.Before(state.MetaChangeWindowStart.Add(cfg.reconnThreshold)) && state.MetaChangeCounter >= cfg.metaChangeLimit {
			return false
		}
	}
	return true
}

func (l *loginFilter) addLogin(wgPubKey string, metaHash uint64) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.logged[wgPubKey] = l.cfg.record(l.logged[wgPubKey], metaHash, now)
}

func (cfg *lfConfig) record(state *peerState, metaHash uint64, now time.Time) *peerState {
	if state == nil {
		return &peerState{
			CurrentHash:           metaHash,
			SessionCounter:        1,
			SessionStart:          now,
			LastSeen:              now,
			MetaChangeWindowStart: now,
			MetaChangeCounter:     1,
		}
	}

	if state.IsBanned {
		if now.Before(state.BanExpiresAt) {
			return state
		}
		state.IsBanned = false
	}

	quietSince := state.LastSeen
	if state.BanExpiresAt.After(quietSince) {
		quietSince = state.BanExpiresAt
	}
	if state.BanLevel > 0 && now.Sub(quietSince) > (2*cfg.baseBlockDuration) {
		state.BanLevel = 0
	}

	if metaHash != state.CurrentHash {
		if !now.Before(state.MetaChangeWindowStart.Add(cfg.reconnThreshold)) {
			state.MetaChangeWindowStart = now
			state.MetaChangeCounter = 1
		} else {
			state.MetaChangeCounter++
		}
		state.CurrentHash = metaHash
		state.SessionCounter = 1
		state.SessionStart = now
		state.LastSeen = now
		return state
	}

	if now.Sub(state.SessionStart) >= cfg.reconnThreshold {
		state.SessionStart = now
		state.SessionCounter = 0
	}

	state.SessionCounter++
	if state.SessionCounter > cfg.reconnLimitForBan {
		state.IsBanned = true
		if state.BanLevel < cfg.maxBanLevel {
			state.BanLevel++
		}

		state.BanExpiresAt = now.Add(cfg.baseBlockDuration << (state.BanLevel - 1))

		state.SessionCounter = 0
		state.SessionStart = now
	}
	state.LastSeen = now
	return state
}

func (l *loginFilter) loadShared(ctx context.Context, key string) (*peerState, string, error) {
	value, err := l.shared.Get(ctx, key)
	if errors.Is(err, store.NotFound{}) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", ErrAuthStoreUnavailable
	}
	raw, ok := value.(string)
	var state peerState
	if !ok || json.Unmarshal([]byte(raw), &state) != nil || state.LastSeen.IsZero() ||
		state.SessionStart.IsZero() || state.MetaChangeWindowStart.IsZero() ||
		state.BanLevel < 0 || state.BanLevel > l.cfg.maxBanLevel ||
		state.SessionCounter < 0 || state.SessionCounter > l.cfg.reconnLimitForBan ||
		state.MetaChangeCounter < 1 || (state.IsBanned && state.BanExpiresAt.IsZero()) {
		return nil, "", ErrAuthStoreUnavailable
	}
	return &state, raw, nil
}

func (l *loginFilter) allowLoginContext(ctx context.Context, wgPubKey string, metaHash uint64) (bool, error) {
	if l.shared == nil {
		return l.allowLogin(wgPubKey, metaHash), nil
	}
	ctx, cancel := context.WithTimeout(ctx, authCacheTimeout)
	defer cancel()
	state, _, err := l.loadShared(ctx, loginStatePrefix+wgPubKey)
	if err != nil {
		return false, err
	}
	return l.cfg.allows(state, metaHash, time.Now()), nil
}

// recordSharedSync checks and advances the same admission record across
// replicas. Comparing the serialized predecessor makes the Redis mutation
// the ownership boundary, without a separate lease around a cache write.
func (l *loginFilter) recordSharedSync(ctx context.Context, wgPubKey string, metaHash uint64) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, authCacheTimeout)
	defer cancel()
	key := loginStatePrefix + wgPubKey
	for range loginCASAttempts {
		state, previous, err := l.loadShared(ctx, key)
		if err != nil {
			return false, err
		}
		now := time.Now()
		if !l.cfg.allows(state, metaHash, now) {
			return false, nil
		}
		missing := state == nil
		next := l.cfg.record(state, metaHash, now)
		encoded, err := json.Marshal(next)
		if err != nil {
			return false, ErrAuthStoreUnavailable
		}
		// Keep ban escalation history until the quiet-period rule can reset it.
		ttl := max(l.cfg.reconnThreshold, 2*l.cfg.baseBlockDuration, next.BanExpiresAt.Sub(now)+2*l.cfg.baseBlockDuration)
		var recorded bool
		if missing {
			recorded, err = l.shared.SetNX(ctx, key, string(encoded), ttl)
		} else {
			recorded, err = l.shared.CompareAndSwap(ctx, key, previous, string(encoded), ttl)
		}
		if err != nil {
			return false, ErrAuthStoreUnavailable
		}
		if recorded {
			return true, nil
		}
	}
	return false, ErrAuthStoreUnavailable
}

func metaHash(meta nbpeer.PeerSystemMeta) uint64 {
	h := fnv.New64a()

	h.Write([]byte(meta.WtVersion))
	h.Write([]byte(meta.OSVersion))
	h.Write([]byte(meta.KernelVersion))
	h.Write([]byte(meta.Hostname))
	h.Write([]byte(meta.SystemSerialNumber))

	return h.Sum64()
}
