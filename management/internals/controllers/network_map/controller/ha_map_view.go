// ha_map_view.go | management/internals/controllers/network_map/controller | rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package controller

import (
	"bytes"
	"crypto/sha256"
	"slices"

	gproto "google.golang.org/protobuf/proto"

	"github.com/netbirdio/netbird/shared/management/proto"
)

var stableMapPayload = gproto.MarshalOptions{Deterministic: true}

func networkViewSerial(update *proto.SyncResponse) uint64 {
	if full := update.GetNetworkMapEnvelope().GetFull(); full != nil {
		return full.GetSerial()
	}
	return update.GetNetworkMap().GetSerial()
}

// networkViewHash describes the peer's delivered network state. An account's
// serial, refresh credentials, and per-RPC challenge nonces are not changes to
// that state. Normalize computed, order-independent collections after cloning
// so the actual message and order-sensitive settings such as resolver priority
// still reach the client unchanged.
func networkViewHash(update *proto.SyncResponse) [32]byte {
	if update == nil {
		return [32]byte{}
	}
	view := gproto.CloneOf(update)
	view.NetbirdConfig = nil
	view.RemotePeers = nil
	view.RemotePeersIsEmpty = false
	for _, check := range view.Checks {
		if challenge := check.GetCertificateChallenge(); challenge != nil {
			challenge.Nonce = nil
		}
	}

	if network := view.GetNetworkMap(); network != nil {
		network.Serial = 0
		sortMessages(network.RemotePeers)
		sortMessages(network.OfflinePeers)
		sortMessages(network.FirewallRules)
		sortMessages(network.RoutesFirewallRules)
		sortMessages(network.Routes)
		if dns := network.GetDNSConfig(); dns != nil {
			normalizeZones(dns.CustomZones)
		}
		if auth := network.GetSshAuth(); auth != nil {
			normalizeMachineUsers(auth.AuthorizedUsers, auth.MachineUsers)
		}
		if auth := network.GetVncAuth(); auth != nil {
			normalizeMachineUsers(auth.AuthorizedUsers, auth.MachineUsers)
		}
	}
	if full := view.GetNetworkMapEnvelope().GetFull(); full != nil {
		normalizeComponentView(full)
	}

	encoded, _ := stableMapPayload.Marshal(view)
	return sha256.Sum256(encoded)
}

func sortMessages[T gproto.Message](values []T) {
	type order struct {
		value T
		wire  []byte
	}
	if len(values) < 2 {
		return
	}
	ordered := make([]order, len(values))
	for i, value := range values {
		wire, _ := stableMapPayload.Marshal(value)
		ordered[i] = order{value: value, wire: wire}
	}
	slices.SortFunc(ordered, func(a, b order) int { return bytes.Compare(a.wire, b.wire) })
	for i, entry := range ordered {
		values[i] = entry.value
	}
}

func normalizeZones(zones []*proto.CustomZone) {
	for _, zone := range zones {
		sortMessages(zone.Records)
	}
	sortMessages(zones)
}

type orderedPeer struct {
	peer  *proto.PeerCompact
	index int
}

func normalizeComponentView(full *proto.NetworkMapComponentsFull) {
	full.Serial = 0
	if full.Network != nil {
		full.Network.Serial = 0
	}
	peers := make([]orderedPeer, len(full.Peers))
	for i, peer := range full.Peers {
		peers[i] = orderedPeer{peer: peer, index: i}
	}
	slices.SortFunc(peers, func(a, b orderedPeer) int {
		return bytes.Compare(a.peer.GetWgPubKey(), b.peer.GetWgPubKey())
	})

	// Every wire reference names a slot in the original peer array, so
	// moves must change the corresponding wire references together.
	newIndex := make([]uint32, len(peers))
	for i, entry := range peers {
		newIndex[entry.index] = uint32(i)
		full.Peers[i] = entry.peer
	}
	mapIndex := func(index uint32) uint32 {
		if int(index) < len(newIndex) {
			return newIndex[index]
		}
		return index
	}
	mapIndexes := func(indexes []uint32) {
		for i, index := range indexes {
			indexes[i] = mapIndex(index)
		}
		slices.Sort(indexes)
	}
	mapResource := func(resource *proto.ResourceCompact) {
		if resource.GetPeerIndexSet() {
			resource.PeerIndex = mapIndex(resource.PeerIndex)
		}
	}
	mapIndexes(full.RouterPeerIndexes)
	for _, group := range full.Groups {
		mapIndexes(group.PeerIndexes)
		for _, resource := range group.Resources {
			mapResource(resource)
		}
		sortMessages(group.Resources)
	}
	sortMessages(full.Groups)
	for _, set := range full.PostureFailedPeers {
		mapIndexes(set.PeerIndexes)
	}
	for _, route := range full.Routes {
		if route.PeerIndexSet {
			route.PeerIndex = mapIndex(route.PeerIndex)
		}
		slices.Sort(route.GroupIds)
		slices.Sort(route.AccessControlGroupIds)
		slices.Sort(route.PeerGroupIds)
	}
	sortMessages(full.Routes)
	for _, list := range full.RoutersMap {
		for _, entry := range list.Entries {
			if entry.PeerIndexSet {
				entry.PeerIndex = mapIndex(entry.PeerIndex)
			}
			slices.Sort(entry.PeerGroupIds)
		}
		sortMessages(list.Entries)
	}
	for _, policy := range full.Policies {
		mapResource(policy.SourceResource)
		mapResource(policy.DestinationResource)
		slices.Sort(policy.SourceGroupIds)
		slices.Sort(policy.DestinationGroupIds)
		slices.Sort(policy.SourcePostureCheckIds)
	}
	sortMessages(full.Policies)
	for _, ids := range full.ResourcePoliciesMap {
		slices.Sort(ids.Ids)
	}
	for _, list := range full.GroupIdToUserIds {
		slices.Sort(list.UserIds)
	}
	slices.Sort(full.AllowedUserIds)
	sortMessages(full.AllDnsRecords)
	sortMessages(full.NetworkResources)
	normalizeZones(full.AccountZones)
}

func normalizeMachineUsers(users [][]byte, machines map[string]*proto.MachineUserIndexes) {
	type userEntry struct {
		hash  []byte
		index int
	}
	entries := make([]userEntry, len(users))
	for i, hash := range users {
		entries[i] = userEntry{hash: hash, index: i}
	}
	slices.SortFunc(entries, func(a, b userEntry) int {
		return bytes.Compare(a.hash, b.hash)
	})
	indexes := make([]uint32, len(entries))
	for i, entry := range entries {
		users[i] = entry.hash
		indexes[entry.index] = uint32(i)
	}
	for _, machine := range machines {
		for i, old := range machine.Indexes {
			if int(old) < len(indexes) {
				machine.Indexes[i] = indexes[old]
			}
		}
		slices.Sort(machine.Indexes)
	}
}
