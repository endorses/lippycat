package conntrack

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/flowid"
)

type identityKey struct {
	flow   flowid.Key
	domain clockdomain.Domain
	scope  flowid.Scope
}

type identityGroup struct {
	identity flowid.Identity
	refs     uint64
}

// A held parser identity may outlive its physical summary. It cannot annotate
// a later summary merely because that successor has the same tuple and scope.
func sameIdentity(a, b events.Envelope) bool {
	return a.UID == b.UID && a.CommunityID == b.CommunityID
}

func identityKeyForTracker(key trackerKey) identityKey {
	return identityKey{flow: key.Flow, domain: key.ClockDomain, scope: key.IdentityScope}
}

// LookupIdentity snapshots an identity held by at least one opted-in physical
// summary. It does not expire, refresh, admit or pin state. The caller owns expiry
// and must serialize lookup/use with its own observation lifecycle; this result
// is neither a lease nor an atomic promise about a subsequent Observe call.
func (t *Tracker) LookupIdentity(flow events.FlowTuple, domain clockdomain.Domain, scope flowid.Scope) (flowid.Identity, bool, error) {
	if !domain.ValidRetention() {
		return flowid.Identity{}, false, fmt.Errorf("invalid clock domain")
	}
	key, err := flowid.Normalize(flow)
	if err != nil {
		return flowid.Identity{}, false, err
	}
	identity, found := t.lookupIdentityKey(identityKey{flow: key, domain: domain, scope: scope})
	return identity, found, nil
}

func (t *Tracker) lookupIdentityKey(key identityKey) (flowid.Identity, bool) {
	t.identityMu.Lock()
	defer t.identityMu.Unlock()
	if group := t.identities[key]; group != nil {
		return group.identity, true
	}
	return flowid.Identity{}, false
}

// bindIdentityLocked holds the physical shard. New-row admission is serialized;
// existing groups may gain their new physical reference before capacity eviction
// so replacing their last prior row cannot momentarily retire the identity.
// A distinct group at the cap is attached only after the ordinary row eviction.
func (t *Tracker) bindIdentityLocked(f *flow) {
	if !f.key.IdentityScopeKnown || f.identityBound {
		return
	}
	t.identityMu.Lock()
	defer t.identityMu.Unlock()
	key := identityKeyForTracker(f.key)
	group := t.identities[key]
	if group == nil {
		if len(t.identities) >= t.cfg.MaxFlows {
			return
		}
		group = &identityGroup{identity: flowid.Identity{UID: f.env.UID, CommunityID: f.env.CommunityID}}
		t.identities[key] = group
	}
	f.env.UID, f.env.CommunityID = group.identity.UID, group.identity.CommunityID
	group.refs++
	f.identityBound = true
}

// releaseIdentityLocked holds the physical shard and never acquires any other
// shard. Both immutable identity strings leave the index with its final row.
func (t *Tracker) releaseIdentityLocked(f *flow) {
	if !f.identityBound {
		return
	}
	t.identityMu.Lock()
	defer t.identityMu.Unlock()
	key := identityKeyForTracker(f.key)
	group := t.identities[key]
	group.refs--
	if group.refs == 0 {
		delete(t.identities, key)
	}
	f.identityBound = false
}
