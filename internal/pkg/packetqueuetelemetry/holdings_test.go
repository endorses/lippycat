package packetqueuetelemetry

import (
	"math"
	"strings"
	"sync"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestHoldingRegistryActualTokensAggregateRetiringOwnersAndDetach(t *testing.T) {
	r := NewHoldingRegistry()
	cap, one := uint64(4), uint64(1)
	a := r.Register(1, &cap, &one)
	b := r.Register(1, &cap, &one)
	a.Set(2, 1, &cap, &one)
	b.Set(3, 1, &cap, &one)
	held, known := r.Snapshot()
	require.True(t, known)
	require.Len(t, held, 1)
	require.EqualValues(t, 2, held[0].ActiveOwners)
	require.EqualValues(t, 5, held[0].PacketProducts)
	require.EqualValues(t, 8, *held[0].PacketCapacity)
	epoch := held[0].OwnerEpoch
	a.Close()
	a.Close()
	a.Set(99, 99, nil, nil)
	remaining, _ := r.Snapshot()
	require.EqualValues(t, 3, remaining[0].PacketProducts)
	require.Equal(t, epoch, remaining[0].OwnerEpoch)
	require.EqualValues(t, 5, held[0].PacketProducts)
	b.Close()
	empty, known := r.Snapshot()
	require.True(t, known)
	require.Empty(t, empty)
	unknown := r.Register(5, nil, nil)
	unknown.Set(3, 1, nil, nil)
	held, _ = r.Snapshot()
	require.Nil(t, held[0].PacketCapacity)
	require.Nil(t, held[0].BatchCapacity)
	unknown.Close()
	var literal HoldingRegistry
	_, known = literal.Snapshot()
	require.False(t, known)
}

func TestHoldingRegistryBoundsAndConcurrentSnapshots(t *testing.T) {
	r := NewHoldingRegistry()
	cap := uint64(math.MaxUint64)
	a := r.Register(1, &cap, nil)
	b := r.Register(1, &cap, nil)
	held, _ := r.Snapshot()
	require.False(t, held[0].Available, "unrepresentable actual summed bounds never wrap into a valid sample")
	a.Close()
	b.Close()
	held, _ = r.Snapshot()
	require.Empty(t, held)
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				n := uint64(2)
				token := r.Register(2, nil, &n)
				token.Set(1, 1, nil, &n)
				r.Snapshot()
				token.Close()
			}
		}()
	}
	wg.Wait()
	held, _ = r.Snapshot()
	require.Empty(t, held)
}

func TestHoldingProjectionAvailabilityPrivacyAndRoleValidation(t *testing.T) {
	r := NewHoldingRegistry()
	one := uint64(1)
	token := r.Register(2, nil, &one)
	defer token.Close()
	token.Set(2, 1, nil, &one)
	holdings, _ := r.Snapshot()
	value := ToProto(&Snapshot{Version: 2, Holdings: holdings, HoldingsAvailable: proto.Bool(true)})
	value.Holdings[0].ProtoReflect().SetUnknown([]byte{0xa0, 6, 7})
	copy := Clone(value)
	require.Empty(t, copy.Holdings[0].ProtoReflect().GetUnknown())
	require.NotSame(t, value.Holdings[0].BatchCapacity, copy.Holdings[0].BatchCapacity)
	require.Contains(t, strings.Join(Lines(copy), "\n"), "Dequeued sender held packet-product references/capacity: 2/unavailable; batch holdings/capacity: 1/1")
	for _, bad := range []func(*data.PacketQueueTelemetry){func(v *data.PacketQueueTelemetry) { v.HoldingsAvailable = nil }, func(v *data.PacketQueueTelemetry) { v.HoldingsAvailable = proto.Bool(false) }, func(v *data.PacketQueueTelemetry) { v.Version = 99 }, func(v *data.PacketQueueTelemetry) { v.Holdings = append(v.Holdings, v.Holdings[0]) }, func(v *data.PacketQueueTelemetry) { v.Holdings[0].Kind = 99 }} {
		invalid := proto.Clone(copy).(*data.PacketQueueTelemetry)
		bad(invalid)
		require.Contains(t, strings.Join(HoldingLines(invalid), "\n"), "holdings: unavailable")
	}
	overflow := proto.Clone(copy).(*data.PacketQueueTelemetry)
	for len(overflow.Holdings) <= HoldingKinds {
		overflow.Holdings = append(overflow.Holdings, copy.Holdings[0])
	}
	bounded := Clone(overflow)
	require.Empty(t, bounded.Holdings)
	require.False(t, *bounded.HoldingsAvailable)
}

func TestHoldingOwnerRepresentabilityCannotCreateUncountedToken(t *testing.T) {
	r := NewHoldingRegistry()
	a := r.Register(1, nil, nil)
	r.cells[0].owners = math.MaxUint64
	require.Nil(t, r.Register(1, nil, nil), "unrepresentable diagnostic registration never returns a token that can decrement another owner")
	require.EqualValues(t, uint64(math.MaxUint64), r.cells[0].owners)
	require.True(t, r.unrepresented[0])
	// Model retirement of the other represented owners, then retire the original
	// actual token. The refused observation must remain unavailable this lifetime.
	r.cells[0].owners = 1
	a.Close()
	held, _ := r.Snapshot()
	require.Len(t, held, 1)
	require.False(t, held[0].Available)
	require.Nil(t, r.Register(1, nil, nil))
	a.Close()
	other := NewHoldingRegistry()
	require.NotNil(t, other.Register(1, nil, nil))
}

func TestHoldingCloneCannotPromoteMalformedOrLegacyRoleClaims(t *testing.T) {
	base := &data.PacketQueueTelemetry{Version: 2, HoldingsAvailable: proto.Bool(true), Holdings: []*data.PacketHoldingObservation{{Kind: 1, OwnerEpoch: "registry", ActiveOwners: 1, Available: true, PacketCapacity: proto.Uint64(0), BatchCapacity: proto.Uint64(1)}}}
	for _, mutation := range []func(*data.PacketQueueTelemetry){func(v *data.PacketQueueTelemetry) { v.Holdings = []*data.PacketHoldingObservation{nil} }, func(v *data.PacketQueueTelemetry) { v.Holdings = append(v.Holdings, v.Holdings[0]) }, func(v *data.PacketQueueTelemetry) { v.Holdings[0].Kind = 99 }, func(v *data.PacketQueueTelemetry) { v.Version = 1 }} {
		value := proto.Clone(base).(*data.PacketQueueTelemetry)
		mutation(value)
		copy := Clone(value)
		require.Contains(t, strings.Join(HoldingLines(copy), "\n"), "holdings: unavailable")
		require.NotContains(t, strings.Join(HoldingLines(copy), "\n"), "no active owners")
	}
	empty := &data.PacketQueueTelemetry{Version: 2, HoldingsAvailable: proto.Bool(true)}
	require.Contains(t, strings.Join(HoldingLines(Clone(empty)), "\n"), "no active owners")
}
