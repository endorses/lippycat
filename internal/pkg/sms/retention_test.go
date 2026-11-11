package sms

import (
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/stretchr/testify/require"
)

func ownedAssembler(t *testing.T, owner *sipretention.Owner, config Config) *Assembler {
	t.Helper()
	a := NewAssembler(config)
	require.NoError(t, a.SetSIPRetention(owner))
	t.Cleanup(a.Close)
	return a
}

func retainedPart(t *testing.T, a *Assembler, scope string, message *Message, at time.Time) (*Message, *sipretention.Lease) {
	t.Helper()
	out, lease, err := a.AddRetained(scope, message, at)
	require.NoError(t, err)
	require.NotNil(t, out)
	t.Cleanup(lease.Release)
	return out, lease
}

func TestRetainedAssemblerOwnsInputAndDetachedOutputIndependently(t *testing.T) {
	owner := sipretention.New(1<<20, 1<<20)
	a := ownedAssembler(t, owner, Config{})
	now := time.Unix(100, 0)
	input := segment(1, "first ")
	input.Header = []byte{1, 2, 3}
	first, firstLease := retainedPart(t, a, "scope", input, now)
	id := first.Assembly.ID
	input.Text, input.To = "mutated", "+000"
	input.Header[0] = 99
	first.Text = "caller mutation"
	first.Header[0] = 77
	first.Assembly.Received[0] = 99
	firstLease.Release()
	next := segment(2, "second")
	next.Header = []byte{1, 2, 3}
	complete, lease := retainedPart(t, a, "scope", next, now.Add(time.Second))
	require.Equal(t, AssemblyComplete, complete.Assembly.Status)
	require.Equal(t, "first second", complete.Assembly.Text)
	require.Equal(t, []uint8{1, 2}, complete.Assembly.Received)
	require.Equal(t, id, complete.Assembly.ID)
	require.Greater(t, owner.Snapshot().PayloadBytes, uint64(len(complete.Text)))
	a.Forget(id)
	require.Zero(t, a.Stats().Assemblies)
	require.Positive(t, owner.Snapshot().PayloadBytes, "detached result survives forgetting persistent parts")
	a.Close()
	require.Equal(t, "first second", complete.Assembly.Text)
	require.Equal(t, []byte{1, 2, 3}, complete.Header)
	lease.Release()
	lease.Release()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestRetainedAssemblerSharedAxesRefuseWithoutMutatingSiblingGroups(t *testing.T) {
	for _, axis := range []string{"payload", "metadata"} {
		t.Run(axis, func(t *testing.T) {
			const limit = 1 << 20
			owner := sipretention.New(limit, limit)
			a, b := ownedAssembler(t, owner, Config{}), ownedAssembler(t, owner, Config{})
			now := time.Unix(100, 0)
			first, lease := retainedPart(t, a, "first", segment(1, "one "), now)
			id := first.Assembly.ID
			lease.Release()
			_, lease = retainedPart(t, b, "second", segment(1, "other "), now)
			lease.Release()
			beforeA, beforeB := a.Stats(), b.Stats()
			baseline := owner.Snapshot()
			var payload, metadata uint64
			want := sipretention.ErrPayloadFull
			if axis == "payload" {
				payload = limit - baseline.PayloadBytes
			} else {
				metadata = limit - baseline.MetadataBytes
				want = sipretention.ErrMetadataFull
			}
			require.NoError(t, owner.Reserve(payload, metadata))
			out, rejected, err := a.AddRetained("first", segment(2, "two"), now.Add(time.Second))
			require.ErrorIs(t, err, want)
			require.Nil(t, out)
			require.Nil(t, rejected)
			afterA := a.Stats()
			require.Equal(t, beforeA.Assemblies, afterA.Assemblies)
			require.Equal(t, beforeA.Segments, afterA.Segments)
			require.Equal(t, beforeA.Bytes, afterA.Bytes)
			require.Equal(t, beforeA.ResourceLimited+1, afterA.ResourceLimited)
			require.Equal(t, beforeB, b.Stats())
			owner.Release(payload, metadata)
			require.Equal(t, baseline.PayloadBytes, owner.Snapshot().PayloadBytes)
			require.Equal(t, baseline.MetadataBytes, owner.Snapshot().MetadataBytes)
			complete, completeLease := retainedPart(t, a, "first", segment(2, "two"), now.Add(time.Second))
			require.Equal(t, id, complete.Assembly.ID)
			require.Equal(t, "one two", complete.Assembly.Text)
			completeLease.Release()
			a.Close()
			b.Close()
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}

func TestRetainedAssemblerDuplicateDoesNotGrowStateOrRenewDeadline(t *testing.T) {
	owner := sipretention.New(1<<20, 1<<20)
	a := ownedAssembler(t, owner, Config{Lifetime: time.Minute})
	now := time.Unix(100, 0)
	first, lease := retainedPart(t, a, "scope", segment(1, "one"), now)
	id := first.Assembly.ID
	lease.Release()
	stats, baseline := a.Stats(), owner.Snapshot()
	duplicate, lease := retainedPart(t, a, "scope", segment(1, "one"), now.Add(59*time.Second))
	require.Equal(t, id, duplicate.Assembly.ID)
	lease.Release()
	require.Equal(t, stats, a.Stats())
	require.Equal(t, baseline.PayloadBytes, owner.Snapshot().PayloadBytes)
	require.Equal(t, baseline.MetadataBytes, owner.Snapshot().MetadataBytes)
	a.ExpireDiscard(now.Add(time.Minute))
	require.Zero(t, a.Stats().Assemblies)
	require.EqualValues(t, 1, a.Stats().Expired)
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestRetainedAssemblerExpiryOutputSurvivesPersistentRetirement(t *testing.T) {
	owner := sipretention.New(1<<20, 1<<20)
	a := ownedAssembler(t, owner, Config{Lifetime: time.Minute})
	now := time.Unix(100, 0)
	for _, part := range []*Message{segment(1, "one"), segment(2, "two"), segment(2, "conflict")} {
		_, lease := retainedPart(t, a, "scope", part, now)
		lease.Release()
	}
	outputs, lease, err := a.ExpireRetained(now.Add(time.Minute))
	require.NoError(t, err)
	t.Cleanup(lease.Release)
	require.Len(t, outputs, 1, "a complete but conflicting group still has an expired partial preview")
	require.Equal(t, AssemblyExpired, outputs[0].Assembly.Status)
	require.Equal(t, "onetwo", outputs[0].Assembly.Text)
	require.Zero(t, a.Stats().Assemblies)
	a.Close()
	require.Positive(t, owner.Snapshot().PayloadBytes)
	require.Positive(t, owner.Snapshot().MetadataBytes)
	lease.Release()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestRetainedAssemblerExpiryRefusalStillRetiresState(t *testing.T) {
	owner := sipretention.New(1<<20, 1<<20)
	a := ownedAssembler(t, owner, Config{Lifetime: time.Minute})
	now := time.Unix(100, 0)
	_, lease := retainedPart(t, a, "scope", segment(1, "one"), now)
	lease.Release()
	filler := owner.Snapshot().PayloadLimit - owner.Snapshot().PayloadBytes
	require.NoError(t, owner.Reserve(filler, 0))
	outputs, retained, err := a.ExpireRetained(now.Add(time.Minute))
	require.ErrorIs(t, err, sipretention.ErrPayloadFull)
	require.Nil(t, outputs)
	require.Nil(t, retained)
	require.Zero(t, a.Stats().Assemblies)
	owner.Release(filler, 0)
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestRetainedAssemblerBindingAndGroupKeyCompatibility(t *testing.T) {
	owner := sipretention.New(1<<20, 1<<20)
	a := ownedAssembler(t, owner, Config{})
	require.NoError(t, a.SetSIPRetention(owner))
	require.Nil(t, a.Add("scope", segment(1, "one"), time.Unix(100, 0)), "bound legacy API cannot lose an output lease")
	require.Zero(t, a.Stats().Assemblies)
	require.Error(t, a.SetSIPRetention(sipretention.New(1<<20, 1<<20)))
	for _, scope := range []string{"scope", "quoted\"|\\\n", strings.Repeat("λ", 200), "invalid\xff"} {
		m := segment(1, "one")
		m.From = "quoted\"|\\\n\xff"
		require.Equal(t, GroupKey(scope, m), retainedGroupKey(scope, m))
	}
	legacy := NewAssembler(Config{})
	legacy.Add("scope", segment(1, "one"), time.Unix(100, 0))
	require.Error(t, legacy.SetSIPRetention(owner))
	legacy.Close()
	require.Error(t, legacy.SetSIPRetention(owner))
}

func TestRetainedAssemblerPreservesConfiguredLocalLimits(t *testing.T) {
	for _, tc := range []struct {
		name       string
		config     Config
		firstGroup bool
	}{
		{"segments", Config{MaxSegments: 1}, false},
		{"content", Config{MaxBytes: 1}, false},
		{"groups", Config{MaxAssemblies: 1}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := sipretention.New(1<<20, 1<<20)
			a := ownedAssembler(t, owner, tc.config)
			now := time.Unix(100, 0)
			if tc.firstGroup {
				_, lease := retainedPart(t, a, "first", segment(1, "one"), now)
				lease.Release()
			}
			out, lease := retainedPart(t, a, "next", segment(1, "two"), now)
			require.Equal(t, AssemblyResourceLimited, out.Assembly.Status)
			require.EqualValues(t, 1, a.Stats().ResourceLimited)
			lease.Release()
			a.Reset()
			require.Equal(t, Stats{}, a.Stats())
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}
