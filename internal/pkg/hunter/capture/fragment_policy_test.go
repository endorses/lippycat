//go:build hunter || all

package capture

import (
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLiveFragmentPolicyFencesMatcherAndCapturePublications(t *testing.T) {
	var matcher atomic.Uint64
	m := New(Config{HunterID: "edge", RetainFragmentOriginals: true, FragmentApplicationPolicy: matcher.Load}, t.Context())
	require.Zero(t, m.liveFragmentPolicyGeneration())
	start := "first-capture"
	require.NoError(t, m.publishCaptureEpoch(&start))
	require.Zero(t, m.liveFragmentPolicyGeneration(), "the matcher is not available")
	matcher.Store(1)
	first := m.liveFragmentPolicyGeneration()
	require.NotZero(t, first)
	require.True(t, m.LiveFragmentPolicyCurrent(first))

	// An application-only update can publish without opening a different
	// physical source. Reads must work while that coordinator owns lifecycleMu.
	m.lifecycleMu.Lock()
	matcher.Store(2)
	second := m.liveFragmentPolicyGeneration()
	m.lifecycleMu.Unlock()
	require.Greater(t, second, first)
	require.False(t, m.LiveFragmentPolicyCurrent(first))
	require.True(t, m.LiveFragmentPolicyCurrent(second))

	require.NoError(t, m.retireCaptureSource(true))
	require.False(t, m.LiveFragmentPolicyCurrent(second))
	require.Zero(t, m.liveFragmentPolicyGeneration())
	restart := "second-capture"
	require.NoError(t, m.publishCaptureEpoch(&restart))
	third := m.liveFragmentPolicyGeneration()
	require.Greater(t, third, second)
	require.False(t, m.LiveFragmentPolicyCurrent(second))

	m.StopAdmission()
	require.True(t, m.LiveFragmentPolicyCurrent(third), "accepted output keeps its publication during a graceful input stop")
	require.ErrorIs(t, m.publishCaptureEpoch(&start), ErrCaptureAdmissionStopped)
}

func TestLiveFragmentCaptureRequiresAnObservationAndMatcherOwner(t *testing.T) {
	m := New(Config{HunterID: "edge", RetainFragmentOriginals: true, ReassembleIPFragments: true}, t.Context())
	require.ErrorContains(t, m.Start(nil), "application policy generation")
	require.Zero(t, m.liveFragmentPolicyGeneration())
	require.Nil(t, m.Completion())
}

func TestPrepareBufferAcceptsLiveFragmentRetention(t *testing.T) {
	config := Config{HunterID: "edge", BufferSize: 8, RetainFragmentOriginals: true, ReassembleIPFragments: true, FragmentApplicationPolicy: func() uint64 { return 1 }}
	m := New(config, t.Context())
	t.Cleanup(m.Stop)
	require.NoError(t, m.PrepareBuffer())
	require.NotNil(t, m.GetPacketBuffer())
	require.False(t, m.CaptureActive())

	withoutOwner := config
	withoutOwner.FragmentApplicationPolicy = nil
	require.ErrorContains(t, New(withoutOwner, t.Context()).PrepareBuffer(), "application policy generation")
	withoutIdentity := config
	withoutIdentity.HunterID = ""
	require.ErrorContains(t, New(withoutIdentity, t.Context()).PrepareBuffer(), "observation identity")
	withoutReassembly := config
	withoutReassembly.ReassembleIPFragments = false
	require.ErrorContains(t, New(withoutReassembly, t.Context()).PrepareBuffer(), "IP reassembly")
}
