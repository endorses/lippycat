//go:build hunter || all

package capture

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corecapture "github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/fragmenttelemetry"
	"github.com/stretchr/testify/require"
)

func TestLiveFragmentTelemetrySamplesWithoutKernelStatsAndFencesGenerations(t *testing.T) {
	path := consumerFragmentFile(t, false)
	first, last := make(chan struct{}), make(chan struct{})
	releaseFirst, releaseLast := make(chan struct{}), make(chan struct{})
	var firstOnce, lastOnce sync.Once
	unblockFirst := func() { firstOnce.Do(func() { close(releaseFirst) }) }
	unblockLast := func() { lastOnce.Do(func() { close(releaseLast) }) }
	var records atomic.Int64
	m := New(Config{HunterID: "live-fragments", BufferSize: 16, ReassembleIPFragments: true,
		CaptureInterfaces: func() []pcaptypes.PcapInterface {
			// An offline handle with live source semantics deliberately has no
			// kernel pcap statistics. Fragment publication must not depend on it.
			return []pcaptypes.PcapInterface{&observationLiveFixture{&startupTestInterface{path: path}}}
		}, OnOriginalRecord: func() {
			switch records.Add(1) {
			case 1:
				close(first)
				<-releaseFirst
			case 7:
				close(last)
				<-releaseLast
			}
		}}, t.Context())
	t.Cleanup(func() { unblockFirst(); unblockLast(); m.Stop() })
	require.Nil(t, m.FragmentTelemetry())
	require.NoError(t, m.Start(nil))
	select {
	case <-first:
	case <-time.After(5 * time.Second):
		t.Fatal("actual capture did not reach the first record")
	}
	initial := m.FragmentTelemetry()
	require.True(t, fragmenttelemetry.Valid(initial))
	require.Equal(t, m.ActiveCaptureEpoch(), initial.CaptureEpoch)
	require.Equal(t, fragmenttelemetry.ModeLive, initial.Mode)
	require.Zero(t, initial.Ipv4.ObservedFragments)
	require.Zero(t, initial.Ipv6.ObservedFragments)
	unblockFirst()
	select {
	case <-last:
	case <-time.After(5 * time.Second):
		t.Fatal("actual capture did not process the fragment records")
	}
	// The source is held before EOF: this can only be the periodic sample,
	// independently of pcap.Stats succeeding and before the final callback.
	require.Eventually(t, func() bool {
		v := m.FragmentTelemetry()
		return v != nil && v.Ipv4.ObservedFragments == 3 && v.Ipv6.ObservedFragments == 3
	}, 5*time.Second, time.Millisecond)
	unblockLast()
	select {
	case <-m.captureDone:
	case <-time.After(5 * time.Second):
		t.Fatal("capture did not join")
	}
	final := m.FragmentTelemetry()
	require.EqualValues(t, 1, final.Ipv4.CompletedDatagrams)
	require.EqualValues(t, 1, final.Ipv6.CompletedDatagrams)
	require.Zero(t, final.Ipv4.ExpiredDatagrams, "live age does not use the file's physical timestamps")
	require.Zero(t, final.Ipv6.ExpiredDatagrams)
	require.EqualValues(t, 1, final.Ipv4.InFlightDatagrams, "live final sample precedes owner retirement")
	require.EqualValues(t, 1, final.Ipv6.RetainedDatagrams)
	final.Ipv4.RejectionReasons.Malformed = 99
	require.Zero(t, m.FragmentTelemetry().Ipv4.RejectionReasons.Malformed)
	old := m.activeGeneration
	require.NoError(t, m.Start(nil))
	select {
	case <-m.captureDone:
	case <-time.After(5 * time.Second):
		t.Fatal("replacement capture did not join")
	}
	next := m.FragmentTelemetry()
	require.NotEqual(t, initial.CaptureEpoch, next.CaptureEpoch)
	require.EqualValues(t, 3, next.Ipv4.ObservedFragments, "a new capture is a replacement, not a sum")
	m.recordFragmentGeneration(old, fragmenttelemetry.ModeLive, corecapture.FragmentDiagnostics{IPv4: corecapture.IPv4DefragSnapshot{ObservedFragments: 999}})
	require.Equal(t, next, m.FragmentTelemetry(), "a retired callback cannot overwrite the current capture")
}
