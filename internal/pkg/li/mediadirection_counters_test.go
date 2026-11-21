//go:build li

package li

import (
	"math"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/li/x2x3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestMediaDirectionCountersActualResolutionAndCacheBoundary(t *testing.T) {
	r := newTestResolver(t, MediaDirectionConfig{MaxCalls: 1})
	xid := uuid.New()
	observeIncomingCall(r, xid, testCallID)
	epoch := r.Stats().CounterEpoch
	require.NotEmpty(t, epoch)
	r.resolved.Store(math.MaxUint64 - 1)
	network := rtpPkt(testCallID, 1, coreAddr, corePort, gwAddr, gwPort)
	require.Equal(t, x2x3.PayloadDirectionToTarget, r.PayloadDirection(xid, msisdnTarget, network))
	exact := r.Stats()
	require.Equal(t, uint64(math.MaxUint64), exact.ResolvedFromMedia)
	require.False(t, exact.CountersSaturated)
	r.recordDiagnostic(&r.resolved, 0)
	require.Equal(t, exact, r.Stats())
	// A cache hit transfers the existing verdict to the access leg; it neither
	// records another resolution nor invents a diagnostic overflow.
	require.Equal(t, x2x3.PayloadDirectionToTarget, r.PayloadDirection(xid, msisdnTarget, rtpPkt(testCallID, 1, gwAddr, gwPort, ueAddr, uePort)))
	require.Equal(t, exact, r.Stats())
	require.Equal(t, x2x3.PayloadDirectionToTarget, r.PayloadDirection(xid, msisdnTarget, rtpPkt(testCallID, 2, coreAddr, corePort, gwAddr, gwPort)))
	after := r.Stats()
	require.Equal(t, uint64(math.MaxUint64), after.ResolvedFromMedia)
	require.True(t, after.CountersSaturated)
	require.Equal(t, epoch, after.CounterEpoch)
	require.Equal(t, 1, after.CallsTracked)
	require.Zero(t, after.UnknownRTP)
	require.Zero(t, after.CallsDropped)
	r.mu.Lock()
	require.Len(t, r.calls[callMediaKey{xid, testCallID}].ssrcDir, 2)
	r.mu.Unlock()
	r.recordDiagnostic(&r.resolved, 0)
	require.Equal(t, after, r.Stats())
}

func TestMediaDirectionCountersActualUnknownBoundaries(t *testing.T) {
	for _, kind := range []string{"missing call", "missing logical ID", "missing capture key", "ambiguous endpoints"} {
		t.Run(kind, func(t *testing.T) {
			r := newTestResolver(t, MediaDirectionConfig{MaxCalls: 1})
			xid := uuid.New()
			packet := rtpPkt(testCallID, 1, coreAddr, corePort, gwAddr, gwPort)
			captureKey := testCallID
			tracked := 0
			switch kind {
			case "missing logical ID":
				packet.VoIPData.CallID = ""
			case "missing capture key":
				captureKey = ""
			case "ambiguous endpoints":
				r.ObserveSIP(xid, msisdnTarget, inviteRequest(testCallID, remoteURI, targetURI, sdpBody(gwAddr, gwPort)))
				r.ObserveSIP(xid, msisdnTarget, inviteOK(testCallID, remoteURI, targetURI, sdpBody(gwAddr, gwPort)))
				packet = rtpPkt(testCallID, 1, gwAddr, gwPort, gwAddr, gwPort)
				tracked = 1
			}
			r.unknownRTP.Store(math.MaxUint64 - 1)
			epoch := r.Stats().CounterEpoch
			for n := 1; n <= 2; n++ {
				require.Equal(t, x2x3.PayloadDirectionUnknown, r.PayloadDirectionForCapture(xid, msisdnTarget, packet, captureKey))
				snapshot := r.Stats()
				require.Equal(t, uint64(math.MaxUint64), snapshot.UnknownRTP)
				require.Equal(t, n == 2, snapshot.CountersSaturated)
				require.Equal(t, epoch, snapshot.CounterEpoch)
				require.Equal(t, tracked, snapshot.CallsTracked)
				require.Zero(t, snapshot.ResolvedFromMedia)
				require.Zero(t, snapshot.CallsDropped)
				r.recordDiagnostic(&r.unknownRTP, 0)
				require.Equal(t, snapshot, r.Stats())
			}
			if tracked != 0 {
				r.mu.Lock()
				require.Empty(t, r.calls[callMediaKey{xid, testCallID}].ssrcDir, "ambiguity must not enter the direction cache")
				r.mu.Unlock()
			}
		})
	}
}

func TestMediaDirectionCountersCapacityRemainsIndependent(t *testing.T) {
	r := newTestResolver(t, MediaDirectionConfig{MaxCalls: 1, TTL: time.Hour})
	xid := uuid.New()
	observeIncomingCall(r, xid, testCallID)
	r.callsDropped.Store(math.MaxUint64 - 1)
	refused := inviteRequest("refused", remoteURI, targetURI, sdpBody(coreAddr, corePort))
	for n := 1; n <= 2; n++ {
		r.ObserveSIP(xid, msisdnTarget, refused)
		snapshot := r.Stats()
		require.Equal(t, uint64(math.MaxUint64), snapshot.CallsDropped)
		require.Equal(t, n == 2, snapshot.CountersSaturated)
		require.Equal(t, 1, snapshot.CallsTracked)
		r.recordDiagnostic(&r.callsDropped, 0)
		require.Equal(t, snapshot, r.Stats())
	}
	require.Equal(t, x2x3.PayloadDirectionToTarget, r.PayloadDirection(xid, msisdnTarget, rtpPkt(testCallID, 1, coreAddr, corePort, gwAddr, gwPort)))
	r.ClearCall(testCallID)
	require.Zero(t, r.Stats().CallsTracked)
	r.ObserveSIP(xid, msisdnTarget, refused)
	require.Equal(t, 1, r.Stats().CallsTracked, "capped diagnostic cannot keep a released slot unavailable")
	require.Equal(t, uint64(math.MaxUint64), r.Stats().CallsDropped)
	require.True(t, r.Stats().CountersSaturated)
}

func TestMediaDirectionCountersLifetimeClearExpiryCloseAndPassiveReads(t *testing.T) {
	var absent *MediaDirectionResolver
	require.Equal(t, MediaDirectionStats{}, absent.Stats())
	literal := &MediaDirectionResolver{}
	require.Equal(t, MediaDirectionStats{}, literal.Stats())
	r := newTestResolver(t, MediaDirectionConfig{TTL: time.Minute})
	fresh := newTestResolver(t, MediaDirectionConfig{})
	require.NotEmpty(t, r.Stats().CounterEpoch)
	require.NotEqual(t, r.Stats().CounterEpoch, fresh.Stats().CounterEpoch)
	xid := uuid.New()
	observeIncomingCall(r, xid, testCallID)
	r.unknownRTP.Store(math.MaxUint64)
	require.Equal(t, x2x3.PayloadDirectionUnknown, r.PayloadDirection(xid, msisdnTarget, rtpPkt("unknown", 1, coreAddr, corePort, gwAddr, gwPort)))
	baseline := r.Stats()
	r.ClearCall(testCallID)
	after := r.Stats()
	require.Zero(t, after.CallsTracked)
	baseline.CallsTracked = 0
	require.Equal(t, baseline, after)
	observeIncomingCall(r, xid, "clear-xid")
	r.ClearXID(xid)
	require.Equal(t, baseline, r.Stats())
	observeIncomingCall(r, xid, "expire")
	require.Equal(t, 1, r.sweep(time.Now().Add(2*time.Minute)))
	require.Equal(t, baseline, r.Stats())
	r.Close()
	r.Close()
	require.Equal(t, baseline, r.Stats())
	copy := r.Stats()
	copy.CounterEpoch, copy.UnknownRTP, copy.CountersSaturated = "changed", 0, false
	require.Equal(t, baseline, r.Stats())
	require.Zero(t, fresh.Stats().UnknownRTP)
	require.False(t, fresh.Stats().CountersSaturated)
}

func TestMediaDirectionCountersConcurrentSnapshotBarrier(t *testing.T) {
	r := newTestResolver(t, MediaDirectionConfig{MaxCalls: 1})
	xid := uuid.New()
	observeIncomingCall(r, xid, testCallID)
	known := rtpPkt(testCallID, 1, coreAddr, corePort, gwAddr, gwPort)
	require.Equal(t, x2x3.PayloadDirectionToTarget, r.PayloadDirection(xid, msisdnTarget, known))
	r.resolved.Store(math.MaxUint64)
	r.unknownRTP.Store(math.MaxUint64)
	r.callsDropped.Store(math.MaxUint64)
	epoch := r.Stats().CounterEpoch
	// Complete a real overflow before the concurrent readers start. All later
	// snapshots must carry this marker with the capped values under one barrier.
	r.PayloadDirection(xid, msisdnTarget, rtpPkt("missing", 2, coreAddr, corePort, gwAddr, gwPort))
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 100 {
				if r.PayloadDirection(xid, msisdnTarget, known) != x2x3.PayloadDirectionToTarget {
					t.Error("cache verdict changed under diagnostic pressure")
				}
				r.PayloadDirection(xid, msisdnTarget, rtpPkt("missing", 2, coreAddr, corePort, gwAddr, gwPort))
				r.ObserveSIP(xid, msisdnTarget, inviteRequest("refused", remoteURI, targetURI, sdpBody(coreAddr, corePort)))
				snapshot := r.Stats()
				if snapshot.CounterEpoch != epoch || !snapshot.CountersSaturated || snapshot.ResolvedFromMedia != math.MaxUint64 || snapshot.UnknownRTP != math.MaxUint64 || snapshot.CallsDropped != math.MaxUint64 || snapshot.CallsTracked != 1 {
					t.Error("incoherent diagnostic/gauge snapshot")
				}
			}
		})
	}
	wg.Wait()
	require.Equal(t, epoch, r.Stats().CounterEpoch)
}
