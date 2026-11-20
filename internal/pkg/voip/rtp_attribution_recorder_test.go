//go:build hunter || all

package voip

import (
	"math"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestRTPAttributionRecorderAuthoritativeOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		owners int
		want   [3]uint64
	}{
		{"unresolved", 0, [3]uint64{1, 0, 1}},
		{"ambiguous", 2, [3]uint64{0, 1, 1}},
		{"resolved", 1, [3]uint64{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tracker := TestCallTracker(t)
			for i := 0; i < tc.owners; i++ {
				associateEndpointForTest(tracker, "192.168.1.200:20000", []string{"call-a", "call-b"}[i])
			}
			buffers := NewBufferManager(time.Minute, 10)
			t.Cleanup(buffers.Close)
			forwarder := &recordingHunterForwarder{}
			handler := NewUDPPacketHandler(tracker, forwarder, buffers)
			t.Cleanup(handler.Close)
			handler.SetApplicationFilter(&hunterPacketLevelFilter{directMatch: true, directIDs: []string{"direct-ip"}})
			processor := &VoIPPacketProcessor{udpHandler: handler}
			var calls [][3]uint64
			processor.SetRTPAttributionRecorder(func(u, a, s uint64) {
				// Reentry must not deadlock or observe a half-recorded outcome.
				snapshot := processor.RTPAttributionStats()
				require.Equal(t, snapshot.OwnershipUnresolved+snapshot.OwnershipAmbiguous, snapshot.InheritanceSuppressed)
				handler.SetRTPAttributionRecorder(nil)
				calls = append(calls, [3]uint64{u, a, s})
			})
			packet := createUDPPacket(30000, 20000, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1})
			require.True(t, handler.handleRTPPacket(capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet}, packet.TransportLayer().(*layers.UDP)))
			require.Equal(t, 1, forwarder.count())
			snapshot := processor.RTPAttributionStats()
			require.Equal(t, RTPAttributionStats{OwnershipUnresolved: tc.want[0], OwnershipAmbiguous: tc.want[1], InheritanceSuppressed: tc.want[2]}, snapshot)
			if tc.owners == 1 {
				require.Empty(t, calls)
			} else {
				require.Equal(t, [][3]uint64{tc.want}, calls)
			}
		})
	}
}

func TestRTPAttributionRecorderSaturationAndBinding(t *testing.T) {
	var processor VoIPPacketProcessor
	require.Equal(t, RTPAttributionStats{}, processor.RTPAttributionStats())
	require.Zero(t, processor.IdentityInheritanceSuppressed())
	processor.SetRTPAttributionRecorder(nil)
	var handler UDPPacketHandler
	require.Equal(t, RTPAttributionStats{}, handler.RTPAttributionStats())
	handler.recordRTPAttribution(1, 0, 1)
	var calls [][3]uint64
	handler.SetRTPAttributionRecorder(func(u, a, s uint64) { calls = append(calls, [3]uint64{u, a, s}) })
	require.Empty(t, calls, "binding must not replay local history")
	handler.rtpOwnershipUnresolved.Store(math.MaxUint64 - 1)
	handler.rtpOwnershipAmbiguous.Store(math.MaxUint64 - 1)
	handler.inheritanceSuppressed.Store(math.MaxUint64 - 1)
	handler.recordRTPAttribution(1, 1, 1)
	require.Equal(t, RTPAttributionStats{OwnershipUnresolved: math.MaxUint64, OwnershipAmbiguous: math.MaxUint64, InheritanceSuppressed: math.MaxUint64}, handler.RTPAttributionStats())
	handler.recordRTPAttribution(1, 0, 1)
	require.True(t, handler.RTPAttributionStats().CountersSaturated)
	handler.recordRTPAttribution(0, 0, 1) // Unknown nonresolved outcome remains suppressed-only.
	require.Equal(t, [][3]uint64{{1, 1, 1}, {1, 0, 1}, {0, 0, 1}}, calls)
	handler.SetRTPAttributionRecorder(nil)
	handler.recordRTPAttribution(0, 1, 1)
	require.Len(t, calls, 3)
	require.Equal(t, RTPAttributionStats{OwnershipUnresolved: math.MaxUint64, OwnershipAmbiguous: math.MaxUint64, InheritanceSuppressed: math.MaxUint64, CountersSaturated: true}, handler.RTPAttributionStats())
}

func TestRTPAttributionRecorderConcurrentSnapshotsAndBinding(t *testing.T) {
	var handler UDPPacketHandler
	var wg sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				handler.recordRTPAttribution(1, 0, 1)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			handler.SetRTPAttributionRecorder(func(_, _, _ uint64) { _ = handler.RTPAttributionStats() })
			snapshot := handler.RTPAttributionStats()
			if snapshot.OwnershipUnresolved != snapshot.InheritanceSuppressed {
				t.Errorf("torn snapshot: %+v", snapshot)
				return
			}
			handler.SetRTPAttributionRecorder(nil)
		}
	}()
	wg.Wait()
	require.Equal(t, RTPAttributionStats{OwnershipUnresolved: 4000, InheritanceSuppressed: 4000}, handler.RTPAttributionStats())
}

func TestRTPAttributionEachCounterOverflow(t *testing.T) {
	for _, name := range []string{"unresolved", "ambiguous", "suppressed"} {
		t.Run(name, func(t *testing.T) {
			var handler UDPPacketHandler
			var delta [3]uint64
			switch name {
			case "unresolved":
				handler.rtpOwnershipUnresolved.Store(math.MaxUint64 - 1)
				delta[0] = 1
			case "ambiguous":
				handler.rtpOwnershipAmbiguous.Store(math.MaxUint64 - 1)
				delta[1] = 1
			case "suppressed":
				handler.inheritanceSuppressed.Store(math.MaxUint64 - 1)
				delta[2] = 1
			}
			handler.recordRTPAttribution(delta[0], delta[1], delta[2])
			exact := handler.RTPAttributionStats()
			require.False(t, exact.CountersSaturated, "exact maximum is representable")
			handler.recordRTPAttribution(0, 0, 0)
			require.Equal(t, exact, handler.RTPAttributionStats(), "zero delta must not mark saturation")
			handler.recordRTPAttribution(delta[0], delta[1], delta[2])
			overflow := handler.RTPAttributionStats()
			require.True(t, overflow.CountersSaturated)
			overflow.CountersSaturated = false
			require.Equal(t, exact, overflow, "overflow clamps only the affected counter")
		})
	}
}
