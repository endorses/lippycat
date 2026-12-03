package capture

import (
	"context"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func manualPayloadBuffer(t *testing.T, regular, sip int, total uint64) *PacketBuffer {
	t.Helper()
	pb := newDeterministicPacketBuffer(regular, sip, nil)
	pb.ctx, pb.cancel = context.WithCancel(t.Context())
	pb.inputPayload = newInputPayloadPool(total)
	t.Cleanup(pb.Close)
	return pb
}
func sameSizePayloadPackets() (PacketInfo, PacketInfo, uint64) {
	const payload = "INVITE sip:a@example.test SIP/2.0\r\n"
	sip := testUDPPacketInfo(payload)
	regular := testUDPPacketInfo(strings.Repeat("x", len(payload)))
	return regular, sip, uint64(len(sip.Packet.Data()))
}
func TestInputPayloadConfigFractionIsOverflowSafe(t *testing.T) {
	for _, total := range []uint64{0, 1, 2, 3, 4, 5, 64 << 20, math.MaxUint64} {
		got, err := ResolvePacketBufferConfig(PacketBufferConfig{InputPayloadBytes: total})
		require.NoError(t, err)
		require.Equal(t, total, got.InputPayloadBytes)
		want := total - total/4
		if total%4 != 0 {
			want--
		}
		require.Equal(t, want, got.RegularPayloadBytes)
	}
}
func TestInputPayloadRegularShareAndSIPWholePoolUseActualData(t *testing.T) {
	regular, sip, n := sameSizePayloadPackets()
	regular.Packet.Metadata().CaptureLength = math.MaxInt32
	pb := manualPayloadBuffer(t, 8, 8, 4*n)
	for range 3 {
		require.True(t, pb.Send(regular))
	}
	require.False(t, pb.Send(regular))
	require.EqualValues(t, 1, pb.GetDropped())
	require.True(t, pb.Send(sip))
	require.False(t, pb.Send(sip))
	snapshot := pb.Snapshot()
	require.Equal(t, 4*n, snapshot.InputPayloadBytes)
	require.Equal(t, 3*n, snapshot.RegularInputPayloadBytes)
	require.EqualValues(t, 1, snapshot.SIPDropped)
	pb.Close()
	require.Zero(t, pb.Snapshot().InputPayloadBytes)
	require.Zero(t, pb.Snapshot().RegularInputPayloadBytes)
}
func TestInputPayloadSIPFallbackChargesRegularOnce(t *testing.T) {
	regular, sip, n := sameSizePayloadPackets()
	pb := manualPayloadBuffer(t, 8, 1, 4*n)
	require.True(t, pb.Send(sip))
	require.True(t, pb.Send(sip)) // Priority slot full; falls back to regular share.
	require.Equal(t, 2*n, pb.Snapshot().InputPayloadBytes)
	require.Equal(t, n, pb.Snapshot().RegularInputPayloadBytes)
	require.True(t, pb.Send(regular))
	require.True(t, pb.Send(regular))
	require.False(t, pb.Send(sip))
	require.EqualValues(t, 1, pb.GetSIPDemoted())
	require.EqualValues(t, 1, pb.GetSIPDropped())
	// Transfer one regular record out of the input/merger allowance.
	queued := <-pb.ch
	require.True(t, pb.emitPacket(queued))
	require.Nil(t, (<-pb.mergedCh).inputPayload, "output cannot retain input ownership")
	require.Equal(t, 3*n, pb.Snapshot().InputPayloadBytes)
	require.Equal(t, 2*n, pb.Snapshot().RegularInputPayloadBytes)
	// Releasing an abandoned owner again must not underflow shared counts.
	queued.releaseInputPayload()
	require.Equal(t, 3*n, pb.Snapshot().InputPayloadBytes)
}
func TestInputPayloadBlockingWaitCancellationAndImpossibleRecord(t *testing.T) {
	regular, _, n := sameSizePayloadPackets()
	pb := manualPayloadBuffer(t, 8, 8, 4*n)
	for range 3 {
		require.NoError(t, pb.SendBlockingContext(t.Context(), regular))
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- pb.SendBlockingContext(ctx, regular) }()
	require.Eventually(t, func() bool { return len(pb.tcpEnqueueGate.held) == 1 }, time.Second, time.Millisecond)
	cancel()
	require.ErrorIs(t, admissionResult(t, done), context.Canceled)
	require.Equal(t, 3*n, pb.Snapshot().InputPayloadBytes)
	requireNoAdmissionLoss(t, pb)
	tooSmall := manualPayloadBuffer(t, 8, 8, n)
	require.ErrorIs(t, tooSmall.SendBlockingContext(t.Context(), regular), ErrPacketPayloadTooLarge)
	require.Zero(t, tooSmall.Snapshot().InputPayloadBytes)
	requireNoAdmissionLoss(t, tooSmall)
}
func TestInputPayloadBlockingWaitResumesAfterMergerHandoff(t *testing.T) {
	regular, _, n := sameSizePayloadPackets()
	pb := manualPayloadBuffer(t, 8, 8, 4*n)
	for range 3 {
		require.NoError(t, pb.SendBlockingContext(t.Context(), regular))
	}
	done := make(chan error, 1)
	go func() { done <- pb.SendBlockingContext(t.Context(), regular) }()
	require.Eventually(t, func() bool { return len(pb.tcpEnqueueGate.held) == 1 }, time.Second, time.Millisecond)
	require.True(t, pb.emitPacket(<-pb.ch))
	require.NoError(t, admissionResult(t, done))
	require.Equal(t, 3*n, pb.Snapshot().InputPayloadBytes)
	requireNoAdmissionLoss(t, pb)
}
func TestInputPayloadMergerInFlightCancellationAndCloseRelease(t *testing.T) {
	regular, _, n := sameSizePayloadPackets()
	pb, err := NewPacketBufferWithConfig(t.Context(), PacketBufferConfig{RegularCapacity: 8, SIPCapacity: 8, OutputCapacity: 1, InputPayloadBytes: 4 * n})
	require.NoError(t, err)
	t.Cleanup(pb.Close)
	require.True(t, pb.Send(regular))
	require.Eventually(t, func() bool { return len(pb.mergedCh) == 1 && pb.Snapshot().InputPayloadBytes == 0 }, time.Second, time.Millisecond)
	for range 3 {
		require.True(t, pb.Send(regular))
	}
	require.Eventually(t, func() bool { return len(pb.ch) == 2 }, time.Second, time.Millisecond)
	require.Equal(t, 3*n, pb.Snapshot().InputPayloadBytes, "merger's held packet remains charged")
	require.False(t, pb.Send(regular))
	pb.cancel()
	pb.mergerWg.Wait()
	require.Zero(t, pb.Snapshot().InputPayloadBytes)
	require.Zero(t, pb.Snapshot().RegularInputPayloadBytes)
	require.Zero(t, len(pb.ch))
	require.Zero(t, len(pb.sipCh))
	require.Len(t, pb.mergedCh, 1, "output payload is outside this input allowance")
	pb.Close()
	require.Zero(t, pb.Snapshot().InputPayloadBytes)
}
func TestInputPayloadConcurrentCloseAndAdmissionReleaseExactlyOnce(t *testing.T) {
	regular, sip, n := sameSizePayloadPackets()
	pb, err := NewPacketBufferWithConfig(t.Context(), PacketBufferConfig{RegularCapacity: 2, SIPCapacity: 2, OutputCapacity: 1, InputPayloadBytes: 4 * n})
	require.NoError(t, err)
	t.Cleanup(pb.Close)
	var senders sync.WaitGroup
	for range 8 {
		senders.Go(func() {
			for range 20 {
				pb.Send(regular)
				pb.Send(sip)
			}
		})
	}
	var closers sync.WaitGroup
	for range 4 {
		closers.Go(pb.Close)
	}
	senders.Wait()
	closers.Wait()
	require.Zero(t, pb.Snapshot().InputPayloadBytes)
	require.Zero(t, pb.Snapshot().RegularInputPayloadBytes)
}

func TestInputPayloadFailedFallbackRestoresGlobalReservation(t *testing.T) {
	regular, sip, n := sameSizePayloadPackets()
	pb := manualPayloadBuffer(t, 8, 1, 8*n)
	for range 6 {
		require.True(t, pb.Send(regular))
	}
	require.True(t, pb.Send(sip))
	require.False(t, pb.Send(sip), "spare global bytes cannot bypass regular fallback share")
	require.Equal(t, 7*n, pb.Snapshot().InputPayloadBytes)
	require.Equal(t, 6*n, pb.Snapshot().RegularInputPayloadBytes)
	require.Zero(t, pb.GetSIPDemoted())
	require.EqualValues(t, 1, pb.GetSIPDropped())
}

func TestInputPayloadForcedTCPRegularRouteCannotUseSIPByteReserve(t *testing.T) {
	syn := orderedTCPPacket(t, false, 1, "syn", "")
	sip := orderedTCPPacket(t, false, 2, "ack", "INVITE sip:a@example.test SIP/2.0\r\n")
	n := uint64(len(syn.Packet.Data()) + len(sip.Packet.Data()))
	pb := manualPayloadBuffer(t, 8, 8, n)
	require.True(t, pb.Send(syn))
	require.False(t, pb.Send(sip), "tuple predecessor forces regular quota despite unused priority lane")
	require.Equal(t, uint64(len(syn.Packet.Data())), pb.Snapshot().InputPayloadBytes)
	require.Equal(t, pb.Snapshot().InputPayloadBytes, pb.Snapshot().RegularInputPayloadBytes)
	require.Zero(t, len(pb.sipCh))
	require.EqualValues(t, 1, pb.GetSIPDropped())
	require.True(t, pb.emitPacket(<-pb.ch))
	<-pb.mergedCh
	require.True(t, pb.Send(sip), "after predecessor handoff SIP may use priority reserve")
	require.Equal(t, uint64(len(sip.Packet.Data())), pb.Snapshot().InputPayloadBytes)
	require.Zero(t, pb.Snapshot().RegularInputPayloadBytes)
}

func TestInputPayloadCloseInputsWakesByteBlockedAdmission(t *testing.T) {
	regular, _, n := sameSizePayloadPackets()
	pb := manualPayloadBuffer(t, 8, 8, 4*n)
	for range 3 {
		require.NoError(t, pb.SendBlockingContext(t.Context(), regular))
	}
	done := make(chan error, 1)
	go func() { done <- pb.SendBlockingContext(t.Context(), regular) }()
	require.Eventually(t, func() bool { return len(pb.tcpEnqueueGate.held) == 1 }, time.Second, time.Millisecond)
	pb.CloseInputs()
	require.ErrorIs(t, admissionResult(t, done), ErrPacketBufferClosed)
	require.Equal(t, 3*n, pb.Snapshot().InputPayloadBytes, "graceful closure retains admitted input until merger settles")
	pb.Close()
	require.Zero(t, pb.Snapshot().InputPayloadBytes)
	requireNoAdmissionLoss(t, pb)
}

func TestInputPayloadRetirementBeforeForwardingReservation(t *testing.T) {
	for _, withPool := range []bool{false, true} {
		for _, cause := range []string{"close_inputs", "caller_cancel", "buffer_cancel"} {
			t.Run(map[bool]string{false: "no_pool", true: "shared_pool"}[withPool]+"/"+cause, func(t *testing.T) {
				regular, _, n := sameSizePayloadPackets()
				pb := manualPayloadBuffer(t, 8, 8, 4*n)
				if withPool {
					pb.forwardingPayload = payloadbudget.New(8 * n)
				}
				for range 3 {
					require.NoError(t, pb.SendBlockingContext(t.Context(), regular))
				}
				before := pb.forwardingPayload.Snapshot().Bytes
				entered, resume := make(chan struct{}), make(chan struct{})
				var release sync.Once
				unblock := func() { release.Do(func() { close(resume) }) }
				t.Cleanup(unblock)
				checks := 0 // Only the one sender below invokes this callback.
				pb.SetPauseFn(func() bool {
					checks++
					if checks == 2 {
						// The second check is after lockEnqueue and immediately
						// before forwarding/input payload reservation.
						close(entered)
						<-resume
					}
					return false
				})
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- pb.SendBlockingContext(ctx, regular) }()
				select {
				case <-entered:
				case <-time.After(5 * time.Second):
					t.Fatal("sender did not reach pre-reservation boundary")
				}
				want := ErrPacketBufferClosed
				if cause == "caller_cancel" {
					cancel()
					want = context.Canceled
				} else if cause == "buffer_cancel" {
					pb.cancel()
					want = context.Canceled
				}
				closed := make(chan struct{})
				go func() { pb.CloseInputs(); close(closed) }()
				select {
				case <-pb.tcpEnqueueGate.stopped:
				case <-time.After(5 * time.Second):
					t.Fatal("input closure did not stop admission")
				}
				select {
				case <-closed:
					t.Fatal("input closure did not join the held sender")
				default:
				}
				unblock()
				err := admissionResult(t, done)
				require.ErrorIs(t, err, want)
				require.NotErrorIs(t, err, payloadbudget.ErrClosed)
				select {
				case <-closed:
				case <-time.After(5 * time.Second):
					t.Fatal("input closure did not finish after sender joined")
				}
				require.Equal(t, 3*n, pb.Snapshot().InputPayloadBytes)
				require.Equal(t, before, pb.forwardingPayload.Snapshot().Bytes)
				require.Len(t, pb.ch, 3, "refused admission must not enqueue a fourth packet")
				requireNoAdmissionLoss(t, pb)
				pb.Close()
				require.Zero(t, pb.Snapshot().InputPayloadBytes)
				require.Zero(t, pb.forwardingPayload.Snapshot().Bytes)
			})
		}
	}
}

func TestInputPayloadDrainAndInitialDiscardMarkersDoNotRetainBytes(t *testing.T) {
	regular, sip, n := sameSizePayloadPackets()
	for _, initial := range []bool{false, true} {
		pb, err := NewPacketBufferWithConfig(t.Context(), PacketBufferConfig{RegularCapacity: 4, SIPCapacity: 4, OutputCapacity: 1, InputPayloadBytes: 8 * n})
		require.NoError(t, err)
		t.Cleanup(pb.Close)
		var reservation *InitialPacketDiscard
		if initial {
			reservation, err = pb.ReserveInitialDiscard()
			require.NoError(t, err)
		}
		require.True(t, pb.Send(regular))
		require.True(t, pb.Send(sip))
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		if initial {
			count, err := reservation.Discard(ctx)
			require.NoError(t, err)
			require.EqualValues(t, 2, count)
			require.NoError(t, reservation.Close())
		} else {
			done := make(chan error, 1)
			go func() { done <- pb.Drain(ctx) }()
			for range 2 {
				require.False(t, (<-pb.Receive()).RunDrainBarrier())
			}
			marker := <-pb.Receive()
			require.True(t, marker.RunDrainBarrier())
			require.Nil(t, marker.inputPayload)
			require.NoError(t, admissionResult(t, done))
		}
		cancel()
		require.Zero(t, pb.Snapshot().InputPayloadBytes)
		require.Zero(t, pb.Snapshot().RegularInputPayloadBytes)
		pb.Close()
	}
}

func TestLocalConnEvidenceYieldsToCaptureQueueByteLimits(t *testing.T) {
	packet, _, n := sameSizePayloadPackets()
	var records []packetview.FragmentRecord
	for i := range 2 {
		raw := make([]byte, n)
		records = append(records, packetview.FragmentRecord{Data: raw, LinkType: layers.LinkTypeEthernet, PhysicalOrdinal: uint64(i), Capture: gopacket.CaptureInfo{Length: len(raw), CaptureLength: len(raw)}})
	}
	var err error
	packet.LiveUDPConnFragments, err = packetview.NewLiveFragmentOriginalsOnHandle(records, 1, 1)
	require.NoError(t, err)
	size := n + uint64(len(packet.LiveUDPConnFragments.Data()))
	for _, tc := range []struct {
		name           string
		input, forward uint64
		funded         bool
	}{
		{"funded", 2 * size, 2 * size, true}, {"total-input", 2 * n, 2 * size, false}, {"regular-input", size, 2 * size, false}, {"forwarding", 2 * size, n, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pb := manualPayloadBuffer(t, 2, 2, tc.input)
			pb.forwardingPayload = payloadbudget.New(tc.forward)
			require.True(t, pb.Send(packet))
			got := <-pb.ch
			require.Equal(t, packet.Packet.Data(), got.Packet.Data())
			want := n
			if tc.funded {
				require.Same(t, packet.LiveUDPConnFragments, got.LiveUDPConnFragments)
				want = size
			} else {
				require.Nil(t, got.LiveUDPConnFragments)
			}
			require.Equal(t, want, pb.Snapshot().InputPayloadBytes)
			require.Equal(t, want, pb.Snapshot().RegularInputPayloadBytes)
			require.Equal(t, want, pb.forwardingPayload.Snapshot().Bytes)
			pb.retirePacket(got)
			require.Zero(t, pb.Snapshot().InputPayloadBytes)
			require.Zero(t, pb.forwardingPayload.Snapshot().Bytes)
		})
	}
}
