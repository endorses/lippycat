package capture

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func admissionResult(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("packet admission did not finish")
		return nil
	}
}
func admissionManualBuffer(t *testing.T) *PacketBuffer {
	t.Helper()
	pb := newDeterministicPacketBuffer(1, 1, nil)
	pb.ctx, pb.cancel = context.WithCancel(t.Context())
	t.Cleanup(pb.cancel)
	return pb
}
func requireNoAdmissionLoss(t *testing.T, pb *PacketBuffer) {
	t.Helper()
	s := pb.Snapshot()
	require.Zero(t, s.RegularDropped)
	require.Zero(t, s.SIPDropped)
	require.Zero(t, s.SIPDemoted)
}

// Observe the actual context-select evaluation, rather than relying on scheduler
// timing to assume the sender has reached the held serialization gate.
type admissionObservedContext struct {
	context.Context
	observed chan struct{}
	once     sync.Once
}

func (c *admissionObservedContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.observed) })
	return c.Context.Done()
}

func TestPacketBufferContextCancellationWhileSerializationBlocked(t *testing.T) {
	pb := admissionManualBuffer(t)
	require.NoError(t, pb.lockEnqueue(t.Context()))
	defer pb.tcpEnqueueGate.unlock()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	observed := &admissionObservedContext{Context: ctx, observed: make(chan struct{})}
	result := make(chan error, 1)
	go func() { result <- pb.SendBlockingContext(observed, testUDPPacketInfo("ordinary")) }()
	select {
	case <-observed.observed:
	case <-time.After(5 * time.Second):
		t.Fatal("sender did not reach serialization wait")
	}
	cancel()
	require.ErrorIs(t, admissionResult(t, result), context.Canceled)
	requireNoAdmissionLoss(t, pb)
	require.Zero(t, pb.Len())
}

func TestPacketBufferContextCancellationWhileQueueFull(t *testing.T) {
	for _, sip := range []bool{false, true} {
		pb := admissionManualBuffer(t)
		packet := testUDPPacketInfo("ordinary")
		if sip {
			packet = testUDPPacketInfo("INVITE sip:a@example.test SIP/2.0\r\n")
		}
		require.NoError(t, pb.SendBlockingContext(t.Context(), packet))
		ctx, cancel := context.WithCancel(t.Context())
		result := make(chan error, 1)
		go func() { result <- pb.SendBlockingContext(ctx, packet) }()
		require.Eventually(t, func() bool { return len(pb.tcpEnqueueGate.held) == 1 }, 5*time.Second, time.Millisecond)
		cancel()
		require.ErrorIs(t, admissionResult(t, result), context.Canceled)
		requireNoAdmissionLoss(t, pb)
		require.Equal(t, 1, pb.Len())
	}
}

func TestPacketBufferCloseInputsUnblocksAllAdmissionMethods(t *testing.T) {
	for _, method := range []string{"finite", "blocking", "live"} {
		for _, blocked := range []string{"gate", "capacity"} {
			if method == "live" && blocked == "capacity" {
				continue
			} // Live admission intentionally reports overflow.
			t.Run(method+"/"+blocked, func(t *testing.T) {
				pb := admissionManualBuffer(t)
				held := blocked == "gate"
				if held {
					require.NoError(t, pb.lockEnqueue(t.Context()))
				} else {
					require.True(t, pb.Send(testUDPPacketInfo("first")))
				}
				result := make(chan error, 1)
				go func() {
					switch method {
					case "finite":
						result <- pb.SendBlockingContext(t.Context(), testUDPPacketInfo("second"))
					case "blocking":
						if pb.SendBlocking(testUDPPacketInfo("second")) {
							result <- nil
						} else {
							result <- ErrPacketBufferClosed
						}
					case "live":
						if pb.Send(testUDPPacketInfo("second")) {
							result <- nil
						} else {
							result <- ErrPacketBufferClosed
						}
					}
				}()
				closed := make(chan struct{})
				go func() { pb.CloseInputs(); close(closed) }()
				require.ErrorIs(t, admissionResult(t, result), ErrPacketBufferClosed)
				select {
				case <-closed:
				case <-time.After(5 * time.Second):
					t.Fatal("CloseInputs stranded a sender")
				}
				if held {
					pb.tcpEnqueueGate.unlock()
				}
				requireNoAdmissionLoss(t, pb)
				require.NoError(t, pb.ctx.Err(), "graceful closure must preserve merger drain")
				pb.mergerWg.Add(1)
				go pb.mergeChannels()
				count := 0
				for range pb.Receive() {
					count++
				}
				pb.mergerWg.Wait()
				if blocked == "capacity" {
					require.Equal(t, 1, count)
				} else {
					require.Zero(t, count)
				}
			})
		}
	}
}

func TestPacketBufferCloseAndBufferCancellationUnblockAdmission(t *testing.T) {
	for _, closeBuffer := range []bool{false, true} {
		pb := admissionManualBuffer(t)
		require.True(t, pb.Send(testUDPPacketInfo("first")))
		result := make(chan error, 1)
		go func() { result <- pb.SendBlockingContext(t.Context(), testUDPPacketInfo("second")) }()
		require.Eventually(t, func() bool { return len(pb.tcpEnqueueGate.held) == 1 }, 5*time.Second, time.Millisecond)
		if closeBuffer {
			pb.Close()
		} else {
			pb.cancel()
		}
		err := admissionResult(t, result)
		require.True(t, errors.Is(err, context.Canceled) || errors.Is(err, ErrPacketBufferClosed))
		requireNoAdmissionLoss(t, pb)
	}
}

func TestPacketBufferContextPauseAndClosedAreExplicit(t *testing.T) {
	pb := admissionManualBuffer(t)
	pb.SetPauseFn(func() bool { return true })
	require.ErrorIs(t, pb.SendBlockingContext(t.Context(), PacketInfo{}), ErrPacketBufferPaused)
	require.False(t, pb.SendBlocking(PacketInfo{}))
	pb.SetPauseFn(nil)
	pb.CloseInputs()
	require.ErrorIs(t, pb.SendBlockingContext(t.Context(), PacketInfo{}), ErrPacketBufferClosed)
	requireNoAdmissionLoss(t, pb)
}

func TestPacketBufferContextPreservesMixedSenderTCPOrder(t *testing.T) {
	pb := newDeterministicPacketBuffer(4, 4, nil)
	pb.ctx, pb.cancel = context.WithCancel(t.Context())
	defer pb.cancel()
	syn := orderedTCPPacket(t, false, 100, "syn", "")
	sip := orderedTCPPacket(t, false, 101, "ack", "INVITE sip:a@example.test SIP/2.0\r\nContent-Length: 0\r\n\r\n")
	priority := testUDPPacketInfo("OPTIONS sip:other@example.test SIP/2.0\r\n")
	syn.Interface, sip.Interface = "eth0", "eth0"
	require.True(t, pb.Send(syn))
	require.NoError(t, pb.SendBlockingContext(t.Context(), sip))
	require.True(t, pb.SendBlocking(priority))
	require.EqualValues(t, 1, pb.SIPOrdered())
	requireNoAdmissionLoss(t, pb)
	pb.CloseInputs()
	pb.mergerWg.Add(1)
	go pb.mergeChannels()
	var got []gopacket.Packet
	for packet := range pb.Receive() {
		got = append(got, packet.Packet)
	}
	pb.mergerWg.Wait()
	require.Equal(t, []gopacket.Packet{priority.Packet, syn.Packet, sip.Packet}, got)
	require.Empty(t, pb.tcpRegular)
}

func TestPacketBufferContextGracefulTailDrainAndConcurrentClose(t *testing.T) {
	pb, err := NewPacketBufferWithConfig(t.Context(), PacketBufferConfig{RegularCapacity: 1, SIPCapacity: 1, OutputCapacity: 1})
	require.NoError(t, err)
	defer pb.Close()
	collected := make(chan []string, 1)
	go func() {
		var got []string
		for packet := range pb.Receive() {
			got = append(got, packet.Interface)
		}
		collected <- got
	}()
	var want []string
	for i := 0; i < 100; i++ {
		name := strconv.Itoa(i)
		want = append(want, name)
		require.NoError(t, pb.SendBlockingContext(t.Context(), PacketInfo{Interface: name}))
	}
	pb.CloseInputs()
	select {
	case got := <-collected:
		require.Equal(t, want, got)
	case <-time.After(5 * time.Second):
		t.Fatal("graceful tail failed to drain")
	}
	requireNoAdmissionLoss(t, pb)
	var joined sync.WaitGroup
	for i := 0; i < 8; i++ {
		joined.Add(1)
		go func() { defer joined.Done(); pb.CloseInputs(); pb.Close() }()
	}
	joined.Wait()
}

func TestPacketBufferContextCancellationReleasesTCPOrdering(t *testing.T) {
	pb := admissionManualBuffer(t)
	syn := orderedTCPPacket(t, false, 100, "syn", "")
	sip := orderedTCPPacket(t, false, 101, "ack", "INVITE sip:a@example.test SIP/2.0\r\n")
	require.True(t, pb.Send(syn))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- pb.SendBlockingContext(ctx, sip) }()
	key, ok := packetTCPFlow(syn)
	require.True(t, ok)
	require.Eventually(t, func() bool {
		pb.tcpOrderMu.Lock()
		defer pb.tcpOrderMu.Unlock()
		return pb.tcpRegular[key] != nil && pb.tcpRegular[key].pending == 2
	}, 5*time.Second, time.Millisecond)
	cancel()
	require.ErrorIs(t, admissionResult(t, result), context.Canceled)
	require.Equal(t, 1, pb.tcpRegular[key].pending)
	requireNoAdmissionLoss(t, pb)
	pb.CloseInputs()
	pb.mergerWg.Add(1)
	go pb.mergeChannels()
	count := 0
	for range pb.Receive() {
		count++
	}
	pb.mergerWg.Wait()
	require.Equal(t, 1, count)
	require.Empty(t, pb.tcpRegular)
}

func TestPacketBufferContextConcurrentSendAndInputClosure(t *testing.T) {
	pb, err := NewPacketBufferWithConfig(t.Context(), PacketBufferConfig{RegularCapacity: 1, SIPCapacity: 1, OutputCapacity: 1})
	require.NoError(t, err)
	defer pb.Close()
	received := make(chan int, 1)
	go func() {
		count := 0
		for range pb.Receive() {
			count++
		}
		received <- count
	}()
	var workers sync.WaitGroup
	first := make(chan struct{}, 8)
	results := make(chan int, 8)
	for i := 0; i < 8; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			count := 0
			defer func() { results <- count }()
			for {
				err := pb.SendBlockingContext(t.Context(), PacketInfo{})
				if err != nil {
					if !errors.Is(err, ErrPacketBufferClosed) {
						t.Errorf("unexpected admission error: %v", err)
					}
					return
				}
				count++
				if count == 1 {
					first <- struct{}{}
				}
			}
		}()
	}
	for i := 0; i < 8; i++ {
		select {
		case <-first:
		case <-time.After(5 * time.Second):
			t.Fatal("sender did not admit first packet")
		}
	}
	pb.CloseInputs()
	workers.Wait()
	close(results)
	admitted := 0
	for count := range results {
		admitted += count
	}
	select {
	case count := <-received:
		require.Equal(t, admitted, count)
	case <-time.After(5 * time.Second):
		t.Fatal("accepted tail was stranded")
	}
	requireNoAdmissionLoss(t, pb)
}
