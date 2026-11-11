//go:build hunter || all

package forwarding

import (
	"context"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
	"sync"
	"testing"
	"time"
)

type observationFilter struct{ clock *observationclock.Clock }

func (f *observationFilter) MatchPacket(gopacket.Packet) bool                    { return false }
func (f *observationFilter) MatchPacketWithIDs(gopacket.Packet) (bool, []string) { return false, nil }
func (f *observationFilter) AdvanceObservation(at time.Time)                     { f.clock.Advance(at) }

type finalObservationProvider struct {
	testPacketBufferProvider
	final time.Time
}

func (p finalObservationProvider) FinalObservationTime() (time.Time, bool) { return p.final, true }

func TestForwardingObservationAdvancesBeforeAuthorityAndBeforeEOFFinalizer(t *testing.T) {
	buffer := capture.NewPacketBuffer(t.Context(), 2)
	t.Cleanup(buffer.Close)
	clock := observationclock.NewReplay()
	first, final := time.Unix(100, 0), time.Unix(500, 0)
	admitted := make(chan struct{}, 1)
	manager := New(Config{BatchSize: 10, BatchTimeout: time.Hour, CaptureAllowed: func(time.Time) bool {
		require.Equal(t, first, clock.Now(), "observation clock advances before authorization gate")
		admitted <- struct{}{}
		return false
	}, FinishCapture: func(ended bool) {
		require.True(t, ended)
		require.Equal(t, final, clock.Now(), "excluded tail ages evidence before protocol EOF")
	}}, &flowStats{}, finalObservationProvider{testPacketBufferProvider{buffer: buffer}, final}, context.Background(), nil)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	manager.SetApplicationFilter(&observationFilter{clock})
	var wg sync.WaitGroup
	wg.Add(1)
	go manager.ForwardPackets(&wg)
	info := sipPacketInfo(t)
	info.ObservationTime, info.ObservationTimeKnown = first, true
	require.True(t, buffer.Send(info))
	select {
	case <-admitted:
	case <-time.After(time.Second):
		t.Fatal("raw collector stalled")
	}
	buffer.CloseInputs()
	wg.Wait()
}
