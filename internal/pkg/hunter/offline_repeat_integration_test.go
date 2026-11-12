//go:build all

package hunter

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

type finiteRepeatNativeProbe struct {
	ctx       context.Context
	hunter    *Hunter
	err       error
	processed atomic.Int32
	finished  atomic.Int32
	closed    atomic.Int32
}

func (p *finiteRepeatNativeProbe) ProcessPacket(info capture.PacketInfo) bool {
	if p.ctx.Err() != nil {
		return false
	}
	p.processed.Add(1)
	matched, ids, proof := p.hunter.applicationFilter.MatchPacketWithSelectionProof(info.Packet)
	if matched && p.err == nil {
		selection := (&pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(proof)}).Clone()
		p.err = p.hunter.ForwardPacketInfoWithLocalSelection(info, nil, ids, nil, nil, nil, selection)
	}
	return false
}

func (p *finiteRepeatNativeProbe) FinishCapture(context.Context) error {
	p.finished.Add(1)
	return errors.Join(p.ctx.Err(), p.err)
}

func TestFinitePacketHunterRecreatesNativeOwnersForEachPass(t *testing.T) {
	passes := uint32(3)
	f := newFiniteHunterFixture(t, false, false, nil, finiteStatusOptions{passes: &passes})
	var owners []*finiteRepeatNativeProbe
	require.NoError(t, f.hunter.ConfigureCaptureProtocolPass(t.Context(), func(ctx context.Context, h *Hunter) (CaptureProtocolPass, error) {
		owner := &finiteRepeatNativeProbe{ctx: ctx, hunter: h}
		owners = append(owners, owner)
		return CaptureProtocolPass{Processor: owner, Close: func() error { owner.closed.Add(1); return nil }}, nil
	}))
	_, _, done := runFiniteHunter(t, f.hunter)
	require.NoError(t, finiteHunterResult(t, done))
	require.Len(t, owners, 3)
	for _, owner := range owners {
		require.EqualValues(t, 3, owner.processed.Load())
		require.EqualValues(t, 1, owner.finished.Load())
		require.EqualValues(t, 1, owner.closed.Load())
	}
	require.EqualValues(t, 1, f.registrations.Load())
	require.Len(t, finiteHunterCustody(t, f), 3)
}

func TestFinitePacketHunterRepeatsWithFreshCustodyOnOneRegistration(t *testing.T) {
	passes := uint32(3)
	f := newFiniteHunterFixture(t, false, false, nil, finiteStatusOptions{passes: &passes})
	initial := f.hunter.packetSpool.Identity()
	_, _, done := runFiniteHunter(t, f.hunter)
	require.NoError(t, finiteHunterResult(t, done))
	require.EqualValues(t, 1, f.registrations.Load(), "replaying cannot renew the authenticated registration")
	require.EqualValues(t, 9, f.hunter.statsCollector.GetCaptured())
	require.True(t, f.hunter.finiteCaptureCompleted.Load())
	_, delivery := f.hunter.packetDelivery.SnapshotWithSpool()
	require.EqualValues(t, 3, delivery.AcknowledgedBatches)
	require.EqualValues(t, 9, delivery.AcknowledgedPacketProducts)
	require.EqualValues(t, 3, delivery.BatchSendAttempts)
	require.Zero(t, delivery.RepeatBatchSendAttempts)
	stored := finiteHunterCustody(t, f)
	require.Len(t, stored, 3)
	sessions, epochs := map[string]bool{}, map[string]bool{}
	for _, record := range stored {
		require.Len(t, record.Batch.Packets, 3)
		require.EqualValues(t, 1, record.Batch.Sequence)
		require.False(t, sessions[record.Identity.ProducerSessionId])
		require.False(t, epochs[record.Identity.CaptureEpoch])
		sessions[record.Identity.ProducerSessionId] = true
		epochs[record.Identity.CaptureEpoch] = true
		for i, packet := range record.Batch.Packets {
			require.Equal(t, offlineRawPacket(t, byte(i+1)).Packet.Data(), packet.Data)
		}
	}
	require.True(t, sessions[initial.SessionID])
	require.True(t, epochs[initial.CaptureEpoch])
}

func TestFiniteEventHunterRepeatsWithoutRotatingEventSession(t *testing.T) {
	for _, profile := range []string{"reliable", "memory_only"} {
		t.Run(profile, func(t *testing.T) {
			passes := uint32(3)
			original := finiteNTPPackets(t)
			f := newFiniteEventFixture(t, profile, original, false, false, false, func(config *Config) { config.OfflinePasses = &passes })
			_, _, done := runFiniteHunter(t, f.h)
			require.NoError(t, finiteHunterResult(t, done))
			require.EqualValues(t, 1, f.registrations.Load())
			require.EqualValues(t, 6, f.h.statsCollector.GetCaptured())
			snapshot := f.h.eventSpool.CompletionSnapshot()
			require.Zero(t, snapshot.Status.PendingRecords)
			require.Zero(t, snapshot.Status.PendingLosses)
			var ntpCount, connCount int
			var sequence uint64
			uids := map[string]bool{}
			timer := time.NewTimer(5 * time.Second)
			defer timer.Stop()
			for ntpCount < 6 || connCount < 3 {
				select {
				case event := <-f.receiver.sink.received:
					env := event.Envelope()
					require.Equal(t, snapshot.ProducerSessionID, env.ProducerSessionID)
					require.Greater(t, env.EventSequence, sequence)
					sequence = env.EventSequence
					switch event.(type) {
					case events.NTPEvent:
						require.Equal(t, original[ntpCount%2].Packet.Metadata().Timestamp, env.Timestamp)
						ntpCount++
					case events.ConnEvent:
						require.NotEmpty(t, env.UID)
						require.False(t, uids[env.UID], "a repeated tuple belongs to a fresh analysis generation")
						uids[env.UID] = true
						connCount++
					}
				case <-timer.C:
					t.Fatal("repeated event passes did not deliver their settled tails")
				}
			}
		})
	}
}

func TestFiniteHunterRepeatStopsAfterCorruptAcceptedPrefix(t *testing.T) {
	passes := uint32(3)
	f := newFiniteHunterFixture(t, true, false, nil, finiteStatusOptions{passes: &passes})
	_, _, done := runFiniteHunter(t, f.hunter)
	require.Error(t, finiteHunterResult(t, done))
	require.EqualValues(t, 1, f.registrations.Load())
	require.EqualValues(t, 3, f.hunter.statsCollector.GetCaptured())
	require.Len(t, finiteHunterCustody(t, f), 1)
}

func TestFinitePacketHunterCannotRepeatBeforeReceipt(t *testing.T) {
	passes := uint32(3)
	f := newFiniteHunterFixture(t, false, true, nil, finiteStatusOptions{passes: &passes})
	identity := f.hunter.packetSpool.Identity()
	ctx, cancel, done := runFiniteHunter(t, f.hunter)
	select {
	case <-f.receiptBlocked:
	case <-time.After(5 * time.Second):
		t.Fatal("receiver did not reach held custody receipt")
	}
	require.NoError(t, f.hunter.captureManager.Completion().Wait(ctx))
	require.EqualValues(t, 3, f.hunter.statsCollector.GetCaptured())
	require.Equal(t, identity, f.hunter.packetSpool.Identity())
	select {
	case <-done:
		t.Fatal("repeat completed without its receiver receipt")
	default:
	}
	cancel()
	require.ErrorIs(t, finiteHunterResult(t, done), context.Canceled)
	require.EqualValues(t, 3, f.hunter.statsCollector.GetCaptured())
	require.EqualValues(t, 1, f.registrations.Load())
	require.Equal(t, identity, f.hunter.packetSpool.Identity())
}

func TestFiniteEventHunterCannotRepeatBeforeReceipt(t *testing.T) {
	for _, profile := range []string{"reliable", "memory_only"} {
		t.Run(profile, func(t *testing.T) {
			passes := uint32(3)
			f := newFiniteEventFixture(t, profile, finiteNTPPackets(t), false, true, false, func(config *Config) { config.OfflinePasses = &passes })
			_, cancel, done := runFiniteHunter(t, f.h)
			select {
			case <-f.gate.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("receiver did not reach held event receipt")
			}
			require.EqualValues(t, 2, f.h.statsCollector.GetCaptured())
			cancel()
			require.ErrorIs(t, finiteHunterResult(t, done), context.Canceled)
			require.EqualValues(t, 2, f.h.statsCollector.GetCaptured())
			require.EqualValues(t, 1, f.registrations.Load())
		})
	}
}
