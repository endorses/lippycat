//go:build hunter || all

package forwarding

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

type revalidationFilter struct{ current atomic.Bool }

type unsupportedRevalidationFilter struct{}

func (*unsupportedRevalidationFilter) MatchPacket(gopacket.Packet) bool { return true }
func (*unsupportedRevalidationFilter) MatchPacketWithIDs(gopacket.Packet) (bool, []string) {
	return true, nil
}

func (*revalidationFilter) MatchPacket(gopacket.Packet) bool { panic("no queued rematch") }
func (*revalidationFilter) MatchPacketWithIDs(gopacket.Packet) (bool, []string) {
	panic("no queued rematch")
}
func (f *revalidationFilter) CurrentLocalSelection(proof *pipeline.LocalSelectionProof) (bool, []string, []string) {
	var ids []string
	if proof != nil {
		if proof.Direct["withdrawn"] == ([32]byte{1}) && f.current.Load() {
			ids = append(ids, "withdrawn")
		}
		if proof.Direct["surviving"] == ([32]byte{2}) {
			ids = append(ids, "surviving")
		}
	}
	return len(ids) != 0, ids, nil
}

func selectedRevalidationPacket() *pipeline.PacketEnvelope {
	return &pipeline.PacketEnvelope{Data: []byte{1}, LocalSelection: &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet{"withdrawn": {1}}}}
}

func TestOrdinaryRemoteMediaEvidenceCannotBypassAuthorityValidation(t *testing.T) {
	for _, protected := range []bool{false, true} {
		t.Run(map[bool]string{false: "missing resolver", true: "protected capture"}[protected], func(t *testing.T) {
			collector := hunterstats.New()
			config := Config{BatchSize: 8, RequireCaptureProvenance: protected,
				CaptureAllowed:           func(time.Time) bool { return true },
				ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return true },
				BatchSink: func(*pipeline.PacketBatch) error {
					t.Fatal("ordinary token admitted without its authority owner")
					return nil
				},
			}
			if protected {
				config.ValidateRemoteMedia = func(*pipeline.PacketEnvelope, [32]byte) ([]string, bool) {
					t.Fatal("protected capture cannot interpret an ordinary remote media token")
					return nil, false
				}
			}
			manager := New(config, collector, nil, t.Context(), nil)
			t.Cleanup(func() { require.NoError(t, manager.Close()) })
			envelope := &pipeline.PacketEnvelope{Data: []byte{1}, Source: pipeline.SourceProvenance{CapturePolicyGeneration: manager.captureGeneration},
				LocalSelection: &pipeline.LocalSelectionProof{RemoteMedia: [32]byte{1}}, MatchedFilterIDs: []string{"remote"}}
			_, err := manager.AddObservedPacket(envelope)
			require.ErrorIs(t, err, ErrCaptureProvenance)
			manager.SendBatch()
			require.EqualValues(t, 1, collector.GetDropped())
		})
	}
}

func TestQueuedSealRevalidationCountsOnlyClassifiedRefusalOnce(t *testing.T) {
	for _, outcome := range []string{"callback", "continuing association callback", "ordinary proof", "opaque ordinary proof", "malformed callback", "artifact callback", "opaque callback", "remote callback", "mixed remote callback", "radius callback", "authority validator", "remote validator", "mixed remote validator", "source policy", "unsupported matcher", "legacy missing proof", "partial survives", "initial refusal", "close", "sink failure"} {
		t.Run(outcome, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			collector := hunterstats.New()
			var releases, handoffs atomic.Int32
			current := true
			filter := &revalidationFilter{}
			filter.current.Store(true)
			var sealed *pipeline.PacketBatch
			m := New(Config{HunterID: "hunter", BatchSize: 10, DeferAdmission: true, BatchSink: func(batch *pipeline.PacketBatch) error {
				handoffs.Add(1)
				sealed = batch
				require.EqualValues(t, 1, releases.Load())
				if outcome == "sink failure" {
					return errors.New("sink unavailable")
				}
				return nil
			}}, collector, nil, ctx, nil)
			t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
			envelope := packet()
			envelope.ReleaseCaptureSelection = func() { releases.Add(1) }
			want := uint64(0)
			switch outcome {
			case "callback", "initial refusal", "malformed callback", "opaque callback":
				envelope.CurrentCaptureSelection = func() bool { return current }
				envelope.SelectionRevalidationOpaque = outcome == "opaque callback"
			case "continuing association callback":
				envelope.CurrentCaptureAssociation = func() bool { return current }
			case "ordinary proof", "partial survives", "opaque ordinary proof":
				m.SetApplicationFilter(filter)
				envelope.LocalSelection = selectedRevalidationPacket().LocalSelection
				envelope.SelectionRevalidationOpaque = outcome == "opaque ordinary proof"
				if outcome == "partial survives" {
					envelope.LocalSelection.Direct["surviving"] = [32]byte{2}
				}
			case "authority validator":
				envelope.CaptureSelectionProof = []byte("signed artifact")
				m.config.ValidateCaptureSelection = func(*pipeline.PacketEnvelope) bool { return current }
			case "artifact callback":
				envelope.CaptureSelectionProof = []byte("signed artifact")
				m.config.ValidateCaptureSelection = func(*pipeline.PacketEnvelope) bool { return true }
				envelope.CurrentCaptureSelection = func() bool { return current }
			case "remote callback", "mixed remote callback":
				m.SetApplicationFilter(filter)
				envelope.LocalSelection = &pipeline.LocalSelectionProof{RemoteSignalling: &pipeline.RemoteSignallingSelection{CallID: "remote-call", Session: 1, Generation: 2}}
				if outcome == "mixed remote callback" {
					envelope.LocalSelection.Direct = selectedRevalidationPacket().LocalSelection.Direct
				}
				m.config.ValidateRemoteSignalling = func(*pipeline.PacketEnvelope, *pipeline.RemoteSignallingSelection) bool { return current }
				envelope.CurrentCaptureSelection = func() bool { return current }
			case "radius callback":
				envelope.RADIUS = &radius.Observation{}
				envelope.CurrentCaptureSelection = func() bool { return current }
			case "legacy missing proof":
				m.SetApplicationFilter(filter)
			case "remote validator", "mixed remote validator":
				m.SetApplicationFilter(filter)
				envelope.LocalSelection = &pipeline.LocalSelectionProof{RemoteSignalling: &pipeline.RemoteSignallingSelection{}}
				if outcome == "mixed remote validator" {
					envelope.LocalSelection.Direct = selectedRevalidationPacket().LocalSelection.Direct
				}
				m.config.ValidateRemoteSignalling = func(*pipeline.PacketEnvelope, *pipeline.RemoteSignallingSelection) bool { return current }
			case "source policy":
				m.SetApplicationFilter(filter)
				m.config.SignallingSelectionToken = [32]byte{3}
				envelope.LocalSelection = &pipeline.LocalSelectionProof{SourcePolicy: [32]byte{3}}
			case "unsupported matcher":
				m.SetApplicationFilter(&unsupportedRevalidationFilter{})
				envelope.LocalSelection = selectedRevalidationPacket().LocalSelection
			}
			if outcome == "initial refusal" {
				current = false
			}
			if outcome == "legacy missing proof" || outcome == "unsupported matcher" {
				m.AddPacketToBatch(envelope) // Existing legacy queue lacks typed local evidence.
			} else {
				_, err := m.AddObservedPacket(envelope)
				if outcome == "initial refusal" {
					require.ErrorIs(t, err, ErrCaptureProvenance)
				} else {
					require.NoError(t, err)
				}
			}
			current = false
			filter.current.Store(false)
			if outcome == "source policy" {
				m.config.SignallingSelectionToken = [32]byte{4}
			}
			if outcome == "malformed callback" {
				// A captured callback refusing this malformed artifact is not a
				// deliberate-selection classification. No authority callback runs.
				envelope.LearnedCaptureEvidence = learnedPacket().LearnedCaptureEvidence
				envelope.LearnedCaptureEvidence.Version = 0
			}
			if outcome == "callback" || outcome == "continuing association callback" || outcome == "ordinary proof" {
				want = 1
			}
			if outcome == "close" {
				require.NoError(t, m.Close())
			} else {
				m.SendBatch()
			}
			m.SendBatch()
			envelope.ReleaseLocalSelection()
			require.EqualValues(t, 1, releases.Load())
			heartbeat := collector.ToProto(0)
			require.NotNil(t, heartbeat.SelectionRevalidationRejectedPacketProducts)
			require.Equal(t, want, heartbeat.GetSelectionRevalidationRejectedPacketProducts())
			wantBoundary := uint64(1)
			if want != 0 || outcome == "partial survives" || outcome == "sink failure" || outcome == "initial refusal" || outcome == "close" {
				wantBoundary = 0
			}
			require.NotNil(t, heartbeat.QueuedBoundaryRefusedPacketProducts)
			require.Equal(t, wantBoundary, heartbeat.GetQueuedBoundaryRefusedPacketProducts())
			if outcome == "partial survives" || outcome == "sink failure" {
				require.EqualValues(t, 1, handoffs.Load())
				require.True(t, sealed.Stats.SelectionRevalidationRejectedPacketProductsKnown)
				require.Zero(t, sealed.Stats.SelectionRevalidationRejectedPacketProducts)
				if outcome == "partial survives" {
					require.Equal(t, []string{"surviving"}, sealed.Packets[0].MatchedFilterIDs)
				}
			} else {
				require.Zero(t, handoffs.Load())
			}
			if want != 0 {
				require.Equal(t, want, heartbeat.PacketsDropped)
			}
			if outcome == "opaque callback" || outcome == "opaque ordinary proof" {
				require.EqualValues(t, 1, heartbeat.PacketsDropped, "opaque marker suppresses classification, never refusal or legacy accounting")
			}
		})
	}
}

type revalidationReportStream struct {
	recordingStream
	batches chan *data.PacketBatch
}

func (s *revalidationReportStream) Send(batch *data.PacketBatch) error {
	s.batches <- batch
	return s.recordingStream.Send(batch)
}

func TestQueuedSenderRevalidationNoRPCAndNextBatchMatchesHeartbeat(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	collector := hunterstats.New()
	queue := make(chan *pipeline.PacketBatch, 2)
	filter := &revalidationFilter{}
	filter.current.Store(true)
	m := New(Config{BatchSize: 1, DeferAdmission: true}, collector, nil, ctx, queue)
	m.SetApplicationFilter(filter)
	t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
	var released atomic.Int32
	first := selectedRevalidationPacket()
	first.ReleaseCaptureSelection = func() { released.Add(1) }
	_, err := m.AddObservedPacket(first)
	require.NoError(t, err)
	m.SendBatch()
	require.Len(t, queue, 1)
	require.EqualValues(t, 1, released.Load(), "reservation ends at sealing, typed proof survives into the queue")
	filter.current.Store(false)
	stream := &revalidationReportStream{recordingStream: recordingStream{ctx: ctx, sent: make(chan struct{}, 1)}, batches: make(chan *data.PacketBatch, 2)}
	m.SetStream(stream)
	m.ReleaseAdmission()
	require.Eventually(t, func() bool { return collector.GetSelectionRevalidationRejectedPacketProducts() == 1 }, time.Second, time.Millisecond)
	require.Empty(t, stream.batches, "terminal queued selection refusal cannot hand off or call Send")
	require.Zero(t, collector.GetForwarded())
	filter.current.Store(true)
	_, err = m.AddObservedPacket(selectedRevalidationPacket())
	require.NoError(t, err)
	m.SendBatch()
	select {
	case batch := <-stream.batches:
		require.NotNil(t, batch.Stats.SelectionRevalidationRejectedPacketProducts)
		heartbeat := collector.ToProto(0)
		require.Equal(t, heartbeat.GetSelectionRevalidationRejectedPacketProducts(), batch.Stats.GetSelectionRevalidationRejectedPacketProducts())
		require.Equal(t, heartbeat.CounterEpoch, batch.Stats.CounterEpoch)
		require.Equal(t, heartbeat.GetCountersSaturated(), batch.Stats.GetCountersSaturated())
		require.Len(t, batch.Packets, 1)
	case <-ctx.Done():
		t.Fatal("surviving next batch was not sent")
	}
	cancel()
	m.Wait()
	require.EqualValues(t, 1, released.Load())
	require.EqualValues(t, 1, collector.GetDropped())
	require.EqualValues(t, 1, collector.GetForwarded())
}

func TestLegacyCollectorDoesNotClaimSelectionRevalidationMeasurement(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var sealed *pipeline.PacketBatch
	m := New(Config{BatchSize: 2, BatchSink: func(batch *pipeline.PacketBatch) error { sealed = batch; return nil }}, &flowStats{}, nil, ctx, nil)
	defer func() { require.NoError(t, m.Close()) }()
	m.AddPacketToBatch(packet())
	m.SendBatch()
	require.NotNil(t, sealed)
	require.False(t, sealed.Stats.SelectionRevalidationRejectedPacketProductsKnown)
}

func TestSelectionRevalidationSaturatedSnapshotMatchesHeartbeatAtSeal(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	collector := hunterstats.New()
	collector.RecordSelectionRevalidationRejectedPacketProducts(^uint64(0))
	collector.RecordSelectionRevalidationRejectedPacketProducts(1)
	var sealed *pipeline.PacketBatch
	m := New(Config{BatchSize: 2, BatchSink: func(batch *pipeline.PacketBatch) error { sealed = batch; return nil }}, collector, nil, ctx, nil)
	defer func() { require.NoError(t, m.Close()) }()
	current := true
	_, err := m.AddObservedPacket(&pipeline.PacketEnvelope{CurrentCaptureSelection: func() bool { return current }})
	require.NoError(t, err)
	m.AddPacketToBatch(packet())
	current = false
	m.SendBatch()
	require.NotNil(t, sealed)
	require.Len(t, sealed.Packets, 1, "one refused product cannot suppress its surviving batch peer")
	heartbeat := collector.ToProto(0)
	require.True(t, sealed.Stats.SelectionRevalidationRejectedPacketProductsKnown)
	require.Equal(t, ^uint64(0), sealed.Stats.SelectionRevalidationRejectedPacketProducts)
	require.Equal(t, heartbeat.GetSelectionRevalidationRejectedPacketProducts(), sealed.Stats.SelectionRevalidationRejectedPacketProducts)
	require.Equal(t, heartbeat.PacketsDropped, sealed.Stats.Dropped)
	require.Equal(t, heartbeat.CounterEpoch, sealed.Stats.CounterEpoch)
	require.True(t, sealed.Stats.CountersSaturatedKnown)
	require.True(t, sealed.Stats.CountersSaturated)
}
