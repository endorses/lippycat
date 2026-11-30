//go:build hunter || all

package packetforwarding

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func sealRawFixture(t *testing.T, f *rawProgressFixture) {
	t.Helper()
	f.stream.retirementVersion = packetreceipt.SessionRetirementVersion
	state := f.spool.Status()
	require.NoError(t, f.spool.SealForRetirement(t.Context(), state.Identity, state.LastSequence))
}

func retiredRawReceipt(t *testing.T, f *rawProgressFixture) *data.RawPacketReceipt {
	t.Helper()
	r := &data.RawPacketReceipt{Identity: proto.Clone(f.stream.identity).(*data.RawPacketIdentity), Retired: true, SessionRetirementVersion: packetreceipt.SessionRetirementVersion}
	require.NoError(t, f.signer.Sign(r))
	return r
}

func TestRawRetirementBypassesPauseAndParksAfterSignedConfirmation(t *testing.T) {
	f := newRawProgressFixture(t, packetspool.DropNew, nil, 0)
	counters, err := NewDeliveryCounters(f.spool)
	require.NoError(t, err)
	f.stream.counters = counters
	sealRawFixture(t, f)
	_, before := counters.SnapshotWithSpool()
	var admissions atomic.Int32
	cancel, done := runRawProgress(t, f, func(context.Context) error { admissions.Add(1); return nil })
	message := f.next(t)
	require.True(t, message.RetireSession)
	require.Zero(t, message.SessionRetirementVersion, "retirement cannot renegotiate readiness")
	require.Nil(t, message.Batch)
	require.Empty(t, message.Losses)
	require.False(t, f.spool.Status().RetirementConfirmed)
	receipt := retiredRawReceipt(t, f)
	require.NoError(t, f.receive(receipt))
	require.True(t, f.spool.Status().RetirementConfirmed)
	_, after := counters.SnapshotWithSpool()
	require.True(t, proto.Equal(before, after), "retirement is not packet/loss delivery telemetry")
	// Both exact and freshly signed canonical retries are idempotent.
	require.NoError(t, f.receive(receipt))
	require.NoError(t, f.receive(retiredRawReceipt(t, f)))
	_, after = counters.SnapshotWithSpool()
	require.True(t, proto.Equal(before, after))
	require.Zero(t, admissions.Load())
	select {
	case result := <-done:
		t.Fatalf("confirmed sender must park until owner cancellation: %+v", result)
	default:
	}
	require.Empty(t, f.wire.sent)
	cancel()
	require.ErrorIs(t, awaitRawProgress(t, done).err, context.Canceled)
}

func TestRawRetirementDrainsExactLossAndPayloadBeforeControl(t *testing.T) {
	f := newRawProgressFixture(t, packetspool.DropNew, nil, 0)
	f.enqueue(t, 1)
	f.enqueue(t, 2) // Exact drop-new loss remains deliverable after sealing.
	sealRawFixture(t, f)
	entered, resume := make(chan struct{}, 1), make(chan struct{})
	_, done := runRawProgress(t, f, func(ctx context.Context) error {
		select {
		case entered <- struct{}{}:
		default:
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-resume:
			return nil
		}
	})
	loss := f.next(t)
	require.False(t, loss.RetireSession)
	require.Equal(t, uint64(2), loss.Losses[0].First)
	require.NoError(t, f.receive(f.receipt(t, loss)))
	<-entered
	require.Empty(t, f.wire.sent, "paused data must not be skipped to retire")
	require.False(t, f.spool.Status().RetirementConfirmed)
	close(resume)
	batch := f.next(t)
	require.NotNil(t, batch.Batch)
	require.NoError(t, f.receive(f.receipt(t, batch)))
	require.NoError(t, awaitRawProgress(t, done).err)
	cancel, retired := runRawProgress(t, f, func(context.Context) error { t.Error("retirement consumed data admission"); return nil })
	require.True(t, f.next(t).RetireSession)
	require.NoError(t, f.receive(retiredRawReceipt(t, f)))
	cancel()
	require.ErrorIs(t, awaitRawProgress(t, retired).err, context.Canceled)
}

func TestRawRetirementInvalidReceiptsPreserveAllState(t *testing.T) {
	for _, variant := range []string{"unsolicited", "legacy", "foreign", "epoch", "signature", "shape", "flow", "ack", "renegotiation"} {
		t.Run(variant, func(t *testing.T) {
			f := newRawProgressFixture(t, packetspool.DropNew, nil, 0)
			sealRawFixture(t, f)
			f.stream.retirementExpected = variant != "unsolicited"
			r := retiredRawReceipt(t, f)
			control := &data.ReliablePacketControl{ProtocolVersion: 1, Identity: f.stream.identity, Receipt: r, Control: &data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME}}
			switch variant {
			case "legacy":
				r.SessionRetirementVersion = 0
				require.NoError(t, f.signer.Sign(r))
			case "foreign":
				r.Identity.DestinationId = "other"
				require.NoError(t, f.signer.Sign(r))
			case "epoch":
				r.Identity.CaptureEpoch = "other"
				require.NoError(t, f.signer.Sign(r))
			case "signature":
				r.Signature[0] ^= 1
			case "shape":
				r.Sequence = 1
			case "flow":
				control.Control.FlowControl = data.FlowControl(99)
			case "ack":
				control.Control.AckSequence = 1
			case "renegotiation":
				control.SessionRetirementVersion = 1
			}
			before := f.spool.Status()
			f.wire.control <- control
			_, err := f.stream.Recv()
			require.Error(t, err)
			require.Equal(t, before, f.spool.Status())
			require.Equal(t, variant != "unsolicited", f.stream.retirementExpected)
			require.False(t, f.stream.retired)
			require.Nil(t, f.stream.lastRetirementReceipt)
			require.Zero(t, f.stream.acked)
			require.Zero(t, f.stream.lossAcked)
			require.Equal(t, data.FlowControl_FLOW_PAUSE, f.stream.flow)
			require.Empty(t, f.stream.changed)
		})
	}
}

func TestRawRetirementTimeoutRetriesSameSealedIdentity(t *testing.T) {
	f := newRawProgressFixture(t, packetspool.DropNew, nil, 0)
	sealRawFixture(t, f)
	state := f.spool.Status()
	err := f.stream.sendRetirement(t.Context(), time.Millisecond, state)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	first := f.next(t)
	require.False(t, f.spool.Status().RetirementConfirmed)
	f.stream.retirementExpected = false // replacement stream starts without an offer
	cancel, done := runRawProgress(t, f, func(context.Context) error { t.Error("retirement paced"); return nil })
	second := f.next(t)
	require.True(t, proto.Equal(first, second))
	require.Error(t, f.stream.Send(&data.PacketBatch{HunterId: f.stream.identity.SourceId, ProducerSessionId: f.stream.identity.ProducerSessionId, CaptureEpoch: f.stream.identity.CaptureEpoch, Sequence: 1}), "ordinary data is refused once retirement is offered")
	require.NoError(t, f.receive(retiredRawReceipt(t, f)))
	cancel()
	require.ErrorIs(t, awaitRawProgress(t, done).err, context.Canceled)
	// A cached retired receipt cannot complete a later epoch.
	old := retiredRawReceipt(t, f)
	require.NoError(t, f.spool.RotateCaptureEpoch(t.Context(), "next-epoch"))
	require.Error(t, f.receive(old))
}

func TestRawRetirementReadinessRequiresSelectionBeforePublication(t *testing.T) {
	for _, source := range []pipeline.SourceKind{pipeline.SourceLiveCapture, pipeline.SourcePCAPReplay} {
		f := newRawProgressFixture(t, packetspool.DropNew, nil, 0)
		wire := &captureSourceClient{}
		s, err := OpenWithSource(t.Context(), captureSourceConnection{stream: wire}, f.spool, f.stream.verifier, source)
		require.NoError(t, err)
		t.Cleanup(s.cancel)
		require.NoError(t, s.Send(&data.PacketBatch{}))
		want := uint32(0)
		if source == pipeline.SourcePCAPReplay {
			want = packetreceipt.SessionRetirementVersion
		}
		require.Equal(t, want, wire.messages[0].SessionRetirementVersion)
		legacy := &rawControlStream{control: &data.ReliablePacketControl{ProtocolVersion: 1, Identity: s.identity, Control: &data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME}}}
		s.ReliablePacketService_StreamReliablePacketsClient = legacy
		_, err = s.Recv()
		if want == 0 {
			require.NoError(t, err)
			require.True(t, s.ready)
		} else {
			require.ErrorIs(t, err, ErrRetirementUnsupported)
			require.False(t, s.ready)
			require.Zero(t, s.retirementVersion)
			legacy.control.SessionRetirementVersion = want
			legacy.control.PacketViewProfile = 1
			legacy.control.OfflineProvenanceVersion = 1
			_, err = s.Recv()
			require.NoError(t, err)
			require.True(t, s.ready)
		}
	}
}

func TestRawRetirementRecoveredLiveSourceOffersRequiredContract(t *testing.T) {
	f := newRawProgressFixture(t, packetspool.DropNew, nil, 0)
	sealRawFixture(t, f)
	wire := &captureSourceClient{}
	s, err := OpenWithSource(t.Context(), captureSourceConnection{stream: wire}, f.spool, f.stream.verifier, pipeline.SourceLiveCapture)
	require.NoError(t, err)
	t.Cleanup(s.cancel)
	require.NoError(t, s.Send(&data.PacketBatch{}))
	require.Equal(t, packetreceipt.SessionRetirementVersion, wire.messages[0].SessionRetirementVersion)
	// An ordinary unsealed live session cannot be silently upgraded by its peer.
	fresh := newRawProgressFixture(t, packetspool.DropNew, nil, 0)
	fresh.stream.ready = false
	fresh.wire.control <- &data.ReliablePacketControl{ProtocolVersion: 1, Identity: fresh.stream.identity, SessionRetirementVersion: packetreceipt.SessionRetirementVersion, Control: &data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME}}
	_, err = fresh.stream.Recv()
	require.Error(t, err)
	require.False(t, fresh.stream.ready)
	require.Equal(t, data.FlowControl_FLOW_PAUSE, fresh.stream.flow)
}
