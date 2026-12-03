package source

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func finitePayloadPacket(size int) capture.PacketInfo {
	return capture.PacketInfo{Packet: gopacket.NewPacket(make([]byte, size), layers.LayerTypeEthernet, gopacket.NoCopy)}
}

func TestFiniteRawGateOwnsOnlyAdmittedHolder(t *testing.T) {
	pool := payloadbudget.New(8)
	prior, err := pool.TryAcquire(nil, make([]byte, 8))
	require.NoError(t, err)
	flush := make(chan struct{})
	gate := newFiniteRawPayloadGate(pool, func() { close(flush) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- gate.acquire(ctx, finitePayloadPacket(8)) }()
	<-flush
	arrays, changed := gate.snapshot()
	require.Empty(t, arrays, "waiting caller bytes must not masquerade as admitted raw storage")
	prior.Release()
	require.NoError(t, <-done)
	select {
	case <-changed:
	default:
		t.Fatal("holder admission was not signaled")
	}
	arrays, _ = gate.snapshot()
	bytes, err := payloadbudget.UnionBytes(arrays...)
	require.NoError(t, err)
	require.EqualValues(t, 8, bytes)
	require.EqualValues(t, 8, pool.Snapshot().Bytes)
	gate.release()
	gate.release()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestFiniteRawGateCancellationDoesNotStrandPermit(t *testing.T) {
	pool := payloadbudget.New(8)
	gate := newFiniteRawPayloadGate(pool, nil)
	require.NoError(t, gate.acquire(context.Background(), finitePayloadPacket(8)))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, gate.acquire(ctx, finitePayloadPacket(1)), context.Canceled)
	gate.release()
	require.NoError(t, gate.acquire(context.Background(), finitePayloadPacket(1)))
	gate.release()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestFiniteRawGateRetriesFlushAfterDelayedCollectorAppend(t *testing.T) {
	pool := payloadbudget.New(8)
	prior, err := pool.TryAcquire(nil, make([]byte, 8))
	require.NoError(t, err)
	firstFlush := make(chan struct{})
	flushes := 0
	gate := newFiniteRawPayloadGate(pool, func() {
		flushes++
		if flushes == 1 {
			close(firstFlush)
		} else {
			prior.Release()
		}
	})
	done := make(chan error, 1)
	go func() { done <- gate.acquire(context.Background(), finitePayloadPacket(8)) }()
	<-firstFlush
	// The competing product was reserved before the first flush, but becomes
	// visible to the collector only now. It must not require the batch timer.
	gate.notify()
	require.NoError(t, <-done)
	require.GreaterOrEqual(t, flushes, 2)
	gate.release()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestFiniteDerivedWaitRechecksNewRawHolder(t *testing.T) {
	s := payloadSource(t, 8)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s.ctx = ctx
	backing := make([]byte, 8)
	prior, err := s.forwardingPayloadPool.TryAcquire(nil, backing)
	require.NoError(t, err)
	defer prior.Release()
	done := make(chan error, 1)
	go func() { done <- s.waitFiniteForwardingPayload(&pipeline.PacketEnvelope{Data: make([]byte, 4)}) }()
	// Admission aliases existing storage, so no pool release notification is
	// generated. The new holder notification must force a coexistence recheck.
	info := capture.PacketInfo{Packet: gopacket.NewPacket(backing, layers.LayerTypeEthernet, gopacket.NoCopy)}
	require.NoError(t, s.finitePayload.acquire(ctx, info))
	defer s.finitePayload.release()
	require.ErrorIs(t, <-done, ErrFinitePayloadCoexistence)
}

func TestFiniteMetadataCannotWaitOnItsOwnRawHolder(t *testing.T) {
	s := payloadSource(t, 10)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	s.ctx = ctx
	raw := finitePayloadPacket(8)
	require.NoError(t, s.finitePayload.acquire(ctx, raw))
	defer s.finitePayload.release()
	envelope := &pipeline.PacketEnvelope{Data: raw.Packet.Data()[:4], Metadata: &pipeline.Metadata{Payload: make([]byte, 3)}}
	require.ErrorIs(t, s.waitFiniteForwardingPayload(envelope), ErrFinitePayloadCoexistence, "raw8 plus independent metadata3 cannot release itself through backpressure")
	require.NoError(t, ctx.Err(), "impossible coexistence must fail before cancellation is needed")
	require.EqualValues(t, 8, s.ForwardingPayloadSnapshot().Bytes, "refusal cannot partially reserve metadata")
}

func TestFiniteTCPOriginalsCoexistWithTheirRawOwnedBacking(t *testing.T) {
	for _, limit := range []uint64{10, 11} {
		s := payloadSource(t, limit)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		s.ctx = ctx
		raw := finitePayloadPacket(8)
		require.NoError(t, s.finitePayload.acquire(ctx, raw))
		defer s.finitePayload.release()
		ci := gopacket.CaptureInfo{CaptureLength: 3, Length: 3}
		original, err := packetview.NewOriginalRecord(make([]byte, 3), layers.LinkTypeEthernet, ci, packetview.Recipe{Version: packetview.Version})
		require.NoError(t, err)
		envelope := &pipeline.PacketEnvelope{Data: raw.Packet.Data()[:4], TCPOriginals: []*packetview.OriginalRecord{original}}
		defer envelope.ReleaseForwardingPayload()
		needed, err := s.finiteForwardingRequirement(envelope, 0)
		require.NoError(t, err)
		require.EqualValues(t, 11, needed)
		err = s.waitFiniteForwardingPayload(envelope)
		if limit == 10 {
			require.ErrorIs(t, err, ErrFinitePayloadCoexistence)
			require.EqualValues(t, 8, s.ForwardingPayloadSnapshot().Bytes)
		} else {
			require.NoError(t, err)
			require.EqualValues(t, 11, s.ForwardingPayloadSnapshot().Bytes)
		}
		require.NoError(t, ctx.Err())
		envelope.ReleaseForwardingPayload()
		s.finitePayload.release()
		cancel()
		require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
	}
}

func TestFiniteMetadataAliasDoesNotInventCoexistenceFailure(t *testing.T) {
	s := payloadSource(t, 8)
	raw := finitePayloadPacket(8)
	require.NoError(t, s.finitePayload.acquire(t.Context(), raw))
	envelope := &pipeline.PacketEnvelope{Data: raw.Packet.Data()[:4], Metadata: &pipeline.Metadata{Payload: raw.Packet.Data()[2:6]}}
	require.NoError(t, s.waitFiniteForwardingPayload(envelope))
	require.EqualValues(t, 8, s.ForwardingPayloadSnapshot().Bytes)
	s.finitePayload.release()
	require.EqualValues(t, 8, s.ForwardingPayloadSnapshot().Bytes, "metadata alias preserves the existing canonical raw extent until consumer release")
	envelope.ReleaseForwardingPayload()
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
}

func TestLocalFiniteFragmentGroupChargedOnceAcrossHandoff(t *testing.T) {
	info := finitePayloadPacket(8)
	var err error
	info.FragmentOriginals, err = packetview.NewFragmentOriginals([]packetview.FragmentRecord{
		{Data: []byte{1, 2}, Capture: gopacket.CaptureInfo{CaptureLength: 2, Length: 7}, PhysicalOrdinal: 7},
		{Data: []byte{3, 4}, Capture: gopacket.CaptureInfo{CaptureLength: 2, Length: 9}, PhysicalOrdinal: 9},
	})
	require.NoError(t, err)
	required := uint64(len(info.Packet.Data()) + len(info.FragmentOriginals.Data()))
	small := payloadSource(t, required-1)
	require.ErrorIs(t, small.finitePayload.acquire(t.Context(), info), payloadbudget.ErrTooLarge)
	require.Zero(t, small.ForwardingPayloadSnapshot().Bytes)
	source := payloadSource(t, required)
	require.NoError(t, source.finitePayload.acquire(t.Context(), info))
	env := captureadapter.FromPacketInfo(info, pipeline.SourcePCAPReplay)
	require.Same(t, info.FragmentOriginals, captureadapter.ToPacketInfo(env).FragmentOriginalRecords())
	require.NoError(t, source.waitFiniteForwardingPayload(env))
	require.Equal(t, required, source.ForwardingPayloadSnapshot().Bytes)
	source.finitePayload.release()
	require.Equal(t, required, source.ForwardingPayloadSnapshot().Bytes)
	env.ReleaseForwardingPayload()
	require.Zero(t, source.ForwardingPayloadSnapshot().Bytes)
}

func TestFiniteForwardingProofCoexistsWithAliasedRawHolder(t *testing.T) {
	proof := &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet{"current": {1}}}
	raw := finitePayloadPacket(8)
	signed := []byte{1, 2, 3}
	needed := uint64(len(raw.Packet.Data())+len(signed)) + proof.RetainedBytes()
	for _, limit := range []uint64{needed - 1, needed} {
		s := payloadSource(t, limit)
		require.NoError(t, s.finitePayload.acquire(t.Context(), raw))
		env := &pipeline.PacketEnvelope{Data: raw.Packet.Data()[:4], LocalSelection: proof}
		env.BorrowCaptureSelectionProof(signed)
		actual, err := s.finiteForwardingRequirement(env, 0)
		require.NoError(t, err)
		require.Equal(t, needed, actual)
		err = s.waitFiniteForwardingPayload(env)
		if limit < needed {
			require.ErrorIs(t, err, ErrFinitePayloadCoexistence)
			require.EqualValues(t, len(raw.Packet.Data()), s.ForwardingPayloadSnapshot().Bytes)
		} else {
			require.NoError(t, err)
			require.Equal(t, needed, s.ForwardingPayloadSnapshot().Bytes)
		}
		env.ReleaseForwardingPayload()
		s.finitePayload.release()
		require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
	}
}
