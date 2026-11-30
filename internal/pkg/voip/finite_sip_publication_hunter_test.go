//go:build hunter || all

package voip

import (
	"bytes"
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type detachedSIPTestContextKey struct{}

type detachedSIPTestForwarder struct {
	recordingHunterForwarder
	output        chan exactReplayForwardRecord
	guarded       atomic.Bool
	boundaryCalls atomic.Int64
	beforeForward func(context.Context) error
	originals     chan func()
}

func (f *detachedSIPTestForwarder) WithObservedCaptureBoundary(_ uint64, apply func() bool) bool {
	f.boundaryCalls.Add(1)
	f.guarded.Store(true)
	defer f.guarded.Store(false)
	return apply()
}

func (f *detachedSIPTestForwarder) ForwardPacketInfoWithSelectionChecksContext(ctx context.Context, info capture.PacketInfo, metadata *data.PacketMetadata, direct, inherited []string, proof []byte, _, current func() bool, _ *pipeline.LocalSelectionProof, release func()) error {
	if release != nil {
		defer release()
	}
	if ctx.Value(detachedSIPTestContextKey{}) != "ordered file holder" {
		return fmt.Errorf("missing detached observation context")
	}
	if f.guarded.Load() {
		return fmt.Errorf("publication entered inside the capture boundary")
	}
	if f.beforeForward != nil {
		if err := f.beforeForward(ctx); err != nil {
			return err
		}
	}
	f.output <- exactReplayForwardRecord{info: info, metadata: metadata, direct: direct, inherited: inherited, proof: proof, current: current}
	return nil
}

func (f *detachedSIPTestForwarder) ForwardPacketInfoWithTCPOriginalsContext(ctx context.Context, info capture.PacketInfo, metadata *data.PacketMetadata, direct, inherited []string, proof []byte, association, current func() bool, local *pipeline.LocalSelectionProof, release, releaseOriginals func()) error {
	if local == nil || len(local.Direct) == 0 || f.originals == nil {
		if release != nil {
			release()
		}
		releaseOriginals()
		return fmt.Errorf("missing independent TCP original ownership")
	}
	if err := f.ForwardPacketInfoWithSelectionChecksContext(ctx, info, metadata, direct, inherited, proof, association, current, local, release); err != nil {
		releaseOriginals()
		return err
	}
	f.originals <- releaseOriginals
	return nil
}

type detachedTCPOriginalFilter struct{ hunterIdentityFilter }

func (f *detachedTCPOriginalFilter) MatchPacketWithSelectionProof(packet gopacket.Packet) (bool, []string, capturepolicy.FilterSelectionProof) {
	matched, ids := f.MatchPacketWithIDs(packet)
	if !matched {
		return false, nil, nil
	}
	return true, ids, capturepolicy.FilterSelectionProof{"retained-sip": {1}}
}

func (f *detachedTCPOriginalFilter) CurrentSelection(proof capturepolicy.FilterSelectionProof) (bool, []string) {
	if proof["retained-sip"] == ([32]byte{1}) {
		return true, []string{"retained-sip"}
	}
	return false, nil
}

func newDetachedSIPFixture(t *testing.T, ctx context.Context, forwarder *detachedSIPTestForwarder) (*VoIPPacketProcessor, *pipeline.ReassemblyEngine) {
	t.Helper()
	buffers := NewBufferManager(time.Minute, 10)
	t.Cleanup(buffers.Close)
	tracker := TestCallTracker(t)
	voip := NewVoIPPacketProcessorWithContext(ctx, tracker, forwarder, buffers)
	t.Cleanup(voip.Close)
	listener := NewHunterForwardHandlerWithContext(ctx, tracker, forwarder, buffers)
	voip.SetTCPHandler(listener)
	config := WithSIPRetention(*GetConfig())
	require.NoError(t, voip.SetSIPRetention(config.SIPRetention))
	voip.SetApplicationFilter(&hunterIdentityFilter{needle: "finite-sip", ids: []string{"retained-sip"}})
	require.NoError(t, voip.SetCapturePolicies(CapturePolicies{Signalling: SignallingAll, Media: MediaLocal}, nil))
	engine := pipeline.NewReassemblyEngine(NewReplaySipStreamFactoryWithSourceCallActive(ctx, listener, config, nil), pipeline.DefaultReassemblyConfig())
	voip.SetAssembler(engine)
	voip.SetFiniteSIPPublication(true)
	return voip, engine
}

func detachedSIPOptions(id string) []byte {
	return []byte("OPTIONS sip:b@example.test SIP/2.0\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: " + id + "\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n")
}

func TestFiniteNativeSIPKeepsTCPOriginalsChargedThroughForwarding(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	forwarder := &detachedSIPTestForwarder{output: make(chan exactReplayForwardRecord, 2), originals: make(chan func(), 1)}
	voip, engine := newDetachedSIPFixture(t, ctx, forwarder)
	voip.SetPreserveTCPOriginals(true)
	voip.SetApplicationFilter(&detachedTCPOriginalFilter{hunterIdentityFilter{needle: "finite-sip", ids: []string{"retained-sip"}}})
	drainCtx := context.WithValue(ctx, detachedSIPTestContextKey{}, "ordered file holder")
	defer func() { require.NoError(t, voip.JoinFiniteTCPPublication(drainCtx, engine.Close)) }()

	raw := detachedSIPOptions("finite-sip-original")
	const seq, split = 100, 31
	syn := tcpOriginalTestPacket(t, 0, seq-1, true, nil)
	tail := tcpOriginalTestPacket(t, 1, seq+split, false, raw[split:])
	head := tcpOriginalTestPacket(t, 2, seq, false, raw[:split])
	for _, packet := range []capture.PacketInfo{syn, tail, head} {
		facts := packet.ObservationScope.Facts()
		facts.CaptureEpoch = "test-pass"
		scope, err := observationscope.New(facts)
		require.NoError(t, err)
		packet.ObservationScope = scope
		capture.StampObservationScope(packet.Packet, scope)
		packet.Provenance.Context = offline.CaptureContext{Format: offline.CaptureFormatPCAP, ByteOrder: offline.CaptureLittleEndian,
			LinkType: uint32(packet.LinkType), Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9}
		recipe := packetview.Recipe{Version: packetview.Version}
		record, err := packetview.NewOriginalRecord(packet.Packet.Data(), packet.LinkType, packet.Packet.Metadata().CaptureInfo, recipe)
		require.NoError(t, err)
		packet.Provenance.ViewRecipe = &recipe
		capture.StampOriginalRecord(packet.Packet, record)
		require.False(t, voip.ProcessPacket(packet))
	}
	require.NoError(t, voip.JoinFiniteTCPPublication(drainCtx, engine.Close))
	require.Len(t, forwarder.output, 1)
	require.Len(t, forwarder.originals, 1)
	result, release := <-forwarder.output, <-forwarder.originals
	defer release()
	require.Equal(t, "finite-sip-original", result.metadata.GetSip().GetCallId())
	require.Equal(t, raw, result.info.Packet.TransportLayer().LayerPayload())
	require.Equal(t, []uint64{1, 2}, result.info.TCPOriginalOrdinals)
	require.Len(t, result.info.TCPOriginals, 2)
	require.Equal(t, tail.Packet.Data(), result.info.TCPOriginals[0].Data())
	require.Equal(t, head.Packet.Data(), result.info.TCPOriginals[1].Data())
	owner := voip.tcpHandler.sipRetention
	before := owner.Snapshot().PayloadBytes
	release()
	require.EqualValues(t, len(tail.Packet.Data())+len(head.Packet.Data()), before-owner.Snapshot().PayloadBytes)
}

func TestFiniteNativeSIPDetachesCoalescedTCPAndUDP(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	forwarder := &detachedSIPTestForwarder{output: make(chan exactReplayForwardRecord, 3)}
	voip, engine := newDetachedSIPFixture(t, ctx, forwarder)
	drainCtx := context.WithValue(ctx, detachedSIPTestContextKey{}, "ordered file holder")
	defer func() { require.NoError(t, voip.JoinFiniteTCPPublication(drainCtx, engine.Close)) }()
	tcpFirst, tcpSecond := detachedSIPOptions("finite-sip-first"), detachedSIPOptions("finite-sip-second")
	tcp := provenanceTestTCPPacket(t, 1, append(append([]byte(nil), tcpFirst...), tcpSecond...))
	require.False(t, voip.ProcessPacket(tcp))
	require.Empty(t, forwarder.output, "parser callbacks only schedule native publication")
	require.NoError(t, voip.JoinFiniteTCPPublication(drainCtx, func() error { return engine.DrainCapture(ctx) }))
	require.Len(t, forwarder.output, 2)
	for i, id := range []string{"finite-sip-first", "finite-sip-second"} {
		product := <-forwarder.output
		require.Equal(t, id, product.metadata.GetSip().GetCallId())
		require.Equal(t, []string{"retained-sip"}, product.direct)
		require.Equal(t, [][]byte{tcpFirst, tcpSecond}[i], product.info.Packet.TransportLayer().LayerPayload())
		require.Equal(t, tcp.Provenance.PhysicalOrdinal, product.info.Provenance.PhysicalOrdinal)
		require.True(t, product.info.Provenance.Derived)
		require.EqualValues(t, 13, capture.CapturePolicyGeneration(product.info.Packet))
	}
	udp := tcp
	udp.Packet = createUDPPacket(5060, 5060, detachedSIPOptions("finite-sip-udp"))
	udp.LinkType = layers.LinkTypeEthernet
	udp.Packet.Metadata().CaptureInfo = tcp.Packet.Metadata().CaptureInfo
	udp.Packet.Metadata().CaptureLength, udp.Packet.Metadata().Length = len(udp.Packet.Data()), len(udp.Packet.Data())
	provenance := *tcp.Provenance
	provenance.OriginalCapture, provenance.EffectiveCapture = udp.Packet.Metadata().CaptureInfo, udp.Packet.Metadata().CaptureInfo
	provenance.OriginalLinkType, provenance.EffectiveLinkType = udp.LinkType, udp.LinkType
	udp.Provenance = &provenance
	capture.StampCapturePolicy(udp.Packet, 13)
	require.False(t, voip.ProcessPacket(udp))
	require.Empty(t, forwarder.output)
	require.NoError(t, voip.DrainFiniteSIPPublication(drainCtx))
	require.Len(t, forwarder.output, 1)
	result := <-forwarder.output
	require.Equal(t, "finite-sip-udp", result.metadata.GetSip().GetCallId())
	require.Equal(t, udp.Packet.Data(), result.info.Packet.Data())
	require.False(t, result.info.Provenance.Derived)
	require.EqualValues(t, 13, capture.CapturePolicyGeneration(result.info.Packet))
	require.Zero(t, forwarder.recordingHunterForwarder.count())
}

func TestFiniteNativeSIPStreamsLargeTCPBursts(t *testing.T) {
	for _, flush := range []string{"capture", "eof", "cancel"} {
		t.Run(flush, func(t *testing.T) {
			// This valid TCP record contains more complete messages than the
			// existing 256-element SIP sink. While its first result waits,
			// the native parser must yield instead of filling the sink.
			const products = 300
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			forwarder := &detachedSIPTestForwarder{output: make(chan exactReplayForwardRecord, products)}
			voip, engine := newDetachedSIPFixture(t, ctx, forwarder)
			publicationCtx := context.WithValue(ctx, detachedSIPTestContextKey{}, "ordered file holder")
			drain := func() error { return engine.DrainCapture(ctx) }
			defer func() {
				if t.Failed() {
					cancel()
				}
				err := voip.JoinFiniteTCPPublication(publicationCtx, engine.Close)
				if ctx.Err() == nil {
					require.NoError(t, err)
				} else if err != nil {
					require.ErrorIs(t, err, ctx.Err())
				}
			}()
			firstSeq := uint32(1)
			join := drain
			if flush == "eof" {
				initial := detachedSIPOptions("finite-sip-initial")
				require.False(t, voip.ProcessPacket(provenanceTestTCPPacket(t, firstSeq, initial)))
				require.NoError(t, voip.JoinFiniteTCPPublication(publicationCtx, drain))
				require.Len(t, forwarder.output, 1)
				<-forwarder.output
				firstSeq += uint32(len(initial) + 8) // leave a sequence gap until native EOF
				join = engine.Close
			}
			var payload bytes.Buffer
			for i := range products {
				payload.Write(detachedSIPOptions(fmt.Sprintf("finite-sip-%03d", i)))
			}
			input := provenanceTestTCPPacket(t, firstSeq, payload.Bytes())
			require.False(t, voip.ProcessPacket(input))
			if flush == "eof" {
				require.NoError(t, voip.JoinFiniteTCPPublication(publicationCtx, drain))
				require.Empty(t, forwarder.output, "records past the gap await native EOF")
			}
			blocked := make(chan struct{})
			resume := make(chan struct{})
			var waiting atomic.Bool
			forwarder.beforeForward = func(ctx context.Context) error {
				if waiting.CompareAndSwap(false, true) {
					close(blocked)
				}
				select {
				case <-resume:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			before := forwarder.boundaryCalls.Load()
			if flush != "eof" {
				// The parser can enter the first boundary as soon as feed returns.
				before = 0
			}
			joined := make(chan error, 1)
			go func() { joined <- voip.JoinFiniteTCPPublication(publicationCtx, join) }()
			select {
			case <-blocked:
			case err := <-joined:
				t.Fatalf("native join completed before selected output waited: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			require.Equal(t, before+1, forwarder.boundaryCalls.Load())
			require.Empty(t, forwarder.output)
			if flush == "cancel" {
				cancel()
				require.ErrorIs(t, <-joined, context.Canceled)
				require.Empty(t, forwarder.output)
				return
			}
			close(resume)
			require.NoError(t, <-joined)
			require.Len(t, forwarder.output, products)
			for i := range products {
				result := <-forwarder.output
				require.Equal(t, fmt.Sprintf("finite-sip-%03d", i), result.metadata.GetSip().GetCallId())
				require.Equal(t, input.Provenance.PhysicalOrdinal, result.info.Provenance.PhysicalOrdinal)
				require.True(t, result.info.Provenance.Derived)
			}
		})
	}
}

func TestFiniteNativeSIPAbortRetiresStagedTCPCallback(t *testing.T) {
	ownerCtx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	forwarder := &detachedSIPTestForwarder{output: make(chan exactReplayForwardRecord, 1)}
	voip, engine := newDetachedSIPFixture(t, ownerCtx, forwarder)
	publicationCtx := context.WithValue(ownerCtx, detachedSIPTestContextKey{}, "ordered file holder")
	defer func() { require.NoError(t, voip.JoinFiniteTCPPublication(publicationCtx, engine.Close)) }()
	require.False(t, voip.ProcessPacket(provenanceTestTCPPacket(t, 1, detachedSIPOptions("finite-sip-aborted"))))
	// Pair with the yielded callback before aborting its individual
	// observation. Its native delivery is now staged, but never published.
	select {
	case <-voip.tcpHandler.finitePublication.ready:
	case <-ownerCtx.Done():
		t.Fatal(ownerCtx.Err())
	}
	aborted, cancel := context.WithCancel(publicationCtx)
	cancel()
	require.ErrorIs(t, voip.JoinFiniteTCPPublication(aborted, func() error { return engine.DrainCapture(aborted) }), context.Canceled)
	require.NoError(t, voip.JoinFiniteTCPPublication(publicationCtx, engine.Close))
	require.NoError(t, voip.DrainFiniteSIPPublication(publicationCtx))
	require.Empty(t, forwarder.output)
}
