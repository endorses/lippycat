//go:build hunter || all

package email

import (
	"context"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestNativeMailCheckedPrefixContextsShareSessionIdentity(t *testing.T) {
	for _, protocol := range []string{"smtp", "pop3", "imap"} {
		t.Run(protocol, func(t *testing.T) {
			clock := &processorMailClock{now: time.Unix(100, 0)}
			processor, err := newEmailPacketProcessor(context.Background(), nativeMailProvider(), nil, SMTPStreamFactoryConfig{}, clock)
			require.NoError(t, err)
			t.Cleanup(processor.Close)
			processor.factory.protocolPorts = map[uint16]string{25: protocol}
			first := originalCheckedMailPacket(t, 7, "")
			capture.StampOriginalRecord(first.Packet, first.Original)
			prefix := checkedMailPrefix(t, 7)
			partial := "NO"
			if protocol == "imap" {
				partial = "a1 NO"
			}
			continuation := checkedMailOriginal(t, processorMailPacket(t, first.ObservationScope, 101, false, partial, clock.Now()), prefix)
			var canonical MailSessionKey
			for index, info := range []capture.PacketInfo{first, continuation} {
				tcp := info.Packet.TransportLayer().(*layers.TCP)
				key, err := mailPacketKey(info, tcp)
				require.NoError(t, err)
				if index > 0 {
					require.Equal(t, canonical, key)
					require.NotSame(t, unsafe.StringData(canonical.namespace), unsafe.StringData(key.namespace), "incoming lookup text is a fresh allocation")
				}
				ac := newHunterMailContext(info, key, clock.Now(), true)
				require.NotEmpty(t, info.Packet.Metadata().AncillaryData)
				require.Empty(t, ac.GetCaptureInfo().AncillaryData, "native contexts must not pin original/source stamp backing")
				require.Equal(t, info.Packet.Metadata().Timestamp, ac.GetCaptureInfo().Timestamp)
				require.Equal(t, info.Packet.Metadata().CaptureLength, ac.GetCaptureInfo().CaptureLength)
				require.Equal(t, info.Packet.Metadata().Length, ac.GetCaptureInfo().Length)
				require.NoError(t, processor.assembler.AssembleWithContext(captureadapter.FromPacketInfo(info, pipeline.SourceLiveCapture), ac))
				// Match the production ingress release; native saved pages retain
				// this same context, whose remaining key must use session backing.
				ac.info = capture.PacketInfo{}
				processor.generationsMu.Lock()
				generationCount := len(processor.generations)
				for _, generation := range processor.generations {
					canonical = generation.session.Key()
				}
				processor.generationsMu.Unlock()
				require.Equal(t, 1, generationCount)
				require.Same(t, unsafe.StringData(canonical.namespace), unsafe.StringData(ac.namespace))
				require.Same(t, unsafe.StringData(canonical.namespace), unsafe.StringData(ac.key.namespace))
				require.Same(t, unsafe.StringData(canonical.Flow), unsafe.StringData(ac.key.Flow))
				require.Same(t, unsafe.StringData(canonical.Scope.InterfaceName()), unsafe.StringData(ac.key.Scope.InterfaceName()))
				require.Empty(t, ac.GetCaptureInfo().AncillaryData)
			}
			require.NoError(t, processor.FinishCapture(context.Background()))
			processor.Close()
			require.Zero(t, processor.GetBufferStats().RetainedBytes)
		})
	}
}

func TestNativeMailCheckedPrefixMalformedGapCloseReleasesSession(t *testing.T) {
	clock := &processorMailClock{now: time.Unix(100, 0)}
	processor, err := newEmailPacketProcessor(context.Background(), nativeMailProvider(), nil, SMTPStreamFactoryConfig{}, clock)
	require.NoError(t, err)
	t.Cleanup(processor.Close)
	processor.factory.protocolPorts = map[uint16]string{25: "imap"}
	first := originalCheckedMail(t, 7)
	capture.StampOriginalRecord(first.Packet, first.Original)
	continuation := checkedMailOriginal(t, processorMailPacket(t, first.ObservationScope, 117, false, "NOOP\r\n", clock.Now()), checkedMailPrefix(t, 7))
	processor.ProcessPacket(first)
	require.Positive(t, processor.GetBufferStats().AbortedSessions, "SMTP DATA is malformed on the selected IMAP port")
	// Use the owning packet API: its failed-generation admission guard and
	// retirement step are required around the private native assembler. Direct
	// assembler injection would bypass the barrier and create a replacement.
	processor.ProcessPacket(continuation)
	processor.store.mu.Lock()
	allocatedSessions := processor.store.nextID
	processor.store.mu.Unlock()
	require.Equal(t, uint64(1), allocatedSessions, "the failed generation cannot allocate a successor from gap continuation")
	require.NoError(t, processor.FinishCapture(context.Background()))
	processor.Close()
	require.Zero(t, processor.GetBufferStats().RetainedBytes)
	require.Zero(t, processor.GetBufferStats().ActiveBuffers)
}

func checkedMailPrefix(t *testing.T, id uint32) observationscope.Scope {
	t.Helper()
	layer, err := observationscope.NewVXLANLayer(netip.MustParseAddrPort("198.51.100.1:40000"), netip.MustParseAddrPort("198.51.100.2:4789"), id)
	require.NoError(t, err)
	prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{layer}})
	require.NoError(t, err)
	return prefix
}

func TestNativeMailCheckedPrefixKeyChargesAndRefundsOwnedText(t *testing.T) {
	info := processorMailPacket(t, mailScope(t, "physical"), 100, true, "DATA\r\n", time.Unix(100, 0))
	plain, err := mailPacketKey(info, info.Packet.TransportLayer().(*layers.TCP))
	require.NoError(t, err)
	prefix := checkedMailPrefix(t, 7)
	info = checkedMailOriginal(t, info, prefix)
	key, err := mailPacketKey(info, info.Packet.TransportLayer().(*layers.TCP))
	require.NoError(t, err)
	require.Equal(t, plain.Scope, key.Scope, "checked packet path never rewrites immutable source facts")
	require.Equal(t, prefix, key.CheckedEncapsulationScope)
	require.NotEqual(t, plain, key)
	require.NotEqual(t, plain.namespace, key.namespace)
	require.Equal(t, uint64(2*prefix.RetainedTextBytes()), mailKeyBytes(key)-mailKeyBytes(plain), "charge the owned prefix and its retained namespace encoding")
	require.Equal(t, uint64(len(key.Flow)+len(key.namespace)+key.Scope.RetainedTextBytes()+prefix.RetainedTextBytes()), mailKeyBytes(key))
	bound := mailSessionBytes(key)
	require.Equal(t, uint64(unsafe.Sizeof(MailBufferSession{}))+mailKeyBytes(key), bound)
	for _, kind := range []string{"exact", "aggregate short", "session short", "prefix short"} {
		t.Run(kind, func(t *testing.T) {
			cfg := MailBufferConfig{MaxBytes: bound, MaxSessionBytes: bound}
			switch kind {
			case "aggregate short":
				cfg.MaxBytes--
			case "session short":
				cfg.MaxSessionBytes--
			case "prefix short":
				cfg.MaxBytes, cfg.MaxSessionBytes = mailSessionBytes(plain), mailSessionBytes(plain)
			}
			store := mailStore(t, cfg)
			session := store.Open(key, time.Unix(100, 0))
			if kind != "exact" {
				require.Nil(t, session)
				require.Zero(t, store.Stats().RetainedBytes)
				require.Zero(t, store.Stats().ActiveBuffers)
				return
			}
			require.NotNil(t, session)
			require.Equal(t, bound, store.Stats().RetainedBytes)
			require.Equal(t, prefix, session.Key().CheckedEncapsulationScope)
			store.End(session)
			require.Zero(t, store.Stats().RetainedBytes)
			require.Zero(t, store.Stats().RetainedSessionBytes)
		})
	}
}

func TestNativeMailCheckedPrefixFailureBarrierCannotBlockOtherTunnel(t *testing.T) {
	forwarder := &processorMailForwarder{results: make(chan processorMailResult, 16)}
	processor, clock := processorMail(t, MailBufferConfig{MaxSessionPackets: 3}, true, forwarder)
	scope := mailScope(t, "physical")
	a, b := checkedMailPrefix(t, 7), checkedMailPrefix(t, 8)
	commands, approval := "MAIL FROM:<sender@example.test>\r\nDATA\r\n", "250 sender\r\n354 continue\r\n"
	pending := "Subject: incomplete\r\n\r\nbody"
	for _, info := range []capture.PacketInfo{
		processorMailPacket(t, scope, 100, true, commands, clock.Now()),
		processorMailDirectionalPacket(t, scope, 40100, false, true, approval, clock.Now()),
		processorMailPacket(t, scope, 101+uint32(len(commands)), false, pending, clock.Now()),
		processorMailPacket(t, scope, 101+uint32(len(commands)+len(pending)), false, "more", clock.Now()),
	} {
		processor.ProcessPacket(checkedMailOriginal(t, info, a))
	}
	processor.generationsMu.Lock()
	require.Len(t, processor.generations, 1)
	var failed *hunterMailGeneration
	for _, generation := range processor.generations {
		failed = generation
	}
	processor.generationsMu.Unlock()
	failed.mu.Lock()
	barrier := failed.barrier
	failed.mu.Unlock()
	require.True(t, barrier, "actual packet quota refusal installed the failed-generation barrier")
	require.Positive(t, processor.GetBufferStats().LostPackets)
	body := "Subject: selected\r\n\r\nother tunnel\r\n.\r\n"
	for _, info := range []capture.PacketInfo{
		processorMailPacket(t, scope, 100, true, commands, clock.Now()),
		processorMailDirectionalPacket(t, scope, 40100, false, true, approval, clock.Now()),
		processorMailPacket(t, scope, 101+uint32(len(commands)), false, body, clock.Now()),
	} {
		processor.ProcessPacket(checkedMailOriginal(t, info, b))
	}
	require.NoError(t, processor.FinishCapture(context.Background()))
	for range 3 {
		result := processorMailTake(t, forwarder)
		require.Equal(t, b, result.info.NativeEncapsulationScope)
		require.Equal(t, "selected", result.metadata.Email.Subject)
		require.Equal(t, "other tunnel", result.metadata.Email.BodyPreview)
	}
	require.Empty(t, forwarder.results)
	require.Zero(t, processor.GetBufferStats().RetainedBytes)
	require.Zero(t, processor.GetBufferStats().ActiveBuffers)
}

func checkedMailOriginal(t *testing.T, info capture.PacketInfo, prefix observationscope.Scope) capture.PacketInfo {
	t.Helper()
	// This is the supported local derived-packet boundary. Its producer retained
	// the checked stripped envelope independently of immutable source facts;
	// it neither fabricates a physical OriginalRecord nor rewrites those facts.
	require.NoError(t, capture.StampDerivedEncapsulation(info.Packet, prefix))
	capture.StampObservationScope(info.Packet, info.ObservationScope)
	info.NativeEncapsulationScope = prefix
	return info
}

func TestNativeMailCheckedPrefixPreventsCrossTunnelCompletion(t *testing.T) {
	for _, same := range []bool{false, true} {
		name := "other tunnel cannot complete"
		if same {
			name = "same tunnel completes"
		}
		t.Run(name, func(t *testing.T) {
			forwarder := &processorMailForwarder{results: make(chan processorMailResult, 16)}
			processor, clock := processorMail(t, MailBufferConfig{}, true, forwarder)
			scope := mailScope(t, "physical")
			a, b := checkedMailPrefix(t, 7), checkedMailPrefix(t, 8)
			commands := "MAIL FROM:<sender@example.test>\r\nDATA\r\n"
			approval := "250 sender\r\n354 continue\r\n"
			body := "Subject: selected\r\n\r\nretained body\r\n"
			at := clock.Now()
			originals := []capture.PacketInfo{
				checkedMailOriginal(t, processorMailPacket(t, scope, 100, true, commands, at), a),
				checkedMailOriginal(t, processorMailDirectionalPacket(t, scope, 40100, false, true, approval, at.Add(time.Millisecond)), a),
				checkedMailOriginal(t, processorMailPacket(t, scope, 101+uint32(len(commands)), false, body, at.Add(2*time.Millisecond)), a),
			}
			last := b
			if same {
				last = a
			}
			originals = append(originals, checkedMailOriginal(t, processorMailPacket(t, scope, 101+uint32(len(commands)+len(body)), false, ".\r\n", at.Add(3*time.Millisecond)), last))
			for i := range originals {
				originals[i].SourceSequence = uint64(i)
				processor.ProcessPacket(originals[i])
			}
			require.NoError(t, processor.FinishCapture(context.Background()))
			if same {
				for range originals {
					result := processorMailTake(t, forwarder)
					original := originals[result.info.SourceSequence]
					require.Equal(t, original.Packet.Data(), result.info.Packet.Data())
					require.Equal(t, original.Packet.Metadata().CaptureInfo, result.info.Packet.Metadata().CaptureInfo)
					require.Equal(t, scope, result.info.ObservationScope)
					require.Equal(t, a, result.info.NativeEncapsulationScope)
					require.Equal(t, "selected", result.metadata.Email.Subject)
					require.Equal(t, "retained body", result.metadata.Email.BodyPreview)
				}
			}
			require.Empty(t, forwarder.results, "another tunnel must not terminate an accepted DATA transaction")
			require.Zero(t, processor.GetBufferStats().ActiveBuffers)
			require.Zero(t, processor.GetBufferStats().RetainedBytes)
		})
	}
}
