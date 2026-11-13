//go:build processor || tap || all

package processor

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	packetpcap "github.com/endorses/lippycat/internal/pkg/processor/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestPreparedProcessingReachesTypedEventsWithExactTimes(t *testing.T) {
	for _, at := range []time.Time{{}, time.Unix(0, 0), time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC)} {
		t.Run(at.String(), func(t *testing.T) {
			p, sink := preparedEventProcessor(t)
			packet := withOfflineLICapture(t, preparedDNSPacket(t, at), at, at, false, false)
			batch := preparedEventBatch(t, packet)
			before := proto.Clone(packet)
			require.NoError(t, p.processBatchChecked(batch))
			observed := preparedDNSEvents(t, p, sink)
			require.Len(t, observed, 1)
			require.True(t, observed[0].Envelope().Timestamp.Equal(at))
			require.True(t, proto.Equal(before, packet))
		})
	}
}

func TestPreparedProcessingChecksFactsBeforeHooksAndIdleReturn(t *testing.T) {
	for _, events := range []bool{false, true} {
		t.Run(map[bool]string{false: "idle", true: "event output"}[events], func(t *testing.T) {
			var p *Processor
			if events {
				p, _ = preparedEventProcessor(t)
			} else {
				var err error
				p, err = newTestProcessor(t, Config{ProcessorID: "idle-check", ListenAddr: "127.0.0.1:0"})
				require.NoError(t, err)
			}
			at := time.Unix(10, 0)
			packet := withOfflineLICapture(t, preparedDNSPacket(t, at), at, at, false, false)
			batch := preparedEventBatch(t, packet)
			batch.Envelopes[0].Source.InterfaceName = "unrepresented interface"
			completed := 0
			batch.AfterProcess = []func(){func() { completed++ }}
			require.Error(t, p.processBatchChecked(batch))
			require.Zero(t, p.packetsReceived.Load())
			require.Nil(t, p.radiusCapture)
			require.Equal(t, 1, completed, "refusal must still settle local lifecycle ownership")
			require.Empty(t, batch.AfterProcess)
		})
	}
}

func TestPreparedAnnotationRefreshPreservesExactOwnersAndIsAtomic(t *testing.T) {
	at := time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC)
	packet := withOfflineLICapture(t, preparedDNSPacket(t, at), at, at, false, false)
	batch := preparedEventBatch(t, packet, proto.Clone(packet).(*data.CapturedPacket))
	projection, err := batch.ToProcessingProtoBatchE()
	require.NoError(t, err)
	first := batch.Envelopes[0]
	provenance, original := first.Source.PacketProvenance, first.Original
	validation := errors.New("local observation does not fit signed wire time")
	first.RADIUSValidationError = validation
	priorMetadata := first.Metadata
	projection.Packets[0].Metadata.Info = "new analyzer summary"
	projection.Packets[1].Metadata.Info = string([]byte{0xff})
	require.Error(t, refreshEnvelopes(batch, projection.Packets))
	require.Same(t, priorMetadata, first.Metadata, "invalid suffix must not refresh a prefix")
	projection.Packets[1].Metadata.Info = "valid"
	require.NoError(t, refreshEnvelopes(batch, projection.Packets))
	require.Same(t, provenance, first.Source.PacketProvenance)
	require.Same(t, original, first.Original)
	require.Same(t, validation, first.RADIUSValidationError)
	require.True(t, first.CaptureTime.Equal(at))
	retained, err := batch.ToProcessingProtoBatchE()
	require.NoError(t, err)
	require.Equal(t, "new analyzer summary", retained.Packets[0].Metadata.Info)
	require.True(t, proto.Equal(packet.OfflineProvenance, retained.Packets[0].OfflineProvenance))
}

func preparedCustodyStore(t *testing.T) (*packetreceipt.Store, packetreceipt.StoreConfig) {
	t.Helper()
	config := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "custody"), DestinationID: "central", Protection: "private", MaxBytes: 1 << 20, MaxRecordBytes: 16384, MaxRecords: 8, MaxSessions: 4, MaxLossRanges: 4}
	require.NoError(t, packetreceipt.Initialize(config))
	store, err := packetreceipt.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	return store, config
}

func preparedCustodyMessage(t *testing.T, packet *data.CapturedPacket) *data.ReliablePacketMessage {
	t.Helper()
	id := &data.RawPacketIdentity{SourceId: "remote", ProducerSessionId: "session", CaptureEpoch: "transport", DestinationId: "central", AckScope: "receiver"}
	return &data.ReliablePacketMessage{ProtocolVersion: packetreceipt.ProtocolVersion, Identity: id,
		Batch: &data.PacketBatch{HunterId: id.SourceId, ProducerSessionId: id.ProducerSessionId, CaptureEpoch: id.CaptureEpoch, Sequence: 1, Packets: []*data.CapturedPacket{packet}}}
}

func TestPreparedCustodyRestartProcessesExactEventsAndPhysicalPCAP(t *testing.T) {
	store, config := preparedCustodyStore(t)
	physical, effective := time.Unix(1700000000, 7), time.Unix(1700000010, 9)
	packet := withOfflineLICapture(t, preparedDNSPacket(t, effective), physical, effective, false, false)
	message := preparedCustodyMessage(t, packet)
	_, _, err := store.Accept(message)
	require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
	require.NoError(t, store.PrepareOfflineProvenance(1))
	_, _, err = store.Accept(message)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	restored, err := packetreceipt.Open(config)
	require.NoError(t, err)
	p, sink := preparedEventProcessor(t)
	runtime := &packetCustody{store: restored, current: make(map[currentPacketKey]bool), wake: make(chan struct{}, 1)}
	p.packetCustody = runtime
	path := filepath.Join(t.TempDir(), "physical.pcap")
	p.pcapWriter, err = packetpcap.NewWriter(path)
	require.NoError(t, err)
	p.pcapWriter.Start(context.Background())
	p.startPacketCustody(context.Background())
	require.Eventually(t, func() bool { return restored.Stats().PendingRecords == 0 || p.filterProcessingBlocked() }, 5*time.Second, time.Millisecond)
	require.False(t, p.filterProcessingBlocked())
	runtime.cancel()
	runtime.wg.Wait()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, p.pcapWriter.Flush(ctx))
	observed := preparedDNSEvents(t, p, sink)
	require.Len(t, observed, 1)
	require.True(t, observed[0].Envelope().Timestamp.Equal(effective))
	file, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	raw, ci, err := reader.ReadPacketData()
	require.NoError(t, err)
	require.Equal(t, packet.Data, raw)
	require.True(t, ci.Timestamp.Equal(physical), "PCAP output retains physical time independently of event time")
	_, _, err = reader.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
	require.EqualValues(t, 1, runtime.replayed.Load())
	_, err = runtime.decodePending(message.Batch)
	require.NoError(t, err)
	legacyStore, _ := preparedCustodyStore(t)
	_, err = (&packetCustody{store: legacyStore}).decodePending(message.Batch)
	require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
}

func TestPreparedCustodyRefusalRetainsPendingWithoutPacketOutput(t *testing.T) {
	for _, mode := range []string{"call lifecycle", "packet subscriber", "unknown event progress", "wide PCAP timestamp"} {
		t.Run(mode, func(t *testing.T) {
			store, _ := preparedCustodyStore(t)
			require.NoError(t, store.PrepareOfflineProvenance(1))
			p, sink := preparedEventProcessor(t)
			packet := preparedDNSPacket(t, time.Unix(10, 0))
			if mode == "call lifecycle" {
				packet.Metadata = &data.PacketMetadata{Protocol: "SIP", Sip: &data.SIPMetadata{CallId: "unowned", Method: "INVITE"}}
			} else if mode == "packet subscriber" {
				p.subscriberManager.Add("legacy-observer")
			}
			at := time.Unix(10, 0)
			if mode == "wide PCAP timestamp" {
				at = time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC)
			}
			packet = withOfflineLICapture(t, packet, at, at, false, false)
			if mode == "unknown event progress" {
				packet.OfflineProvenance.ObservationTime = nil
			}
			_, _, err := store.Accept(preparedCustodyMessage(t, packet))
			require.NoError(t, err)
			p.packetCustody = &packetCustody{store: store, current: make(map[currentPacketKey]bool), wake: make(chan struct{}, 1)}
			path := filepath.Join(t.TempDir(), "refused.pcap")
			p.pcapWriter, err = packetpcap.NewWriter(path)
			require.NoError(t, err)
			p.pcapWriter.Start(context.Background())
			p.startPacketCustody(context.Background())
			require.Eventually(t, p.filterProcessingBlocked, 5*time.Second, time.Millisecond)
			p.packetCustody.cancel()
			p.packetCustody.wg.Wait()
			require.Equal(t, 1, store.Stats().PendingRecords)
			require.Zero(t, p.packetCustody.replayed.Load())
			require.Empty(t, preparedDNSEvents(t, p, sink))
			require.Empty(t, p.callAggregator.GetCalls())
			require.Empty(t, p.callCorrelator.GetCorrelatedCalls())
			p.pcapWriter.Stop()
			contents, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Empty(t, contents, "refusal precedes PCAP acceptance")
		})
	}
}

func TestPreparedPacketOnlyOutputDoesNotRequireEventProgress(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "packet-only", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	require.False(t, p.wantsEventAnalysis())
	packet := withOfflineLICapture(t, preparedDNSPacket(t, time.Unix(10, 0)), time.Unix(10, 0), time.Unix(10, 0), false, false)
	packet.OfflineProvenance.ObservationTime = nil
	batch := preparedEventBatch(t, packet)
	path := filepath.Join(t.TempDir(), "packet-only.pcap")
	p.pcapWriter, err = packetpcap.NewWriter(path)
	require.NoError(t, err)
	p.pcapWriter.Start(context.Background())
	require.NoError(t, p.processBatchChecked(batch))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, p.pcapWriter.Flush(ctx))
	file, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	raw, ci, err := reader.ReadPacketData()
	require.NoError(t, err)
	require.Equal(t, packet.Data, raw)
	require.True(t, ci.Timestamp.Equal(time.Unix(10, 0)))
	require.False(t, batch.Envelopes[0].Source.ObservationTimeKnown)
}

func TestPreparedProcessingRefusesIndependentEventOwnersBeforeOutputs(t *testing.T) {
	for _, mode := range []string{"mixed batch", "subsequent session"} {
		t.Run(mode, func(t *testing.T) {
			p, sink := preparedEventProcessor(t)
			path := filepath.Join(t.TempDir(), "one-owner.pcap")
			var err error
			p.pcapWriter, err = packetpcap.NewWriter(path)
			require.NoError(t, err)
			p.pcapWriter.Start(context.Background())
			at := time.Unix(10, 0)
			first := withOfflineLICapture(t, preparedDNSPacket(t, at), at, at, false, false)
			future := time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC)
			other := withOfflineLICapture(t, preparedDNSPacket(t, future), future, future, false, false)
			other.OfflineProvenance.CaptureEpoch = "independent-physical-pass"
			var wantEvents int
			var before uint64
			var contentsBefore []byte
			if mode == "subsequent session" {
				require.NoError(t, p.processBatchChecked(preparedEventBatch(t, first)))
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				require.NoError(t, p.pcapWriter.Flush(ctx))
				contentsBefore, err = os.ReadFile(path)
				require.NoError(t, err)
				before, wantEvents = p.packetsReceived.Load(), 1
				require.Error(t, p.processBatchChecked(preparedEventBatch(t, other)))
			} else {
				require.Error(t, p.processBatchChecked(preparedEventBatch(t, first, other)))
			}
			require.Equal(t, before, p.packetsReceived.Load(), "owner refusal precedes pipeline hooks")
			require.Len(t, preparedDNSEvents(t, p, sink), wantEvents)
			p.pcapWriter.Stop()
			contents, err := os.ReadFile(path)
			require.NoError(t, err)
			if len(contentsBefore) == 0 {
				require.Empty(t, contents, "owner refusal precedes PCAP acceptance")
			} else {
				require.Equal(t, contentsBefore, contents, "owner refusal precedes PCAP acceptance")
			}
		})
	}
}
