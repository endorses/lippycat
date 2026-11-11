package voip

import (
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type retentionSG struct {
	bytes   []byte
	fetched bool
}

func (s *retentionSG) Lengths() (int, int)              { return len(s.bytes), 0 }
func (s *retentionSG) Fetch(n int) []byte               { s.fetched = true; return s.bytes[:n] }
func (*retentionSG) KeepFrom(int)                       {}
func (*retentionSG) Stats() reassembly.TCPAssemblyStats { return reassembly.TCPAssemblyStats{} }
func (*retentionSG) CaptureInfo(int) gopacket.CaptureInfo {
	return gopacket.CaptureInfo{Timestamp: time.Unix(1, 0)}
}
func (*retentionSG) Info() (reassembly.TCPFlowDirection, bool, bool, int) {
	return reassembly.TCPDirClientToServer, false, false, 0
}

func TestSIPRetentionRejectsPayloadAndMetadataBeforeSGCopy(t *testing.T) {
	for _, axis := range []string{"payload", "metadata"} {
		t.Run(axis, func(t *testing.T) {
			payload, metadata := uint64(1<<20), uint64(1<<20)
			if axis == "payload" {
				payload = 1
			} else {
				metadata = 1
			}
			owner := sipretention.New(payload, metadata)
			cfg := DefaultConfig()
			cfg.SIPRetention = owner
			var failure error
			cfg.OnSIPRetentionError = func(err error) { failure = err }
			stream := &bufferedSIPStream{ctx: t.Context(), factory: &sipStreamFactory{config: cfg}, dataChan: make(chan streamChunk, 1)}
			input := &retentionSG{bytes: []byte("ab")}
			stream.ReassembledSG(input, nil)
			require.False(t, input.fetched)
			require.Empty(t, stream.retained)
			require.True(t, stream.integrityFenced())
			require.Error(t, failure)
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}

func TestSIPReaderRetainsAllocationAfterComparisonRelease(t *testing.T) {
	for _, gap := range []bool{false, true} {
		t.Run(map[bool]string{false: "current", true: "pending_gap"}[gap], func(t *testing.T) {
			owner := sipretention.New(16, 1024)
			claim, err := owner.TryReserve(8, 0)
			require.NoError(t, err)
			readerClaim, err := claim.Retain()
			require.NoError(t, err)
			data := []byte("12345678")
			stream := &bufferedSIPStream{ctx: t.Context(), dataChan: make(chan streamChunk, 1)}
			stream.retained = []sipRetainedRange{{begin: 0, end: 8, sequence: 100, data: data, owner: &sipChunkOwnership{lease: claim, spans: 1}}}
			chunk := streamChunk{data: data, retention: readerClaim}
			if gap {
				chunk.gap = streamGap{reason: streamGapReassembly, missingBytes: 1}
			}
			stream.dataChan <- chunk
			reader := &streamChunkReader{stream: stream}
			_, err = reader.Read(make([]byte, 4))
			if gap {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			stream.releaseThrough(8)
			require.Empty(t, stream.retained)
			require.EqualValues(t, 8, owner.Snapshot().PayloadBytes, "reader still owns current/pending allocation")
			reader.release()
			reader.release()
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}

type retainedLeaseHandler struct{ leases chan *sipretention.Lease }

func (*retainedLeaseHandler) HandleSIPMessage([]byte, string, string, string, gopacket.Flow, gopacket.Flow) bool {
	return false
}
func (h *retainedLeaseHandler) HandleRetainedParsedSIPMessageFromSource(_ []byte, _ sharedsip.Event, _, _ string, _, _ gopacket.Flow, _ pipeline.SourceProvenance, claim *sipretention.Lease) bool {
	lease, err := claim.Retain()
	if err != nil {
		return false
	}
	h.leases <- lease
	return true
}

func TestSIPParserLeaseSurvivesNativeAndWorkerRetirement(t *testing.T) {
	owner := sipretention.New(0, 0)
	cfg := DefaultConfig()
	cfg.SIPRetention = owner
	cfg.TCPPerformanceMode = "memory"
	handler := &retainedLeaseHandler{leases: make(chan *sipretention.Lease, 1)}
	factory := NewSipStreamFactoryWithConfig(t.Context(), handler, *cfg, nil).(*sipStreamFactory)
	t.Cleanup(func() { require.NoError(t, factory.Shutdown()) })
	network := gopacket.NewFlow(layers.EndpointIPv4, net.IPv4(192, 0, 2, 1).To4(), net.IPv4(192, 0, 2, 2).To4())
	ports := gopacket.NewFlow(layers.EndpointTCPPort, []byte{0x13, 0xc4}, []byte{0x13, 0xc5})
	stream := factory.New(network, ports, &layers.TCP{}, nil).(*bufferedSIPStream)
	stream.ReassembledSG(&retentionSG{bytes: []byte("OPTIONS sip:b@example.test SIP/2.0\r\nCall-ID: owned\r\nContent-Length: 0\r\n\r\n")}, nil)
	var lease *sipretention.Lease
	select {
	case lease = <-handler.leases:
	case <-time.After(3 * time.Second):
		t.Fatal("retained handler was not called")
	}
	stream.ReassemblyComplete(nil)
	factory.streamWorkers.Wait()
	require.Positive(t, owner.Snapshot().PayloadBytes)
	require.Positive(t, owner.Snapshot().MetadataBytes)
	lease.Release()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestSIPMessageBufferGrowthRetainsOldAndNewUntilCopy(t *testing.T) {
	owner := sipretention.New(11, 1024)
	buffer := sipMessageBuffer{owner: owner, limit: 100}
	require.NoError(t, buffer.appendString("abcd"))
	require.ErrorIs(t, buffer.appendString("e"), sipretention.ErrPayloadFull, "4 old +8 replacement cannot coexist")
	require.Equal(t, "abcd", string(buffer.data))
	require.EqualValues(t, 4, owner.Snapshot().PayloadBytes)
	buffer.lease.Release()
	require.Zero(t, owner.Snapshot().PayloadBytes)
}

func TestSIPFactorySharesProducerLimitAndReleasesForRetry(t *testing.T) {
	payload, metadata := sipFixedStreamCosts()
	owner := sipretention.New(payload+1, 4*metadata)
	cfg := DefaultConfig()
	cfg.SIPRetention = owner
	cfg.TCPPerformanceMode = "memory"
	factory := NewSipStreamFactoryWithConfig(t.Context(), nil, *cfg, nil).(*sipStreamFactory)
	t.Cleanup(func() { require.NoError(t, factory.Shutdown()) })
	network := gopacket.NewFlow(layers.EndpointIPv4, net.IPv4(192, 0, 2, 1).To4(), net.IPv4(192, 0, 2, 2).To4())
	ports := gopacket.NewFlow(layers.EndpointTCPPort, []byte{0x13, 0xc4}, []byte{0x13, 0xc5})
	first := factory.New(network, ports, &layers.TCP{}, nil)
	require.NotNil(t, first)
	require.Nil(t, factory.New(network.Reverse(), ports.Reverse(), &layers.TCP{}, nil))
	require.EqualValues(t, 1, factory.GetActiveGoroutines(), "resource refusal cannot retire the first stream")
	first.ReassemblyComplete(nil)
	factory.streamWorkers.Wait()
	// Waiting is the admission-retry boundary, not merely a parser-exit hint:
	// the drain registry's fixed-allocation reference must already be gone.
	joined := owner.Snapshot()
	require.Zero(t, joined.PayloadBytes)
	require.Zero(t, joined.MetadataBytes)
	root := first.(*bufferedSIPStream)
	for _, half := range []*bufferedSIPStream{root, root.reverse} {
		select {
		case <-half.workerDone:
		default:
			t.Fatal("stream join returned before worker completion signal")
		}
	}
	require.Zero(t, factory.GetActiveGoroutines())
	retry := factory.New(network.Reverse(), ports.Reverse(), &layers.TCP{}, nil)
	require.NotNil(t, retry)
	retry.ReassemblyComplete(nil)
	factory.streamWorkers.Wait()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestSIPPageRetentionSeparatesPayloadAndDescriptors(t *testing.T) {
	payload := reassembly.PagePayloadBytes(1)
	metadata := reassembly.PageRetentionBytes(1) - payload
	owner := sipretention.New(uint64(payload), uint64(metadata))
	pages := sipPageRetention{owner: owner}
	require.True(t, pages.ReservePages(1, nil))
	require.EqualValues(t, payload, owner.Snapshot().PayloadBytes)
	require.EqualValues(t, metadata, owner.Snapshot().MetadataBytes)
	require.False(t, pages.ReservePages(1, nil))
	pages.ReleasePages(1, nil)
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}
