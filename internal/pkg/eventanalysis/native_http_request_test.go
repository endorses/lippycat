package eventanalysis

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestSelectedNativeHTTPRequestSharesRawResponseIdentity(t *testing.T) {
	r, dispatcher, sink := selectedHTTPRuntime(t, httpSelectionProfile(nil))
	at := time.Unix(100, 123456789)
	prefix := "GET /kept HTTP/1.1\r\nHo"
	first := inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 100, 0, "A", prefix, at.Add(-time.Millisecond), 18080)
	last := inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 100+uint32(len(prefix)), 0, "A", "st: selected.test\r\n\r\n", at, 18080)
	responseAt := at.Add(time.Second)
	response := inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", true, 500, 0, "A",
		"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", responseAt, 18080)
	fileScope, err := observationscope.New(observationscope.Facts{NodeID: "node", InterfaceName: "capture0", CaptureEpoch: "pass-one",
		InputFile: "classic.pcap", FileArgumentIndexKnown: true})
	require.NoError(t, err)
	checkedScope, known := capture.PacketEncapsulationScope(last.Packet)
	require.True(t, known)
	source := Source{NodeID: "node", CaptureSource: "native", CaptureEpoch: "pass-one", NativeHTTPRequests: true}
	request := httpcapture.RequestCompletion{
		Scope: fileScope, CheckedEncapsulation: checkedScope, Network: last.Packet.NetworkLayer().NetworkFlow(),
		Transport: last.Packet.TransportLayer().TransportFlow(), Replay: true, CaptureTime: at,
		Metadata: &types.HTTPMetadata{Method: "GET", Host: "selected.test", Path: "/kept"},
	}
	require.NoError(t, r.ObserveSelectedNativeHTTPRequest(source, request))
	// An asynchronous parser can report the next flow while earlier selected
	// originals are still waiting in the processor's packet batch.
	later := inventoryTCPPacket(t, "192.0.2.21", "192.0.2.80", false, 100, 0, "A", "", at.Add(15*time.Minute), 18080)
	request.Network = later.Packet.NetworkLayer().NetworkFlow()
	request.CaptureTime = later.Packet.Metadata().Timestamp
	request.Metadata = &types.HTTPMetadata{Method: "GET", Host: "selected.test", Path: "/later"}
	require.NoError(t, r.ObserveSelectedNativeHTTPRequest(source, request))
	for _, info := range []capture.PacketInfo{first, last, response} {
		info.SourcePath, info.ObservationScope, info.Interface = "classic.pcap", fileScope, "capture0"
		original := captureadapter.FromPacketInfo(info, pipeline.SourcePCAPReplay)
		require.NoError(t, r.ObserveEnvelopes(source, []*pipeline.PacketEnvelope{original}))
	}
	got := selectedHTTPs(selectionEvents(t, r, dispatcher, sink))
	require.Len(t, got, 3)
	require.Equal(t, "/kept", got[0].URI)
	require.Equal(t, "/later", got[1].URI)
	require.Equal(t, "/kept", got[2].URI)
	require.Zero(t, got[0].StatusCode)
	require.EqualValues(t, 200, got[2].StatusCode)
	require.Equal(t, got[0].Envelope().Flow, got[2].Envelope().Flow)
	require.Equal(t, got[0].Envelope().Provenance, got[2].Envelope().Provenance)
	require.Equal(t, got[0].Envelope().UID, got[2].Envelope().UID)
	require.NotEqual(t, got[0].Envelope().UID, got[1].Envelope().UID)
	require.True(t, at.Equal(got[0].Envelope().Timestamp))
	require.True(t, responseAt.Equal(got[2].Envelope().Timestamp))
}
