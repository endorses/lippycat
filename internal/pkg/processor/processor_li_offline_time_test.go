//go:build (processor || tap || all) && li && linux

package processor

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/li/x2x3"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket/layers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestOfflineLIPhysicalTimestampAtMDF(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address, port := listener.Addr().String(), listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())
	fixture := &persistentProcessorFixture{address: address}
	products := fixture.listenMDF(t)
	certDir := filepath.Join("..", "..", "..", "test", "testcerts", "li")
	p, err := newTestProcessor(t, Config{ProcessorID: "exact-li", ListenAddr: "127.0.0.1:0", LIEnabled: true,
		LIDeliveryTLSCertFile: filepath.Join(certDir, "delivery-client-cert.pem"), LIDeliveryTLSKeyFile: filepath.Join(certDir, "delivery-client-key.pem"),
		LIDeliveryTLSCAFile: filepath.Join(certDir, "ca-cert.pem")})
	require.NoError(t, err)
	p.ctx, p.cancel = context.WithCancel(context.Background())
	require.NoError(t, p.startLIManager())
	did, xid := uuid.New(), uuid.New()
	require.NoError(t, p.liManager.CreateDestination(&li.Destination{DID: did, Address: "127.0.0.1", Port: port, X2Enabled: true}))
	require.NoError(t, p.liManager.ActivateTask(&li.InterceptTask{XID: xid, Targets: []li.TargetIdentity{dirTarget}, DestinationIDs: []uuid.UUID{did}, DeliveryType: li.DeliveryX2andX3}))
	filterID := "li-" + xid.String() + "-0"
	raw := []byte("SERVICE " + dirRemoteURI + " SIP/2.0\r\nCall-ID: exact\r\nFrom: <" + dirTargetURI + ">\r\nTo: <" + dirRemoteURI + ">\r\nCSeq: 1 SERVICE\r\nContent-Length: 0\r\n\r\n")
	base := &data.CapturedPacket{Data: liTestSIPFrame(t, raw, true), LinkType: uint32(layers.LinkTypeEthernet), MatchedFilterIds: []string{filterID}, DirectMatchedFilterIds: []string{filterID},
		Metadata: &data.PacketMetadata{Protocol: "SIP", SrcIp: "192.0.2.1", DstIp: "192.0.2.2", SrcPort: 5060, DstPort: 5060,
			Sip: &data.SIPMetadata{CallId: "exact", Method: "SERVICE", CseqMethod: "SERVICE", FromUri: dirTargetURI, ToUri: dirRemoteURI}}}
	process := func(packet *data.CapturedPacket) {
		batch, decodeErr := source.FromProtoBatchWithOfflineProvenanceE(&data.PacketBatch{HunterId: "remote", Packets: []*data.CapturedPacket{packet}})
		require.NoError(t, decodeErr)
		p.processBatchLIPacket(batch, 0, packet, nil)
	}
	before := p.getLIEncodingStats()
	times := []time.Time{{}, time.Unix(0, 0).UTC(), time.Now().UTC(), time.Date(2500, 1, 1, 0, 0, 0, 123, time.UTC)}
	for _, at := range times {
		packet := withOfflineLICapture(t, base, at, at.Add(time.Hour), false, false)
		original := proto.Clone(packet)
		process(packet)
		select {
		case pdu := <-products:
			require.Equal(t, x2x3.PDUTypeX2, pdu.Header.Type)
			require.Equal(t, xid, pdu.Header.XID)
			require.Equal(t, raw, pdu.Payload)
			timestamp, parseErr := x2x3.NewAttributeParser().ParseTimestamp(x2x3.FindAttribute(pdu.Attributes, x2x3.AttrTimestamp))
			require.NoError(t, parseErr)
			require.True(t, at.Equal(timestamp), "MDF time must be physical, not effective analysis time or a wrapped legacy placeholder")
		case <-time.After(5 * time.Second):
			t.Fatal("admitted physical packet did not reach MDF")
		}
		require.True(t, proto.Equal(original, packet))
	}
	want := before.X2Encoded + uint64(len(times))
	require.Equal(t, want, p.getLIEncodingStats().X2Encoded)
	for _, tc := range []struct{ missing, representative bool }{{missing: true}, {representative: true}} {
		process(withOfflineLICapture(t, base, time.Unix(1, 0), time.Unix(2, 0), tc.missing, tc.representative))
		require.Equal(t, want, p.getLIEncodingStats().X2Encoded)
	}
	require.NoError(t, p.liManager.DeactivateTask(xid))
	process(withOfflineLICapture(t, base, time.Unix(1, 0), time.Unix(2, 0), false, false))
	require.Equal(t, want, p.getLIEncodingStats().X2Encoded, "exact capture metadata cannot revive a revoked task")
}
