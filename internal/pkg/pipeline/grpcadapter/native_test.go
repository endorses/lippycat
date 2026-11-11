package grpcadapter

import (
	"math"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestNativeCarrierPreservesWideAndZeroNativeValuesWithoutWireTimestamp(t *testing.T) {
	for _, at := range []time.Time{time.Unix(0, 0), {}, time.Date(0, 1, 1, 0, 0, 0, 123, time.UTC), time.Date(2500, 1, 1, 0, 0, 0, 456, time.UTC)} {
		e := &pipeline.PacketEnvelope{Data: []byte{1, 2, 3}, CaptureLength: 3, OriginalLength: 10, CaptureTime: at, Source: pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay}}
		var err error
		e.Metadata, err = MetadataFromProto(&data.PacketMetadata{Protocol: "DNS", SrcIp: "192.0.2.1"})
		require.NoError(t, err)
		p, err := NativeCapturedPacketCarrier(e)
		require.NoError(t, err)
		require.Zero(t, p.TimestampNs)
		require.Same(t, &e.Data[0], &p.Data[0])
		require.True(t, at.Equal(e.CaptureTime))
		require.Equal(t, "DNS", p.Metadata.Protocol)
	}
}

func TestNativeCarrierFlowOnlySkipsSemanticUnmarshalButChecksEncoding(t *testing.T) {
	e := &pipeline.PacketEnvelope{Metadata: &pipeline.Metadata{Encoding: pipeline.MetadataProtobuf, Payload: []byte{0xff}, SourceIP: "192.0.2.1", DestinationIP: "192.0.2.2", SourcePort: 53, DestinationPort: 40000, Transport: "udp"}}
	_, err := NativeCapturedPacketCarrier(e)
	require.ErrorContains(t, err, "decode native packet metadata")
	p, err := NativeCapturedPacketCarrier(e, false)
	require.NoError(t, err)
	require.Equal(t, "192.0.2.1", p.Metadata.SrcIp)
	require.Nil(t, p.Metadata.Dns)
	e.Metadata.Encoding = pipeline.MetadataEncoding(255)
	_, err = NativeCapturedPacketCarrier(e, false)
	require.ErrorContains(t, err, "unsupported encoding")
}

func TestNativeCarrierOriginalViewAndSuppressionRemainChecked(t *testing.T) {
	for _, extract := range []bool{false, true} {
		e := carrierEnvelope(t, extract)
		p, err := NativeCapturedPacketCarrier(e)
		require.NoError(t, err)
		require.Same(t, &e.Data[0], &p.Data[0])
		require.EqualValues(t, e.LinkType, p.LinkType)
		require.EqualValues(t, e.CaptureLength, p.CaptureLength)
		require.Nil(t, p.PacketViewRecipe)
		require.Zero(t, p.TimestampNs)
		if extract {
			require.NotNil(t, p.Metadata)
			require.NotNil(t, p.TlsKeys)
		} else {
			require.Nil(t, p.Metadata)
			require.Nil(t, p.TlsKeys)
		}
		e.Data = []byte("mismatch")
		e.CaptureLength = len(e.Data)
		e.OriginalLength = len(e.Data)
		_, err = NativeCapturedPacketCarrier(e)
		require.ErrorContains(t, err, "analysis view differs")
	}
}

func TestNativeCarrierRejectsEvidenceAndLengthProjectionErrors(t *testing.T) {
	for _, mode := range []string{"evidence", "negative", "mismatch", "wide-original"} {
		e := &pipeline.PacketEnvelope{Data: []byte{1}, CaptureLength: 1, OriginalLength: 1}
		switch mode {
		case "evidence":
			e.CaptureSelectionProof = []byte("legacy")
			e.LearnedCaptureEvidence = evidenceFixture()
		case "negative":
			e.CaptureLength = -1
		case "mismatch":
			e.CaptureLength = 0
		case "wide-original":
			if uint64(^uint(0)>>1) <= math.MaxUint32 {
				continue
			}
			wide := uint64(math.MaxUint32) + 1
			e.OriginalLength = int(wide)
		}
		p, err := NativeCapturedPacketCarrier(e)
		require.Error(t, err)
		require.Nil(t, p)
	}
}

func TestNativeCarrierKeepsSignedEvidenceTimestampBounds(t *testing.T) {
	e := &pipeline.PacketEnvelope{Data: []byte{1}, CaptureLength: 1, OriginalLength: 1, CaptureTime: time.Unix(1, 0), CaptureSelectionProof: []byte("signed-proof")}
	_, err := NativeCapturedPacketCarrier(e)
	require.NoError(t, err)
	e.CaptureTime = time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	_, err = NativeCapturedPacketCarrier(e)
	require.ErrorContains(t, err, "capture evidence timestamp")
	e.CaptureSelectionProof = nil
	_, err = NativeCapturedPacketCarrier(e)
	require.NoError(t, err)
}
