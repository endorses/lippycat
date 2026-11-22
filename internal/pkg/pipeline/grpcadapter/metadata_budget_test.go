package grpcadapter

import (
	"math"
	"strings"
	"testing"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestMetadataReservationIncludesAllDetachedSummaryAndDetailsReferents(t *testing.T) {
	metadata := &data.PacketMetadata{Protocol: "DNS", SrcIp: "192.0.2.1", DstIp: "192.0.2.2", Transport: "UDP", Info: "query", Details: map[string]string{"query": "example.test"}, Dns: &data.DNSMetadata{QueryName: "example.test"}}
	expected := uint64(proto.Size(metadata)) + uint64(unsafe.Sizeof(pipeline.Metadata{})) + uint64(len(metadata.Protocol)+len(metadata.SrcIp)+len(metadata.DstIp)+len(metadata.Transport)+len(metadata.Info)) + uint64(2*unsafe.Sizeof("")) + uint64(len("query")+len("example.test"))
	cost, err := MetadataReservationBytes(metadata)
	require.NoError(t, err)
	require.Equal(t, expected, cost)
	pool := payloadbudget.New(cost)
	env := &pipeline.PacketEnvelope{}
	require.NoError(t, SetMetadataWithPool(env, metadata, pool))
	require.Equal(t, cost, pool.Snapshot().Bytes)
	snap := pool.ReservationSnapshot()
	require.EqualValues(t, proto.Size(metadata), snap.BackingBytes)
	require.Equal(t, cost-snap.BackingBytes, snap.MetadataBytes)
	decoded := &data.PacketMetadata{}
	require.NoError(t, proto.Unmarshal(env.Metadata.Payload, decoded))
	require.True(t, proto.Equal(metadata, decoded))
	for _, pair := range [][2]string{{metadata.Protocol, env.Metadata.Protocol}, {metadata.SrcIp, env.Metadata.SourceIP}, {metadata.DstIp, env.Metadata.DestinationIP}, {metadata.Transport, env.Metadata.Transport}, {metadata.Info, env.Metadata.Info}} {
		require.Equal(t, pair[0], pair[1])
		require.NotEqual(t, uintptr(unsafe.Pointer(unsafe.StringData(pair[0]))), uintptr(unsafe.Pointer(unsafe.StringData(pair[1]))))
	}
	for key, value := range env.Metadata.Details {
		require.NotEqual(t, uintptr(unsafe.Pointer(unsafe.StringData("query"))), uintptr(unsafe.Pointer(unsafe.StringData(key))))
		require.NotEqual(t, uintptr(unsafe.Pointer(unsafe.StringData(metadata.Details[key]))), uintptr(unsafe.Pointer(unsafe.StringData(value))))
	}
	metadata.Details["query"] = "changed"
	require.Equal(t, "example.test", env.Metadata.Details["query"])
	env.ReleaseForwardingPayload()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestMetadataRefusalPrecedesEncodingAndFailureLeavesPreviousRepresentation(t *testing.T) {
	invalid := &data.PacketMetadata{Protocol: string([]byte{0xff}), Info: strings.Repeat("x", 100)}
	cost, err := MetadataReservationBytes(invalid)
	require.NoError(t, err)
	env := &pipeline.PacketEnvelope{Metadata: &pipeline.Metadata{Protocol: "old"}}
	old := env.Metadata
	require.ErrorIs(t, SetMetadataWithPool(env, invalid, payloadbudget.New(cost-1)), payloadbudget.ErrTooLarge, "size refusal must precede invalid UTF8 encoding")
	require.Same(t, old, env.Metadata)
	pool := payloadbudget.New(cost)
	blocker, err := pool.TryAcquire(nil, []byte{1})
	require.NoError(t, err)
	require.ErrorIs(t, SetMetadataWithPool(env, invalid, pool), payloadbudget.ErrFull, "occupied-owner refusal must also precede encoding")
	require.Same(t, old, env.Metadata)
	blocker.Release()
	require.ErrorContains(t, SetMetadataWithPool(env, invalid, pool), "encode packet metadata")
	require.Same(t, old, env.Metadata)
	require.Zero(t, pool.Snapshot().Bytes)
	pool.CloseAdmission()
	require.ErrorIs(t, SetMetadataWithPool(env, &data.PacketMetadata{}, pool), payloadbudget.ErrClosed)
	require.Same(t, old, env.Metadata)
	require.Error(t, SetMetadataWithPool(nil, &data.PacketMetadata{}, pool))
	_, err = sumMetadataBytes(math.MaxUint64, 1)
	require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
}

func TestMetadataNilReplacementAndLegacyNilPoolKeepWireCompatibility(t *testing.T) {
	env := &pipeline.PacketEnvelope{}
	m := &data.PacketMetadata{Protocol: "SIP", Sip: &data.SIPMetadata{CallId: "call", Method: "INVITE"}}
	cost, err := MetadataReservationBytes(m)
	require.NoError(t, err)
	pool := payloadbudget.New(cost)
	require.NoError(t, SetMetadataWithPool(env, m, pool))
	require.Positive(t, pool.Snapshot().Bytes)
	pool.CloseAdmission()
	require.NoError(t, SetMetadataWithPool(env, nil, pool))
	require.Nil(t, env.Metadata)
	require.Zero(t, pool.Snapshot().Bytes)
	require.NoError(t, SetMetadataWithPool(env, m, nil))
	require.Zero(t, env.PreparedMetadataReservationBytes())
	wire := &data.PacketMetadata{}
	require.NoError(t, proto.Unmarshal(env.Metadata.Payload, wire))
	require.True(t, proto.Equal(m, wire))
	noMetadata := &pipeline.PacketEnvelope{Data: []byte{1}}
	require.NoError(t, SetMetadataWithPool(noMetadata, nil, payloadbudget.New(1)))
	require.NoError(t, noMetadata.ReserveForwardingPayload(payloadbudget.New(1)))
	noMetadata.ReleaseForwardingPayload()
}

func TestMetadataAnnotationSetterSeesSingleNativeConversionAndNoUnbudgetedEncode(t *testing.T) {
	invalid := &data.PacketMetadata{Protocol: string([]byte{0xff})}
	packet := &data.CapturedPacket{Data: []byte{1}, LinkType: 1, CaptureLength: 1, OriginalLength: 1, Metadata: invalid}
	called := 0
	refusal := payloadbudget.ErrFull
	set := func(env *pipeline.PacketEnvelope, m *data.PacketMetadata) error {
		called++
		require.Same(t, invalid, m)
		return refusal
	}
	_, err := FromCapturedPacketWithMetadata(packet, pipeline.SourceProvenance{}, set)
	require.ErrorIs(t, err, refusal)
	require.Equal(t, 1, called)
	env := &pipeline.PacketEnvelope{Data: []byte{1}}
	err = ApplyCapturedPacketAnnotationsWithPool(env, packet, payloadbudget.New(1))
	require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
	require.Nil(t, env.Metadata)
}

func TestMetadataConstructorErrorAfterInstalledMetadataRefundsItsNewEnvelope(t *testing.T) {
	metadata := &data.PacketMetadata{Protocol: "DNS", Details: map[string]string{"query": "example.test"}}
	cost, err := MetadataReservationBytes(metadata)
	require.NoError(t, err)
	pool := payloadbudget.New(cost)
	packet := &data.CapturedPacket{Data: []byte{1}, LinkType: 1, CaptureLength: 1, OriginalLength: 1, Metadata: metadata}
	refusal := payloadbudget.ErrClosed
	result, err := FromCapturedPacketWithMetadata(packet, pipeline.SourceProvenance{}, func(env *pipeline.PacketEnvelope, m *data.PacketMetadata) error {
		if err := SetMetadataWithPool(env, m, pool); err != nil {
			return err
		}
		require.Equal(t, cost, pool.Snapshot().Bytes)
		return refusal
	})
	require.ErrorIs(t, err, refusal)
	require.Nil(t, result)
	require.Zero(t, pool.Snapshot().Bytes)
}
