package signedwire

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestOfflineTCPOriginalsWirePreflight(t *testing.T) {
	const groupField = 22
	wrap := func(field protowire.Number, bytes []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(nil, field, protowire.BytesType), bytes)
	}
	validate := func(packet []byte) error {
		return Validate(wrap(4, packet), (&data.PacketBatch{}).ProtoReflect().Descriptor())
	}
	version := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 1)
	valid := wrap(groupField, version)
	require.NoError(t, validate(valid))
	require.Error(t, validate(append(append([]byte(nil), valid...), valid...)))
	record := wrap(1, []byte{1})
	duplicateData := wrap(2, append(append([]byte(nil), record...), record...))
	require.Error(t, validate(wrap(groupField, append(append([]byte(nil), version...), duplicateData...))))
	group := append([]byte(nil), version...)
	for range constants.MaxIPFragmentRecords {
		group = protowire.AppendBytes(protowire.AppendTag(group, 2, protowire.BytesType), record)
	}
	require.NoError(t, validate(wrap(groupField, group)))
	group = protowire.AppendBytes(protowire.AppendTag(group, 2, protowire.BytesType), record)
	require.Error(t, validate(wrap(groupField, group)))
}

func TestLiveTCPOriginalsWirePreflight(t *testing.T) {
	wrap := func(field protowire.Number, bytes []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(nil, field, protowire.BytesType), bytes)
	}
	validate := func(packet []byte) error {
		return Validate(wrap(4, packet), (&data.PacketBatch{}).ProtoReflect().Descriptor())
	}
	const groupField = 23
	version := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 1)
	valid := wrap(groupField, version)
	require.NoError(t, validate(valid))
	require.Error(t, validate(append(append([]byte(nil), valid...), valid...)))
	epoch := wrap(2, []byte("native"))
	require.NoError(t, validate(wrap(groupField, epoch)))
	require.Error(t, validate(wrap(groupField, append(append([]byte(nil), epoch...), epoch...))))
	require.Error(t, validate(wrap(groupField, wrap(2, make([]byte, observationscope.MaxIdentifierBytes+1)))))
	recordData := wrap(1, []byte{1})
	duplicateRecordData := append(append([]byte(nil), recordData...), recordData...)
	require.Error(t, validate(wrap(groupField, wrap(6, duplicateRecordData))))
	group := append([]byte(nil), version...)
	for range constants.MaxIPFragmentRecords {
		group = append(group, wrap(6, recordData)...)
	}
	require.NoError(t, validate(wrap(groupField, group)))
	require.Error(t, validate(wrap(groupField, append(group, wrap(6, recordData)...))))
}
