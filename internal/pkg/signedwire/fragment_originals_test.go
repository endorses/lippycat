package signedwire

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestFragmentOriginalsWirePreflight(t *testing.T) {
	encodeGroup := func(group []byte) []byte {
		packet := protowire.AppendBytes(protowire.AppendTag(nil, 20, protowire.BytesType), group)
		return protowire.AppendBytes(protowire.AppendTag(nil, 4, protowire.BytesType), packet)
	}
	version := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 1)
	desc := (&data.PacketBatch{}).ProtoReflect().Descriptor()
	require.NoError(t, Validate(encodeGroup(version), desc))
	require.Error(t, Validate(encodeGroup(append(append([]byte(nil), version...), version...)), desc))
	unknown := protowire.AppendVarint(protowire.AppendTag(append([]byte(nil), version...), 7, protowire.VarintType), 1)
	require.Error(t, Validate(encodeGroup(unknown), desc))
	group := append([]byte(nil), version...)
	for range constants.MaxIPFragmentRecords {
		group = protowire.AppendBytes(protowire.AppendTag(group, 2, protowire.BytesType), nil)
	}
	require.NoError(t, Validate(encodeGroup(group), desc))
	group = protowire.AppendBytes(protowire.AppendTag(group, 2, protowire.BytesType), nil)
	require.Error(t, Validate(encodeGroup(group), desc))
	recipe := protowire.AppendBytes(protowire.AppendTag(append([]byte(nil), version...), 2, protowire.BytesType), version)
	withRecipe := func(recipe []byte) []byte {
		return encodeGroup(protowire.AppendBytes(protowire.AppendTag(append([]byte(nil), version...), 3, protowire.BytesType), recipe))
	}
	require.NoError(t, Validate(withRecipe(recipe), desc))
	recipe = protowire.AppendBytes(protowire.AppendTag(recipe, 2, protowire.BytesType), version)
	require.Error(t, Validate(withRecipe(recipe), desc))
}

func TestLiveFragmentOriginalsWirePreflight(t *testing.T) {
	encodeGroup := func(group []byte) []byte {
		packet := protowire.AppendBytes(protowire.AppendTag(nil, 21, protowire.BytesType), group)
		return protowire.AppendBytes(protowire.AppendTag(nil, 4, protowire.BytesType), packet)
	}
	desc := (&data.PacketBatch{}).ProtoReflect().Descriptor()
	version := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 1)
	group := append([]byte(nil), version...)
	for range constants.MaxIPFragmentRecords {
		group = protowire.AppendBytes(protowire.AppendTag(group, 6, protowire.BytesType), nil)
	}
	require.NoError(t, Validate(encodeGroup(group), desc))
	tooMany := protowire.AppendBytes(protowire.AppendTag(group, 6, protowire.BytesType), nil)
	require.Error(t, Validate(encodeGroup(tooMany), desc))
	epoch := protowire.AppendString(protowire.AppendTag(nil, 2, protowire.BytesType), "capture")
	require.NoError(t, Validate(encodeGroup(append(append([]byte(nil), version...), epoch...)), desc))
	require.Error(t, Validate(encodeGroup(append(append([]byte(nil), epoch...), epoch...)), desc))
	longEpoch := protowire.AppendBytes(protowire.AppendTag(nil, 2, protowire.BytesType), make([]byte, observationscope.MaxIdentifierBytes+1))
	require.Error(t, Validate(encodeGroup(longEpoch), desc))
	step := protowire.AppendBytes(protowire.AppendTag(nil, 2, protowire.BytesType), version)
	withRecipe := func(recipe []byte) []byte {
		return encodeGroup(protowire.AppendBytes(protowire.AppendTag(append([]byte(nil), version...), 7, protowire.BytesType), recipe))
	}
	require.NoError(t, Validate(withRecipe(step), desc))
	require.Error(t, Validate(withRecipe(append(append([]byte(nil), step...), step...)), desc))
}
