package offline

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"reflect"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func validCodecRecipe() packetview.Recipe {
	return packetview.Recipe{Version: 1, Steps: []packetview.Step{{Kind: packetview.ESPNULL, Protocol: 6, InnerLength: 9173}}}
}

func TestOfflineRecipeEncodersRejectInvalidBeforeWriting(t *testing.T) {
	tooMany := packetview.Recipe{Version: 1, Steps: make([]packetview.Step, packetview.MaxSteps+1)}
	for i := range tooMany.Steps {
		tooMany.Steps[i] = packetview.Step{Kind: packetview.VXLAN}
	}
	for _, recipe := range []packetview.Recipe{{Version: 99}, tooMany, {Version: 1, Steps: []packetview.Step{{Kind: packetview.ESPNULL, Protocol: 255, InnerLength: 1}}}} {
		var writer bytes.Buffer
		_, err := writeRecord(&writer, recordKindDetail, 7, Detail{Packet: types.PacketDisplay{ViewRecipe: &recipe}}, 1<<20)
		require.Error(t, err)
		require.Zero(t, writer.Len())
		_, err = encodeCompactValue(compactRow{ViewRecipe: &recipe}, 1<<20)
		require.Error(t, err)
		_, err = encodeCompactValue(recipe, 1<<20)
		require.Error(t, err)
	}
}

func TestOfflineOracleRejectsInvalidRecipeWithValidCRCWithoutPublishing(t *testing.T) {
	recipe := validCodecRecipe()
	var encoded bytes.Buffer
	_, err := writeRecord(&encoded, recordKindSummary, 7, NewSummary(7, types.PacketDisplay{Info: "valid recipe", ViewRecipe: &recipe}), 1<<20)
	require.NoError(t, err)
	e := encoder{max: 1 << 20, data: make([]byte, 0)}
	require.NoError(t, e.value(reflect.ValueOf(recipe)))
	base := encoded.Bytes()
	position := bytes.Index(base[frameHeaderBytes:], e.data)
	require.NotEqual(t, -1, position)
	for _, change := range []string{"version", "stepcount", "kind"} {
		t.Run(change, func(t *testing.T) {
			malformed := append([]byte(nil), base...)
			offset := frameHeaderBytes + position
			switch change {
			case "version":
				binary.LittleEndian.PutUint64(malformed[offset:], 99)
			case "stepcount":
				binary.LittleEndian.PutUint64(malformed[offset+8:], packetview.MaxSteps+1)
			case "kind":
				binary.LittleEndian.PutUint64(malformed[offset+16:], 255)
			}
			binary.LittleEndian.PutUint32(malformed[24:28], crc32.ChecksumIEEE(malformed[frameHeaderBytes:]))
			destination := NewSummary(42, types.PacketDisplay{Info: "unchanged"})
			before := destination
			_, err := readRecordAt(bytes.NewReader(malformed), 0, recordKindSummary, 7, 1<<20, &destination)
			require.Error(t, err)
			require.Equal(t, before, destination)
		})
	}
}

func TestGenericRecipeDecodersRejectStepCountBeforeAllocation(t *testing.T) {
	recipe := validCodecRecipe()
	oracle := make([]byte, 16)
	binary.LittleEndian.PutUint64(oracle, 1)
	binary.LittleEndian.PutUint64(oracle[8:], packetview.MaxSteps+1)
	destination := recipe.Clone()
	d := decoder{data: oracle, max: 1 << 20}
	err := d.value(reflect.ValueOf(&destination).Elem())
	require.ErrorContains(t, err, "step limit")
	require.Equal(t, recipe, destination)
	require.Zero(t, d.memory)
	compact := make([]byte, 9)
	binary.LittleEndian.PutUint32(compact, 1)
	compact[4] = 1
	binary.LittleEndian.PutUint32(compact[5:], packetview.MaxSteps+1)
	cd := compactDecoder{decoder: decoder{data: compact, max: 1 << 20}}
	err = cd.value(reflect.ValueOf(&destination).Elem())
	require.ErrorContains(t, err, "step limit")
	require.Equal(t, recipe, destination)
	require.Zero(t, cd.memory)
}

func TestCompactRecipeDecoderRejectsMalformedWithoutDestinationMutation(t *testing.T) {
	recipe := validCodecRecipe()
	encoded, err := encodeCompactValue(recipe, 1<<20)
	require.NoError(t, err)
	for _, change := range []string{"version", "kind", "protocol"} {
		malformed := append([]byte(nil), encoded...)
		switch change {
		case "version":
			binary.LittleEndian.PutUint32(malformed, 99)
		case "kind":
			malformed[9] = 255
		case "protocol":
			malformed[10] = 255
		}
		destination := recipe.Clone()
		err := decodeCompactValue(malformed, &destination, 1<<20)
		require.Error(t, err)
		require.Equal(t, recipe, destination)
	}
}
