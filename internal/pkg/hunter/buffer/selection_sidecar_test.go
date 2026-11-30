//go:build hunter || all

package buffer

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestSelectionSidecarOwnsValuesWithoutChangingDiskFrame(t *testing.T) {
	b, err := New(Config{Dir: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, b.Close()) })
	batch := products(2)
	token := [32]byte{7}
	proof := &pipeline.LocalSelectionProof{RemoteMedia: token, LearnedBindings: token, LearnedMediaProof: true, Direct: pipeline.SelectionTokenSet{"selected": token}, Owners: []pipeline.SelectionTokenSet{{"owner": token}}}
	require.NoError(t, b.WriteWithSelection(batch, []*pipeline.LocalSelectionProof{proof, nil}))
	wire, err := proto.Marshal(batch)
	require.NoError(t, err)
	file, err := os.ReadFile(b.filename(0))
	require.NoError(t, err)
	require.EqualValues(t, len(wire), binary.BigEndian.Uint32(file[:4]))
	require.Equal(t, wire, file[4:], "existing exact protobuf frame is unchanged")
	proof.Direct["selected"] = [32]byte{9}
	proof.Owners[0]["owner"] = [32]byte{9}
	proof.RemoteMedia = [32]byte{9}
	proof.LearnedBindings = [32]byte{9}
	proof.LearnedMediaProof = false
	got, selection, settled, err := b.ReadWithSelection()
	require.NoError(t, err)
	require.True(t, proto.Equal(batch, got))
	require.Equal(t, Settlement{}, settled)
	require.Equal(t, token, selection[0].Direct["selected"])
	require.Equal(t, token, selection[0].Owners[0]["owner"])
	require.Equal(t, token, selection[0].RemoteMedia)
	require.Equal(t, token, selection[0].LearnedBindings)
	require.True(t, selection[0].LearnedMediaProof)
	require.Nil(t, selection[1])
}

func TestSelectionSidecarRejectsDifferentValidProtobufWithSamePacketCount(t *testing.T) {
	b, err := New(Config{Dir: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, b.Close()) })
	require.NoError(t, b.WriteWithSelection(products(2), []*pipeline.LocalSelectionProof{{Direct: pipeline.SelectionTokenSet{"a": {1}}}, nil}))
	replacement := products(2)
	replacement.Packets[0].Data = []byte{99}
	payload, err := proto.Marshal(replacement)
	require.NoError(t, err)
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame, uint32(len(payload)))
	copy(frame[4:], payload)
	require.NoError(t, os.WriteFile(b.filename(0), frame, 0600))
	batch, selection, settled, err := b.ReadWithSelection()
	require.ErrorContains(t, err, "local admission evidence")
	require.Nil(t, batch)
	require.Nil(t, selection)
	require.Equal(t, Settlement{PacketProducts: 2}, settled)
	_, _, settled, err = b.ReadWithSelection()
	require.NoError(t, err)
	require.Equal(t, Settlement{}, settled, "tampered products settle once")
}

func TestNewOverflowOwnerDiscardsPriorFilesInsteadOfReconstructingSelection(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "batch-0000000000.pb"), []byte{0, 0, 0, 0}, 0600))
	b, err := New(Config{Dir: dir})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, b.Close()) })
	batch, selection, settled, err := b.ReadWithSelection()
	require.NoError(t, err)
	require.Nil(t, batch)
	require.Nil(t, selection)
	require.Equal(t, Settlement{}, settled)
}
