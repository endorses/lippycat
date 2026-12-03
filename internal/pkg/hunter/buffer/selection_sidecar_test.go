//go:build hunter || all

package buffer

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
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
	pool := payloadbudget.New(32768)
	b, err := New(Config{Dir: t.TempDir(), ForwardingPayloadPool: pool})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, b.Close()) })
	require.NoError(t, b.WriteWithSelection(products(2), []*pipeline.LocalSelectionProof{{Direct: pipeline.SelectionTokenSet{"a": {1}}}, nil}))
	require.Positive(t, pool.ReservationSnapshot().MetadataBytes)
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
	require.Zero(t, pool.Snapshot().Bytes)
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

func TestDiskSelectionChargeCoversDetachedProofAndExactFit(t *testing.T) {
	id := strings.Repeat("x", 8192)[123:134]
	token := [32]byte{7}
	set := pipeline.SelectionTokenSet{id: token}
	remote := &pipeline.RemoteSignallingSelection{CallID: id, FromTag: id, ToTag: id, Method: id, CSeqMethod: id, ProcessorID: id, InheritedFilterIDs: []string{id}}
	proof := &pipeline.LocalSelectionProof{Direct: set, Owners: []pipeline.SelectionTokenSet{set, nil}, RADIUSDirect: []pipeline.SelectionTokenSet{set}, RADIUSInherited: []pipeline.SelectionTokenSet{set}, RemoteSignalling: remote}
	// Four live maps, four map-valued slice slots (one nil), and each
	// retained remote string including the extra slice element descriptor.
	mapCost := uint64(unsafe.Sizeof(set)+unsafe.Sizeof(id)+unsafe.Sizeof(token)) + uint64(len(id))
	want := uint64(unsafe.Sizeof(*proof)) + 4*mapCost + 4*uint64(unsafe.Sizeof(set)) + uint64(unsafe.Sizeof(*remote)+unsafe.Sizeof(id)) + 7*uint64(len(id))
	require.Equal(t, want, proof.RetainedBytes())
	total := want + uint64(unsafe.Sizeof(selectionSidecar{})+2*unsafe.Sizeof(diskSelection{}))
	for _, limit := range []uint64{total - 1, total} {
		pool := payloadbudget.New(limit)
		sidecar, err := retainDiskSelection([]*pipeline.LocalSelectionProof{proof, nil}, pool)
		if limit < total {
			require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
			require.Nil(t, sidecar)
		} else {
			require.NoError(t, err)
			require.Equal(t, total, pool.ReservationSnapshot().MetadataBytes)
			batch := &pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{{}, {}}}
			sidecar.transferTo(batch)
			require.Equal(t, want, pool.ReservationSnapshot().MetadataBytes)
			got := batch.Packets[0].LocalSelection
			for _, keys := range []pipeline.SelectionTokenSet{got.Direct, got.Owners[0], got.RADIUSDirect[0], got.RADIUSInherited[0]} {
				for key := range keys {
					require.Equal(t, id, key)
					require.False(t, unsafe.StringData(id) == unsafe.StringData(key))
				}
			}
			batch.ReleaseForwardingPayload()
		}
		require.Zero(t, pool.Snapshot().Bytes)
	}
}

func TestForwardingSpillTransfersFundedSelectionOnlyOnCommit(t *testing.T) {
	for _, outcome := range []string{"commit", "write failure", "directory full", "other pool"} {
		t.Run(outcome, func(t *testing.T) {
			group := &multipartReference{refs: 1}
			template := &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet{"chosen": {1}}, MultipartSMS: group}
			proofBytes := template.RetainedBytes()
			dirBytes := selectionDirectoryBytes(1)
			limit := uint64(1) + proofBytes + dirBytes
			if outcome == "directory full" {
				limit--
			}
			pool := payloadbudget.New(limit)
			diskPool := pool
			if outcome == "other pool" {
				diskPool = payloadbudget.New(limit)
			}
			b, err := New(Config{Dir: t.TempDir(), ForwardingPayloadPool: diskPool})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, b.Close()) })
			p := &pipeline.PacketEnvelope{Data: []byte{1}, LocalSelection: template, ReleaseSIPResult: group.Release}
			require.NoError(t, p.ReserveForwardingPayload(pool))
			frozen := p.LocalSelection
			require.NotSame(t, template, frozen)
			require.EqualValues(t, 1+proofBytes, pool.Snapshot().Bytes)
			if outcome == "write failure" {
				injectWriter(b, func(w *faultWriter) { w.failAt = 2 })
			}
			wire := products(1)
			err = b.WriteForwardingBatch(wire, []*pipeline.PacketEnvelope{p})
			if outcome != "commit" {
				require.Error(t, err)
				require.Zero(t, b.GetMetrics().TotalWrites)
				require.Same(t, frozen, p.LocalSelection)
				require.True(t, p.HasForwardingLocalSelection(pool))
				require.Equal(t, 1, group.refs)
				require.Equal(t, proofBytes, pool.ReservationSnapshot().MetadataBytes)
				p.ReleaseForwardingPayload()
				require.Zero(t, group.refs)
				require.Zero(t, pool.Snapshot().Bytes)
				require.Zero(t, diskPool.Snapshot().Bytes)
				return
			}
			require.NoError(t, err)
			require.Nil(t, p.LocalSelection)
			require.Equal(t, 2, group.refs, "each custody owner holds its own group reference")
			require.Equal(t, limit, pool.Snapshot().Bytes, "spill fits only by moving the existing proof")
			p.ReleaseForwardingPayload()
			require.Equal(t, 1, group.refs)
			require.Equal(t, proofBytes+dirBytes, pool.Snapshot().Bytes)
			delete(template.Direct, "chosen")
			batch, settled, err := b.ReadForForwarding(nil, func(*data.PacketBatch, func(int) *pipeline.LocalSelectionProof) (*pipeline.PacketBatch, error) {
				return &pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{{}}}, nil
			})
			require.NoError(t, err)
			require.Equal(t, Settlement{}, settled)
			got := batch.Packets[0]
			require.Same(t, frozen, got.LocalSelection)
			require.True(t, got.HasForwardingLocalSelection(pool))
			require.Equal(t, [32]byte{1}, got.LocalSelection.Direct["chosen"])
			require.Equal(t, proofBytes, pool.Snapshot().Bytes)
			require.NoError(t, b.Close())
			require.Equal(t, proofBytes, pool.Snapshot().Bytes)
			batch.ReleaseForwardingPayload()
			batch.ReleaseForwardingPayload()
			require.Zero(t, group.refs)
			require.Zero(t, pool.Snapshot().Bytes)
		})
	}
}

func TestForwardingSpillKeepsReducedRADIUSSelectionAndItsOriginalCredit(t *testing.T) {
	proof := &pipeline.LocalSelectionProof{RADIUSDirect: []pipeline.SelectionTokenSet{{"active": {1}}, {"retired": {2}}}}
	originalBytes := proof.RetainedBytes()
	pool := payloadbudget.New(1 + originalBytes + selectionDirectoryBytes(1))
	b, err := New(Config{Dir: t.TempDir(), ForwardingPayloadPool: pool})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, b.Close()) })
	p := &pipeline.PacketEnvelope{Data: []byte{1}, LocalSelection: proof}
	require.NoError(t, p.ReserveForwardingPayload(pool))
	// The validator installs a fresh, smaller projection of the retained maps.
	trimmed := *p.LocalSelection
	trimmed.RADIUSDirect = []pipeline.SelectionTokenSet{trimmed.RADIUSDirect[0]}
	p.LocalSelection = &trimmed
	require.Less(t, trimmed.RetainedBytes(), originalBytes)
	require.NoError(t, b.WriteForwardingBatch(products(1), []*pipeline.PacketEnvelope{p}))
	p.ReleaseForwardingPayload()
	batch, settled, err := b.ReadForForwarding(nil, func(*data.PacketBatch, func(int) *pipeline.LocalSelectionProof) (*pipeline.PacketBatch, error) {
		return &pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{{}}}, nil
	})
	require.NoError(t, err)
	require.Equal(t, Settlement{}, settled)
	require.Same(t, &trimmed, batch.Packets[0].LocalSelection)
	require.Len(t, batch.Packets[0].LocalSelection.RADIUSDirect, 1)
	require.Equal(t, originalBytes, pool.Snapshot().Bytes)
	batch.ReleaseForwardingPayload()
	require.Zero(t, pool.Snapshot().Bytes)
}
